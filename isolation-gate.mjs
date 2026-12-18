#!/usr/bin/env node
// slopGrade Firewall — the LOCAL CLIENT (open source, FREE tier: 10 flagship classes).
//   node isolation-gate.mjs [--gate] [--strict] [--print-payload] [--sarif <path>] [--help]
//   • Runs the extractors IN PLACE — file CONTENTS never leave the runner. What leaves, by design, is the
//     structural fingerprint (file paths, abstract shapes, {file,line,kind}); `--print-payload` prints exactly
//     that and exits, so you can audit it before enabling uploads.
//   • Mints a zero-secret GitHub OIDC token and POSTs the fingerprint to /api/ci/isolation; the server brain
//     classifies + measures and returns the verdict (the calibrated suppression lives server-side, never shipped).
//   • Exit 1 ONLY in --gate mode on a `reliable` verdict WITH hard leaks AND an entitled repo. Every failure path
//     fails OPEN (exit 0) so a network/DNS incident never breaks a build — unless --strict (fail CLOSED).
//
// FREE-tier scope: the 10 highest-severity classes (SQLi, command injection, XSS, SSRF, XXE, insecure
// deserialization, path traversal, hardcoded secrets, broken crypto, CORS reflected-origin) across JS/TS/Python
// plus Go/.NET. The interprocedural taint engine + the rest of the detector-class catalog + the calibrated suppression + the
// cross-repo intelligence are the hosted product (slopgrade.ai). This client extracts locally; only the
// structural fingerprint (no code) is posted for classification. The deep scan is the exception: it sends the source of
// at most 80 files, on by default on public repos and opt-in on paid private repos (README « Deep scan »).
//   • PAID repos (client ≥ 0.7.0): the closed-source extractors for the rest of the catalogue are fetched from
//     /api/ci/pro-extractors (OIDC-proved entitlement), sha256-verified, and run HERE — same zero-egress contract,
//     a second egress boundary (sanitizeProFingerprints), fail-open to the free packs (loadProPacks below).
import { pathToFileURL } from "node:url";
import { writeFileSync, readFileSync, appendFileSync, mkdtempSync, rmSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { walk } from "./src/extract.mjs";
import { buildFingerprint } from "./src/fingerprint.mjs";
import { receiptLine } from "./src/receipt.mjs";
// The 10 flagship classes (base + go/dotnet variants where they exist).
import { sqliWrapperCfg } from "./src/sqli-extract.mjs";
import { extractSqliFingerprintBest } from "./src/sqli-best.mjs";
import { initIr, parseFile, irReady } from "./src/ts-ir.mjs";
import { vendoredRuntime } from "./src/ts-vendor.mjs";
import { setOptInSources, optInTokens } from "./src/sources.mjs";
import { extractGoSqliFingerprint } from "./src/gosqli-extract.mjs";
import { extractDotnetSqliFingerprint } from "./src/dotnetsqli-extract.mjs";
import { extractCmdiFingerprint, cmdiWrapperCfg } from "./src/cmdi-extract.mjs";
import { extractGoCmdiFingerprint } from "./src/gocmdi-extract.mjs";
import { extractDotnetCmdiFingerprint } from "./src/dotnetcmdi-extract.mjs";
import { extractXssFingerprint, xssWrapperCfg } from "./src/xss-extract.mjs";
import { extractGoXssFingerprint } from "./src/goxss-extract.mjs";
import { extractDotnetXssFingerprint } from "./src/dotnetxss-extract.mjs";
import { extractSsrfFingerprint, ssrfWrapperCfg } from "./src/ssrf-extract.mjs";
import { extractGoSsrfFingerprint } from "./src/gossrf-extract.mjs";
import { extractDotnetSsrfFingerprint } from "./src/dotnetssrf-extract.mjs";
import { extractPathTraversalFingerprint, pathTraversalWrapperCfg } from "./src/pathtraversal-extract.mjs";
import { extractGoPathTraversalFingerprint } from "./src/gopathtraversal-extract.mjs";
import { extractDotnetPathTraversalFingerprint } from "./src/dotnetpathtraversal-extract.mjs";
import { extractCorsFingerprint } from "./src/cors-extract.mjs";
import { extractGoCorsFingerprint } from "./src/gocors-extract.mjs";
import { extractDotnetCorsFingerprint } from "./src/dotnetcors-extract.mjs";
import { extractXxeFingerprint } from "./src/xxe-extract.mjs";
import { extractDeserFingerprint, snakeyamlMajorOf } from "./src/deser-extract.mjs";
import { extractSecretFingerprint } from "./src/secret-extract.mjs";
import { extractCryptoFingerprint } from "./src/crypto-extract.mjs";
// OSS shim: the interprocedural pass is stubbed (returns empty) → the taint detectors run INTRA-function only.
import { buildWrapperRegistries, resolveImportedWrappers } from "./src/taint-interproc.mjs";
import { firewallVerdict } from "./src/gate-verdict.mjs";
import { postFindingReview, resolvePrContext, fetchPrDiff, classifyAgainstDiff, scopedBlocking, diffSummaryMarkdown, gateScopeOf } from "./src/pr-suggest.mjs";
import {
  resolveOrigin, DEFAULT_ORIGIN, classifyEnv, validVerdict, sanitizeLogLine, sanitizeFingerprint, sanitizePackFingerprints,
  parseLeak, leakFeedRow, leakText, findingLocation, buildSarif, collectPackBlocks, advisoryLevel, advisoryOrder, advisorySeverity, errMsg, CLIENT_VERSION, FINGERPRINT_VERSION, MAX_PAYLOAD_BYTES,
  validProBundleResponse, verifyBundleSig, PRO_BUNDLE_PUBKEY, runProPacks, sanitizeProFingerprints, FREE_PACK_COUNT, MAX_SARIF_RESULTS, MAX_PRO_BUNDLE_BYTES,
  githubBlobBase, stepSummaryMarkdown, emitStepSummary, uploadSarifToCodeScanning, emitOutputs, refusalLine,
  advisoryOfferOf, offerLogLine,
} from "./src/client-lib.mjs";
import { oidcRepoIsPublic, sinkFiles, prChangedPaths, prChangedRanges, selectDeepUnits, requestDeepScan, repoKind, libraryCandidates, candidateOutcomesLine, CANDIDATE_DISMISS_HINT, CANDIDATES_RANKED_NOTE, heisenFeed, splitAgainstFeed, toolingPath, prShas, isPaidVerdict, isPublicVerdict, deepScanNudge, unansweredNote, unansweredFiles } from "./src/deep-scan.mjs";
import { prHunks, validChangeReview, C_HUNK, C_REVIEW_NOTE, CPP_HUNK, CPP_REVIEW_NOTE, RUST_HUNK, RUST_REVIEW_NOTE, noticeHint, unreviewedNote, REVIEW_BAND_NOTE, reviewBandHeading } from "./src/change-review.mjs";
import { fixableHitIndex, attachFixes } from "./src/autofix.mjs";
import { aiReview, aiReviewOutput, prAllHunks, requestHostedReview, AI_REVIEW_DEFAULT_MODEL, AI_REVIEW_TIMEOUT_MS, AI_FOCUS_SYSTEM, wantsFocusedPass, focusedResult } from "./src/ai-review.mjs";
import { surfaceDelta } from "./src/surface-delta.mjs";
import { prLockfileChanges, repoLockfiles } from "./src/deps-lock.mjs";
import { queryOsv, depsOutput, addKev } from "./src/deps-osv.mjs";
import { markGoImported } from "./src/deps-reach.mjs";
import { IGNORE_FILE, parseIgnore, ignoreMatcher, readIgnoreText } from "./src/ignore.mjs";
import { EXCEPTIONS_FILE, parseExceptions, exceptionFor, readExceptionsText } from "./src/exceptions.mjs";
import { decidePurpose, purposeAdvisoryLine } from "./src/repo-purpose.mjs";
import { readRepoAggregates, applyBlockConfidence } from "./src/block-confidence.mjs";
import { deepGuard } from "./src/deep-guard.mjs";

const CODE_EXTS = /\.(py|ts|tsx|js|jsx|mjs|cjs|sql|rb|go|php|prisma|java|cs|rs|c|cc|cpp|h|hpp|kt|scala|ex|exs)$/;
const BUILD_FILES = /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?|libs\.versions\.toml)$/;
const TIMEOUT_MS = 20_000;

const ghWarn = (msg) => console.log(`::warning title=slopGrade Firewall::${sanitizeLogLine(msg)}`);
const line = (msg) => console.log(sanitizeLogLine(msg));

async function timedFetch(url, opts) {
  return fetch(url, { ...opts, signal: AbortSignal.timeout(TIMEOUT_MS) });
}

/** Read a response body to a string with a HARD byte cap — a compromised/oversized pro-bundle response must not OOM the
 *  runner (res.json() buffers unbounded). Streams the body and aborts past `maxBytes`; falls back to text() if no stream. */
async function readCappedText(res, maxBytes) {
  const reader = res.body && typeof res.body.getReader === "function" ? res.body.getReader() : null;
  if (!reader) { const t = await res.text(); if (Buffer.byteLength(t, "utf8") > maxBytes) throw new Error("response exceeds size cap"); return t; }
  const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { try { await reader.cancel(); } catch { /* ignore */ } throw new Error("response exceeds size cap"); }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Mint the zero-secret OIDC token for `origin` as audience. Returns null on any failure (caller fails open). */
async function mintOidc(env, origin) {
  const url = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const tok = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  const r = await timedFetch(`${url}&audience=${encodeURIComponent(origin)}`, { headers: { authorization: `Bearer ${tok}` } });
  if (!r.ok) { ghWarn(`OIDC token refused (HTTP ${r.status}).`); return null; }
  return (await r.json()).value ?? null;
}

/** POST the payload with one backoff retry on a transient 5xx / network error. Returns the parsed body or null. */
async function postVerdict(origin, body) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await timedFetch(`${origin}/api/ci/isolation`, {
        method: "POST", headers: { "content-type": "application/json" }, body,
      });
      if (res.ok) return await res.json();
      if (res.status >= 500 && attempt === 0) { await new Promise((r) => setTimeout(r, 750)); continue; }
      // Say WHY (e.g. 402 account-locked → the server's reactivation message), never only the status. A body that is
      // not JSON keeps the generic line. Still fail-open: no verdict, exit 0 (unless --strict).
      const detail = await res.json().catch(() => null);
      ghWarn(refusalLine(res.status, detail));
      return null;
    } catch (e) {
      if (attempt === 0) { await new Promise((r) => setTimeout(r, 750)); continue; }
      ghWarn(`server call failed (${errMsg(e)}) — no verdict.`);
      return null;
    }
  }
  return null;
}

/**
 * PRO extractors — the paid half of the catalogue (client ≥ 0.7.0). The server judges ~120 detector packs ; this
 * client ships the extractors for 22. A repo that proves (OIDC) it is paid-entitled receives the closed-source
 * extractors for the rest from /api/ci/pro-extractors and runs them HERE, in the runner — the source still never
 * leaves, only fingerprints do (sanitizeProFingerprints is the egress boundary, `--print-payload` shows exactly it).
 * fetch → verify (bounded, sha256) → load from a temp file → run over the pro walk set → sanitize. Every failure path
 * degrades to the free packs with a warning — a pro hiccup never costs the verdict. A free repo gets 402, silently.
 */
async function loadProPacks(origin, oidcToken, root, rel, isIgnored = () => false) {
  const none = (note) => ({ wire: {}, packCount: 0, version: null, note });
  // The pro bundle is closed-source code EXECUTED in the runner (import). Fetch it ONLY from the canonical origin — a
  // custom origin (staging, or an attacker who set SLOPGRADE_ALLOW_CUSTOM_ORIGIN) must never hand us code to run.
  if (origin !== DEFAULT_ORIGIN) return none(" (free tier — pro extractors only from the canonical origin)");
  let res;
  try {
    res = await timedFetch(`${origin}/api/ci/pro-extractors`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ oidcToken }) });
  } catch (e) { ghWarn(`pro extractors unreachable (${errMsg(e)}) — running the ${FREE_PACK_COUNT} free packs.`); return none(" (free tier — pro extractors unreachable)"); }
  if (res.status === 402) return none(" (free tier)");
  if (!res.ok) { ghWarn(`pro extractors refused (HTTP ${res.status}) — running the ${FREE_PACK_COUNT} free packs.`); return none(" (free tier — pro extractors refused)"); }
  // Bound the RAW body BEFORE parsing (res.json() is unbounded → an oversized/compromised response could OOM the runner).
  let j;
  try {
    const cap = MAX_PRO_BUNDLE_BYTES + 65_536; // the bundle cap + a little JSON-envelope slack
    const cl = Number(res.headers && typeof res.headers.get === "function" ? res.headers.get("content-length") : NaN);
    if (Number.isFinite(cl) && cl > cap) throw new Error(`content-length ${cl} exceeds cap`);
    j = JSON.parse(await readCappedText(res, cap));
  } catch (e) { ghWarn(`pro extractors: oversized or malformed response (${errMsg(e)}) — running the free packs.`); return none(" (free tier — pro extractors malformed)"); }
  const check = validProBundleResponse(j, (s) => createHash("sha256").update(s).digest("hex"));
  if (!check.ok) { ghWarn(`pro extractors rejected (${check.reason}) — running the ${FREE_PACK_COUNT} free packs.`); return none(" (free tier — pro extractors rejected)"); }
  // AUTHENTICITY (not just integrity) : when a pinned public key is configured, the bundle MUST carry a valid Ed25519
  // signature over its bytes — a compromised server / CA-valid MITM can match its own sha256 but cannot forge this.
  // An unsigned/invalid bundle is NEVER written or imported ; we degrade to the free packs. Empty pinned key = signing
  // not yet activated → skipped (unchanged behavior) until the public key is pinned in client-lib.
  if (PRO_BUNDLE_PUBKEY) {
    const sig = verifyBundleSig(j.bundle, j.sig, PRO_BUNDLE_PUBKEY);
    if (!sig.ok) { ghWarn(`pro extractors signature ${sig.reason} — NOT executing the untrusted bundle ; running the ${FREE_PACK_COUNT} free packs.`); return none(" (free tier — pro extractors unsigned/untrusted)"); }
  }
  // Write to a PRIVATE (0700) unique temp dir with the EXCLUSIVE flag (no symlink-follow, no clobber), import, then
  // remove the dir — closes the predictable-name symlink/TOCTOU race on shared self-hosted runners.
  let mod, dir;
  try {
    dir = mkdtempSync(join(tmpdir(), "slopgrade-pro-"));
    const file = join(dir, "bundle.mjs");
    writeFileSync(file, j.bundle, { encoding: "utf8", flag: "wx" });
    mod = await import(pathToFileURL(file).href);
  } catch (e) { ghWarn(`pro extractors failed to load (${errMsg(e)}) — running the free packs.`); return none(" (free tier — pro extractors failed to load)"); }
  finally { if (dir) { try { rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort cleanup */ } } }
  const packs = Array.isArray(mod?.PRO_PACKS) ? mod.PRO_PACKS : [];
  // The pro walk set adds the infra formats (yaml/tf/json/Dockerfile…) the free CODE_EXTS walk never reads.
  const proFiles = (mod?.PRO_WALK_EXTS instanceof RegExp ? walk(root, mod.PRO_WALK_EXTS) : walk(root, CODE_EXTS)).filter((f) => !isIgnored(rel(f)));
  const prepare = typeof mod?.PRO_PREPARE === "function" ? mod.PRO_PREPARE : undefined;   // per-repo pre-pass (optional)
  // The bundle has no tree-sitter runtime of its own : lend it this one. An older bundle has no hook, and a failure here
  // only leaves the bundle's tree rules silent.
  try { mod?.PRO_ADOPT_IR?.({ parseFile, irReady }); } catch { /* line rules keep working */ }
  const { wire, errors } = runProPacks(packs, proFiles, { read: (f) => readFileSync(f, "utf8"), rel, prepare });
  if (errors > 0) ghWarn(`${errors} pro extractor call(s) threw and were skipped.`);
  return { wire: sanitizeProFingerprints(wire), packCount: packs.length, version: String(j.version), note: ` (paid · pro extractors ${sanitizeLogLine(String(j.version), 40)})` };
}

/** The one line a PUBLIC repo reads when the deep scan runs by default (deep-scan: "auto"): what leaves, and the opt-out. */
export const DEEP_AUTO_NOTICE = (files, hunks) =>
  `deep scan is on by default for this public repo: the source of ${files} sink-bearing file(s)`
  + `${hunks ? ` and ${hunks} PR hunk(s)` : ""} is sent to slopGrade's hosted engine (never stored). `
  + `To keep all source in the runner, set deep-scan: "false".`;

const HELP = `slopGrade Firewall — CI leak detection (free tier: 10 flagship classes · paid repos: the full catalogue, extracted in your runner)
Usage: node isolation-gate.mjs [--gate] [--strict] [--print-payload] [--sarif <path>] [--deep-scan [--deep-scan-block] [--block-confidence] [--library-mode] [--change-review]] [--help]
  --gate           block (exit 1) on a reliable hard leak in an entitled repo (default: advisory, never blocks) ;
                   on a pull request, only what the PR introduced counts (pre-existing debt is reported, never blocks)
  --strict         with --gate, fail CLOSED (exit 1) when no server verdict is available (default: fail open)
  --print-payload  print the exact structural fingerprint that would be sent, then exit (audit what leaves the runner)
  --sarif <path>   also write a SARIF report of the leaks (upload with github/codeql-action/upload-sarif)
  --deep-scan      OPT-IN, paid or public repos: ALSO send the SOURCE of the sink-bearing files (≤ 80) to the hosted taint engine
                   (heisen). The only mode where code leaves the runner; --print-payload lists the files. Advisory.
  --deep-scan-auto  with --deep-scan: the Action default (deep-scan: "auto"). Source is sent only when the repo is
                   PUBLIC (the runner's OIDC claim) ; a private repo sends nothing, and a paid one is invited to opt in.
  --deep-scan-block  OPT-IN, with --deep-scan and --gate: a NEW deep-scan finding (one no pack reported) BLOCKS the build.
  --block-confidence  OPT-IN, default OFF: send three repository aggregates with --deep-scan; valid advisory scores
                   below the engine threshold stay warnings. Missing or malformed metadata keeps existing blocking.
  --library-mode   OPT-IN, with --deep-scan, PACKAGE repos only: also list library-tier candidates (a public function's
                   parameter reaching a sink) as notices to triage - never findings, never blocking.
                   Block precision: ~94% on benchmark code, ≥78% on real-world CVE code (~1 false block in 4-5);
                   on 52,534 ordinary open-source pull requests it blocked 143, 43 of them for a real flaw — off by default.
  --change-review  OPT-IN, with --deep-scan, pull requests only: ALSO send the PR's diff hunks (changed lines + 3 lines of
                   context, ≤ 64) to the diff-reading 55M, which lists the changes likely to WEAKEN security (a removed
                   check). Notices to triage, never blocking. Held-out: 36% of security fixes undone caught at 0.23% false alarms
                   per hunk; on real CVE-introducing commits, 19% of commits flagged vs 2.1% of ordinary commits, the note on the
                   buggy hunk in 3.9% (CVE commits are large, so a commit-level rate is mostly size).
  --ai-review      OPT-IN, pull requests only (model FW_AI_REVIEW_MODEL, default ${AI_REVIEW_DEFAULT_MODEL}): a reasoning
                   model reads EVERY PR hunk and lists the changes that introduce a flaw. Notices, never blocking.
                   With FW_AI_REVIEW_KEY: your runner → your provider, nothing passes through slopGrade. Without a key, on
                   a PAID slot: the hunks go to slopGrade, which runs the default model with its key and drops them.
  --dependency-scan  the Action default: the package versions a pull request adds to a lockfile (on a schedule / push /
                   manual run: every pinned version) are checked against OSV from the runner. Warnings, never blocking.
  --dependency-scan-all  with --dependency-scan: annotate every version that has an advisory (Action input
                   dependency-severity: "all"). Default: only KEV-listed, or non-dev with HIGH / CRITICAL or unrated.
  --library-mode-auto  with --library-mode: the Action default ("auto"). An application repo is not told that library
                   mode does not apply to it.
  --change-review-auto  with --change-review: the Action default ("auto"). A push run or a free repo is not told that
                   nothing was reviewed.
  --no-fix         do not post the one-click « Commit suggestion » fixes (Action input fix: "off").
  --help           show this help
Exit codes: 1 only on a gate-blocked verdict (or --strict with no verdict); 0 otherwise (fail open).`;
const KNOWN_FLAGS = new Set(["--gate", "--strict", "--print-payload", "--help", "--sarif", "--deep-scan", "--deep-scan-auto", "--deep-scan-block", "--block-confidence", "--library-mode", "--library-mode-auto", "--change-review", "--change-review-auto", "--no-fix", "--ai-review", "--dependency-scan", "--dependency-scan-all"]);

export async function main(argv = [], env = process.env) {
  if (argv.includes("--help")) { console.log(HELP); return 0; }
  const sarifIdx = argv.indexOf("--sarif");
  const sarifPath = sarifIdx >= 0 ? argv[sarifIdx + 1] : null;
  for (const a of argv) if (a.startsWith("-") && !KNOWN_FLAGS.has(a)) console.log(`::warning title=slopGrade Firewall::unknown flag ${sanitizeLogLine(a)} ignored (see --help).`);
  const gateMode = argv.includes("--gate");
  const strict = argv.includes("--strict");
  const printPayload = argv.includes("--print-payload");
  const deepScan = argv.includes("--deep-scan");
  // The Action default (deep-scan: "auto", 0.13.1): on for a PAID repo, silent for every other one — a free repo would
  // otherwise read « deep scan is a paid feature » on every run of a default it never chose.
  const deepAuto = deepScan && argv.includes("--deep-scan-auto");
  const deepBlock = deepScan && argv.includes("--deep-scan-block");
  const blockConfidence = deepScan && argv.includes("--block-confidence");
  const libraryMode = deepScan && argv.includes("--library-mode");
  const libraryAuto = libraryMode && argv.includes("--library-mode-auto");
  const changeReview = deepScan && argv.includes("--change-review");
  const changeAuto = changeReview && argv.includes("--change-review-auto");
  const noFix = argv.includes("--no-fix"); // one-click fix suggestions are ON by default (input `fix: off` opts out)
  if (argv.includes("--deep-scan-block") && !deepScan) console.log("::warning title=slopGrade Firewall::--deep-scan-block has no effect without --deep-scan (deep-scan: \"true\").");
  if (argv.includes("--change-review") && !deepScan) console.log("::warning title=slopGrade Firewall::--change-review has no effect without --deep-scan (deep-scan: \"true\").");
  const root = env.GITHUB_WORKSPACE || process.cwd();
  const noVerdict = () => (strict && gateMode ? 1 : 0);

  // Fail-safe outputs sentinel — emitted BEFORE any no-verdict early return, so a downstream step reading
  // `steps.firewall.outputs.blocked` never sees an EMPTY string (which `!= 'true'` would treat as "not blocked" even
  // when the gate failed CLOSED under --strict and exited 1). `blocked` here mirrors the no-verdict exit code
  // (strict+gate ⇒ 1 ⇒ true). The happy path re-emits the REAL values at the decision — GITHUB_OUTPUT: last write wins.
  emitOutputs(env, {
    verdict: "no-verdict", blocked: strict && gateMode,
    "hard-leaks": "", "blocking-findings": "", conformance: "", entitled: "", "sarif-uploaded": false,
  }, appendFileSync);

  // 0. AI review (opt-in) — never blocks ; every failure prints one warning (fail open).
  //    WITH ai-review-key: runs here, on its own (no slopGrade verdict needed) — your runner → your provider.
  //    WITHOUT a key: the hunks wait for step 5c, which asks slopGrade to run it on a paid slot (needs the OIDC proof).
  let aiHostedHunks = null;
  const printAiReview = (r, model) => {
    const out = aiReviewOutput(r, model);
    for (const n of out.notices) console.log(n);
    for (const l of out.lines) line(l);
    if (out.warn) ghWarn(out.lines[0]);
  };
  if (argv.includes("--ai-review")) {
    const isPr = env.GITHUB_EVENT_NAME === "pull_request" || env.GITHUB_EVENT_NAME === "pull_request_target";
    if (isPr) {
      const gitAi = (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 64 * 1024 * 1024 });
      const readEventAi = () => JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
      const hunks = prAllHunks(env, readEventAi, gitAi);
      const model = (env.FW_AI_REVIEW_MODEL || "").trim() || AI_REVIEW_DEFAULT_MODEL;
      const key = (env.FW_AI_REVIEW_KEY || "").trim();
      if (!hunks) printAiReview({ error: "git could not diff the PR base", sent: [], skipped: 0 }, model);
      else if (key) {
        const first = await aiReview({ key, model, hunks });
        printAiReview(first, model);
        // Entry-point pass (0.17.0): a PR that adds a route / handler and got no first-pass flag at 0.5 gets a second,
        // focused call (authentication, ownership, input bound, rate) — the condition it was measured in. The hosted path
        // runs the same check at step 5c, and the server re-checks it.
        if (wantsFocusedPass(surfaceDelta(hunks), first)) printAiReview(focusedResult(await aiReview({ key, model, hunks, system: AI_FOCUS_SYSTEM })), model);
      } else aiHostedHunks = hunks;
    }
  }

  // 0b. Dependency scan (0.18.0, default on) — matched against OSV from the runner (src/deps-osv.mjs), CISA KEV first.
  //     On a pull request: the versions this PR ADDS to a lockfile. On a schedule / push / manual run: every version the
  //     lockfiles pin (the monitor: an advisory published after a merge). Public-registry {name, version} only; never blocking.
  if (argv.includes("--dependency-scan")) {
    const prs = prShas(env, () => JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")));
    const gitDeps = (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 256 * 1024 * 1024 });
    const readDeps = (p) => readFileSync(join(root, p), "utf8");
    const ctx = { owner: String(env.GITHUB_REPOSITORY || "").split("/")[0] };
    const monitor = !prs && ["schedule", "push", "workflow_dispatch"].includes(env.GITHUB_EVENT_NAME);
    const sets = prs ? prLockfileChanges(gitDeps, readDeps, prs.base, ctx).map((x) => ({ path: x.path, deps: x.introduced }))
      : monitor ? repoLockfiles(gitDeps, readDeps, ctx) : [];
    for (const { path, deps } of sets) {
      if (!deps.length) continue;
      // Go: does the repository's own code import an affected package? (src/deps-reach.mjs, READ-DEPS-6; a raise, never a hide)
      const listGo = () => gitDeps(["ls-files", "-z", "--", "*.go"]).split("\0").filter(Boolean);
      const r = markGoImported(await addKev(await queryOsv(deps)), listGo, readDeps);
      const out = depsOutput(path, r, { scope: prs ? "pr" : "repo", all: argv.includes("--dependency-scan-all") });
      for (const n of out.notices) console.log(n);
      for (const l of out.lines) line(l);
      if (out.warn) ghWarn(out.lines[0]);
    }
  }

  // 1. LOCAL — the structural fingerprint (file contents never leave). Wrapped so a crafted repo (symlink cycle)
  //    that makes extraction throw routes through noVerdict(), NOT the entrypoint catch (which fails OPEN).
  let fingerprint;
  let files = [];
  let sqliFingerprint, goSqliFingerprint, dotnetSqliFingerprint;
  let cmdiFingerprint, goCmdiFingerprint, dotnetCmdiFingerprint;
  let xssFingerprint, goXssFingerprint, dotnetXssFingerprint;
  let ssrfFingerprint, goSsrfFingerprint, dotnetSsrfFingerprint;
  let pathTraversalFingerprint, goPathTraversalFingerprint, dotnetPathTraversalFingerprint;
  let corsFingerprint, goCorsFingerprint, dotnetCorsFingerprint;
  let xxeFingerprint, deserFingerprint, secretFingerprint, cryptoFingerprint;
  const rel = (f) => { const nf = f.replace(/\\/g, "/"), nr = root.replace(/\\/g, "/").replace(/\/+$/, ""); return nf.startsWith(nr + "/") ? nf.slice(nr.length + 1) : nf.split("/").slice(-2).join("/"); };
  // `.slopgradeignore` — on a pull request read from the BASE branch (a PR cannot exempt its own files) ; see src/ignore.mjs.
  const ignoreSrc = readIgnoreText(env,
    (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 1024 * 1024 }),
    (p) => readFileSync(join(root, p), "utf8"));
  const ignore = parseIgnore(ignoreSrc.text);
  const isIgnored = ignoreMatcher(ignore.patterns);
  // `.slopgrade-exceptions` — one finding accepted until a date by a named owner (src/exceptions.mjs) ; read like the
  // ignore file (the BASE branch on a pull request). Expired and refused entries are named in the log.
  const excSrc = readExceptionsText(env,
    (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 1024 * 1024 }),
    (p) => readFileSync(join(root, p), "utf8"));
  const exceptions = parseExceptions(excSrc.text);
  // A PR run reads the BASE branch copy : when it is unreadable but the checkout has one, say why it does not apply
  // (not merged yet, or a shallow checkout) instead of a silent block (judge review, Werner Vogels).
  if (excSrc.source === "base" && excSrc.text === null) {
    try { readFileSync(join(root, EXCEPTIONS_FILE), "utf8"); line(`slopGrade Firewall: ${EXCEPTIONS_FILE} is not read from this PR — it applies once merged into the base branch (and needs actions/checkout fetch-depth: 0).`); } catch { /* no file at all */ }
  }
  for (const e of exceptions.expired) ghWarn(`${EXCEPTIONS_FILE}: the exception for ${e.target} ${e.path}${e.line ? `:${e.line}` : ""} expired on ${e.until} (owner ${e.owner}) — the finding blocks again.`);
  for (const r of exceptions.refused) ghWarn(`${EXCEPTIONS_FILE}: refused « ${r.line} » — ${r.why}.`);
  let exceptedBlocking = 0;
  let ignoredCount = 0;
  // Repository purpose (src/repo-purpose.mjs) — a course / lab / CTF / offensive-tool repo gets ADVISORY pack + Deep Scan
  // blocks. Gate mode only (nothing blocks otherwise). On a pull request everything is read from the BASE branch, so a PR
  // cannot reclassify its own repo ; a failure to classify is « product » (blocking unchanged).
  let purpose = { purpose: "product", why: "", override: false };
  if (gateMode) {
    try {
      purpose = decidePurpose(env,
        (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 2 * 1024 * 1024 }),
        (p) => readFileSync(join(root, p), "utf8"),
        () => readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name));
    } catch { /* product */ }
  }
  const purposeAdvisory = purpose.purpose !== "product";
  if (purpose.override) line(`slopGrade Firewall: ${sanitizeLogLine(purpose.why)} — blocking stays on.`);
  try {
    // SQL injection on the syntax tree for Python / JS / TS (src/sqli-best.mjs) — the vendored runtime ; any failure
    // keeps the line reader for every file.
    try { const vr = vendoredRuntime(); if (vr) await initIr(undefined, vr); } catch { /* line reader */ }
    // Opt-in untrusted sources (Action input `untrusted-inputs`, e.g. "cli,queue") : off unless this repo asks.
    const optIn = setOptInSources(env.FW_UNTRUSTED_INPUTS);
    if (optIn.length) line(`slopGrade Firewall: extra untrusted sources on for this repo : ${optIn.join(", ")}.`);
    const unknownInputs = optInTokens(env.FW_UNTRUSTED_INPUTS).filter((t) => !optIn.includes(t));
    if (unknownInputs.length) ghWarn(`untrusted-inputs : ignored ${unknownInputs.join(", ")} — the known values are cli and queue.`);
    const walked = walk(root, CODE_EXTS);
    files = walked.filter((f) => !isIgnored(rel(f)));
    ignoredCount = walked.length - files.length;
    // The repo's SnakeYAML major, from its build files (2.x rejects global tags by default — src/deser-extract.mjs).
    const deserCtx = { snakeyamlMajor: snakeyamlMajorOf(walk(root, BUILD_FILES).filter((f) => !isIgnored(rel(f)))
      .flatMap((f) => { try { return [{ path: rel(f), text: readFileSync(f, "utf8") }]; } catch { return []; } })) };
    fingerprint = sanitizeFingerprint(buildFingerprint(files, root));
    sqliFingerprint = { files: [] }; goSqliFingerprint = { files: [] }; dotnetSqliFingerprint = { files: [] };
    cmdiFingerprint = { files: [] }; goCmdiFingerprint = { files: [] }; dotnetCmdiFingerprint = { files: [] };
    xssFingerprint = { files: [] }; goXssFingerprint = { files: [] }; dotnetXssFingerprint = { files: [] };
    ssrfFingerprint = { files: [] }; goSsrfFingerprint = { files: [] }; dotnetSsrfFingerprint = { files: [] };
    pathTraversalFingerprint = { files: [] }; goPathTraversalFingerprint = { files: [] }; dotnetPathTraversalFingerprint = { files: [] };
    corsFingerprint = { files: [] }; goCorsFingerprint = { files: [] }; dotnetCorsFingerprint = { files: [] };
    xxeFingerprint = { files: [] }; deserFingerprint = { files: [] }; secretFingerprint = { files: [] }; cryptoFingerprint = { files: [] };
    // Cross-file taint registries — OSS shim returns {} so every resolveImportedWrappers() below is an empty Map
    // (the taint detectors degrade to intra-function; the interprocedural pass is the hosted product).
    const xfileRegs = buildWrapperRegistries((function* () {
      for (const f of files) { let t; try { t = readFileSync(f, "utf8"); } catch { continue; } yield { path: rel(f), text: t }; }
    })(), { ssrf: ssrfWrapperCfg, sqli: sqliWrapperCfg, cmdi: cmdiWrapperCfg, pt: pathTraversalWrapperCfg, xss: xssWrapperCfg });
    for (const f of files) {
      let t; try { t = readFileSync(f, "utf8"); } catch { continue; }
      const r = rel(f);
      const sqf = extractSqliFingerprintBest(t, r, resolveImportedWrappers(t, r, xfileRegs.sqli)); if (sqf.hits.length) sqliFingerprint.files.push(sqf);
      const gqf = extractGoSqliFingerprint(t, r); if (gqf.hits.length) goSqliFingerprint.files.push(gqf);
      const dqf = extractDotnetSqliFingerprint(t, r); if (dqf.hits.length) dotnetSqliFingerprint.files.push(dqf);
      const mf = extractCmdiFingerprint(t, r, resolveImportedWrappers(t, r, xfileRegs.cmdi)); if (mf.hits.length) cmdiFingerprint.files.push(mf);
      const gxf = extractGoCmdiFingerprint(t, r); if (gxf.hits.length) goCmdiFingerprint.files.push(gxf);
      const ncf = extractDotnetCmdiFingerprint(t, r); if (ncf.hits.length) dotnetCmdiFingerprint.files.push(ncf);
      const xsf = extractXssFingerprint(t, r, resolveImportedWrappers(t, r, xfileRegs.xss)); if (xsf.hits.length) xssFingerprint.files.push(xsf);
      const gxsf = extractGoXssFingerprint(t, r); if (gxsf.hits.length) goXssFingerprint.files.push(gxsf);
      const dxsf = extractDotnetXssFingerprint(t, r); if (dxsf.hits.length) dotnetXssFingerprint.files.push(dxsf);
      const srf = extractSsrfFingerprint(t, r, resolveImportedWrappers(t, r, xfileRegs.ssrf)); if (srf.hits.length) ssrfFingerprint.files.push(srf);
      const gsf = extractGoSsrfFingerprint(t, r); if (gsf.hits.length) goSsrfFingerprint.files.push(gsf);
      const nsf = extractDotnetSsrfFingerprint(t, r); if (nsf.hits.length) dotnetSsrfFingerprint.files.push(nsf);
      const pf = extractPathTraversalFingerprint(t, r, resolveImportedWrappers(t, r, xfileRegs.pt)); if (pf.hits.length) pathTraversalFingerprint.files.push(pf);
      const gpf = extractGoPathTraversalFingerprint(t, r); if (gpf.hits.length) goPathTraversalFingerprint.files.push(gpf);
      const dpf = extractDotnetPathTraversalFingerprint(t, r); if (dpf.hits.length) dotnetPathTraversalFingerprint.files.push(dpf);
      const cof = extractCorsFingerprint(t, r); if (cof.hits.length) corsFingerprint.files.push(cof);
      const gcof = extractGoCorsFingerprint(t, r); if (gcof.hits.length) goCorsFingerprint.files.push(gcof);
      const dcof = extractDotnetCorsFingerprint(t, r); if (dcof.hits.length) dotnetCorsFingerprint.files.push(dcof);
      const xf = extractXxeFingerprint(t, r); if (xf.hits.length) xxeFingerprint.files.push(xf);
      const df = extractDeserFingerprint(t, r, deserCtx); if (df.hits.length) deserFingerprint.files.push(df);
      const sf = extractSecretFingerprint(t, r); if (sf.hits.length) secretFingerprint.files.push(sf);
      const cf = extractCryptoFingerprint(t, r); if (cf.hits.length) cryptoFingerprint.files.push(cf);
    }
  } catch (e) {
    ghWarn(`could not scan the repo (${errMsg(e)}) — no verdict.`);
    return noVerdict();
  }
  if (ignore.kept.length) line(`slopGrade Firewall: ${IGNORE_FILE} (${ignoreSrc.source === "base" ? "read from the base branch" : "read from the checkout"}) — ${ignore.kept.length} pattern(s), ${ignoredCount} file(s) not scanned.`);
  if (ignore.refused.length) ghWarn(`${IGNORE_FILE}: ${ignore.refused.length} pattern(s) refused (match-everything, negation or too long): ${ignore.refused.slice(0, 5).join(" ")}`);

  const packFingerprints = {
    sqliFingerprint, goSqliFingerprint, dotnetSqliFingerprint,
    cmdiFingerprint, goCmdiFingerprint, dotnetCmdiFingerprint,
    xssFingerprint, goXssFingerprint, dotnetXssFingerprint,
    ssrfFingerprint, goSsrfFingerprint, dotnetSsrfFingerprint,
    pathTraversalFingerprint, goPathTraversalFingerprint, dotnetPathTraversalFingerprint,
    corsFingerprint, goCorsFingerprint, dotnetCorsFingerprint,
    xxeFingerprint, deserFingerprint, secretFingerprint, cryptoFingerprint,
  };
  // Egress boundary: rebuild the pack fingerprints by whitelist (the twin of sanitizeFingerprint above), so what
  // leaves the runner is PROVABLE — a future extractor bug can't grow a source-bearing hit field. This is exactly
  // what --print-payload shows AND what is POSTed, so the audit and the wire agree byte-for-byte.
  const wirePacks = sanitizePackFingerprints(packFingerprints);
  // OPT-IN deep scan: the files that WOULD leave (source), chosen from the sink-bearing files only. Computed up front so
  // --print-payload can list them — the audit promise extends to the one mode that sends code. On a pull request the
  // files it changed go first (read locally from git — no network, so the printed list is the sent list).
  const prEvent = () => JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8"));
  const git = (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15_000, maxBuffer: 16 * 1024 * 1024 });
  const prFiles = deepScan ? prChangedPaths(env, prEvent, git) : null;
  // PR-scoped analysis (0.10.11): each PR file also carries the line ranges it changed — line numbers only, never more
  // source — so the engine analyses the functions the PR touched (and their callers), not the whole file again.
  const prRanges = prFiles ? prChangedRanges(env, prEvent, git) : null;
  const deep = deepScan ? selectDeepUnits(files.map(rel), (p) => readFileSync(join(root, p), "utf8"), sinkFiles(packFingerprints), prFiles ?? [], prRanges) : null;
  let repoAggregates = null;
  if (blockConfidence) {
    try { repoAggregates = readRepoAggregates(root, env.GITHUB_REPOSITORY); }
    catch (error) { ghWarn(`block confidence context unavailable (${errMsg(error)}) — existing Deep Scan blocking retained.`); }
  }
  // Library mode: only for a checkout that IS a published package (manifest-only, local) — an application never asks.
  const libKind = libraryMode ? repoKind((rel) => { try { return readFileSync(join(root, rel), "utf8"); } catch { return null; } },
    () => { try { return readdirSync(root, { withFileTypes: true }).filter((e) => e.isDirectory() && !e.name.startsWith(".")).map((e) => e.name); } catch { return []; } }) : null;
  // Change review (0.10.13): the PR's own diff hunks, read locally like the ranges — listed by --print-payload too.
  const change = changeReview ? prHunks(env, prEvent, git) : null;
  const deepAudit = deep ? { deepScan: { note: "SOURCE of these files is sent (--deep-scan ; the Action default \"auto\") — only when the server confirms this repo is paid or public ; the auto default covers public repos only", files: deep.units.map((u) => u.path), chars: deep.chars, skipped: deep.skipped, fromPr: deep.fromPr, scopedToPrLines: deep.scoped, ...(libKind ? { libraryMode: libKind.kind === "library", repoKind: libKind.why } : {}),
    ...(repoAggregates ? { blockConfidence: repoAggregates } : {}),
    ...(change ? { changeReview: { note: "these PR hunks (changed lines + 3 lines of context) are sent (--change-review ; the Action default \"auto\", paid repos only)", hunks: change.hunks.map((h) => `${h.path}:${h.newStart}`), skipped: change.skipped } } : {}) } } : {};

  // 2. EXFILTRATION guard — a custom origin would mint a token for an attacker audience. Run DRY unless opted in.
  const { origin, blocked } = resolveOrigin(env);
  // 3. Environment — distinguish the three cases (the #1 support ticket is a forgotten id-token permission).
  const envState = classifyEnv(env);
  const sha = env.GITHUB_SHA || "";
  // --print-payload : outside a server-reachable context it prints the free payload and exits WITHOUT contacting the
  // server (as always). Inside CI it also asks for the pro extractors first (a paid repo runs ~100 more packs), so the
  // printed payload stays byte-for-byte what the POST would carry — the audit promise holds on the paid tier too.
  const serverReachable = !blocked && envState === "ci-ready" && !!sha;
  if (printPayload && !serverReachable) { console.log(JSON.stringify({ fingerprint, ...wirePacks, ...deepAudit }, null, 2)); return 0; }
  if (blocked) {
    // A dry run is a NO-VERDICT path: --strict must fail closed here too (it promised "exit 1 when no verdict").
    ghWarn(`custom SLOPGRADE_ORIGIN (${origin}) — running DRY: no token minted, nothing uploaded. Set SLOPGRADE_ALLOW_CUSTOM_ORIGIN=1 to allow.`);
    return noVerdict();
  }
  if (envState === "no-ci") {
    line(`slopGrade Firewall: outside GitHub CI — local fingerprint only (${fingerprint.queries.length} queries), no server verdict.`);
    return 0;
  }
  if (envState === "missing-permission") {
    ghWarn("no OIDC token — the workflow is missing `id-token: write`. Add the permissions block printed below.");
    line("");
    line("  permissions:");
    line("    id-token: write");
    line("    contents: read");
    line("");
    return noVerdict();
  }
  if (!sha) { ghWarn("GITHUB_SHA missing — cannot request a verdict."); return noVerdict(); }

  // 4. Mint OIDC (time-bounded).
  let oidcToken;
  try { oidcToken = await mintOidc(env, origin); }
  catch (e) { ghWarn(`OIDC unavailable (${errMsg(e)}).`); return noVerdict(); }
  if (!oidcToken) return noVerdict();

  // 4b. PRO extractors — a PAID repo receives the closed-source extractors for the rest of the catalogue and runs them
  //     here (the source still never leaves) ; a free repo gets 402 and keeps its free packs. Fail-open, always.
  const pro = await loadProPacks(origin, oidcToken, root, rel, isIgnored);
  const wireAll = { ...pro.wire, ...wirePacks }; // the public extractors win on a key collision (never expected)
  // The coverage line — printed on EVERY run, clean or not : a run that scanned N files with P packs and found nothing
  // must be distinguishable from a run that scanned nothing (release-audit B-P1-7).
  line(`slopGrade Firewall: ${FREE_PACK_COUNT + pro.packCount} detector packs${pro.note} · ${files.length} files scanned.`);
  if (printPayload) { console.log(JSON.stringify({ fingerprint, ...wireAll, ...deepAudit }, null, 2)); return 0; }

  // 5. POST (time-bounded; body size-capped).
  const body = JSON.stringify({ oidcToken, sha, fingerprint, ...wireAll, clientVersion: CLIENT_VERSION, fingerprintVersion: FINGERPRINT_VERSION, ...(pro.version ? { proVersion: pro.version } : {}) });
  if (Buffer.byteLength(body, "utf8") > MAX_PAYLOAD_BYTES) {
    ghWarn(`fingerprint exceeds ${Math.round(MAX_PAYLOAD_BYTES / 1024 / 1024)}MB — skipping upload for this run.`);
    return noVerdict();
  }
  const v = await postVerdict(origin, body);
  if (v === null) return noVerdict();
  if (!validVerdict(v)) { ghWarn("malformed verdict from server — treating as no verdict."); return noVerdict(); }
  // 0.11.0 — the server says WHY an advisory private repo does not block and who acts (a Team member asks the owner ;
  // a free account sees the Team plan). Validated once (links only on `origin`) ; null on an older server.
  const offer = advisoryOfferOf(v, origin);

  // F1 (2026-09-14) — SILENT DOWNGRADE guard. loadProPacks returns silently (" (free tier)") on a 402, which is correct
  // for a genuinely-free repo. But if the server's verdict says this repo IS entitled (`gateEntitled`) while the pro
  // bundle did NOT load (pro.packCount === 0), the entitlement chain broke (livemode drift / unassigned slot / unlinked
  // repo) and a PAYING customer is silently getting only the free packs. We KNOW it's paid here, so say so LOUDLY.
  // « Paid » = gateLevel "paid" (isPaidVerdict): `gateEntitled` is ALSO true for public and free-oss repos, which never
  // get the pro bundle — keying on it told every public repo « this repo is PAID » on every run.
  const paid = isPaidVerdict(v);
  if (paid && pro.packCount === 0) {
    ghWarn(`this repo is PAID (entitled) but the pro extractors did not load — you are getting only the ${FREE_PACK_COUNT} free packs, not the full catalogue. Check the repo's slot assignment + plan at ${origin}/ci (or re-run — a transient server error also lands here).`);
  }
  // A paid private repo that has not opted into the deep scan hears about it where it already looks — the CI log.
  // On "auto" a private repo sends nothing, paid or not (Jeff 2026-11-04) : private code leaves only on an explicit opt-in.
  const autoHeld = deepAuto && !oidcRepoIsPublic(oidcToken);
  const nudge = deepScanNudge({ deepScan: deepScan && !autoHeld, paid });
  if (nudge) console.log(`::notice title=slopGrade Firewall::${sanitizeLogLine(nudge)}`);

  // 5b. OPT-IN deep scan (heisen taint engine) — source only ever goes to the CANONICAL origin, like the pro bundle
  //     only ever comes from it. Fail-open on every path: a deep-scan hiccup never touches the verdict above.
  let deepRows = [], deepLine = null, deepUnanswered = "", deepBlocking = 0, libRows = [], libOutcomes = null, libRanked = false, changeBlock = null;
  if (deep) {
    if (origin !== DEFAULT_ORIGIN) { if (!deepAuto) ghWarn("deep scan skipped — source is only ever sent to the canonical slopGrade origin."); }
    // Source leaves the runner ONLY for a paid or public repo. Before 0.10.12 a free or public repo with the option on uploaded its
    // files and got 402 after the fact; the verdict above already says the plan, so nothing is sent unless it is paid.
    // Under the "auto" default a non-paid repo never chose the option, so it hears nothing (no warning on every run).
    else if (autoHeld) { /* nothing sent, nothing to say : a paid repo already read the nudge */ }
    else if (!paid && !isPublicVerdict(v)) { if (!deepAuto) ghWarn(`deep scan is a paid feature — no source was sent. Enable it: ${origin}/ci`); }
    else if (!deep.units.length) deepLine = "no sink-bearing file in an engine-modelled language — nothing sent.";
    else {
      if (deepAuto) console.log(`::notice title=slopGrade Firewall::${sanitizeLogLine(DEEP_AUTO_NOTICE(deep.units.length, paid ? change?.hunks.length ?? 0 : 0))}`);
      const post = (url, body) => timedFetch(url, { method: "POST", headers: { "content-type": "application/json" }, body });
      const r = await requestDeepScan(post, origin, oidcToken, sha, deep.units, libKind?.kind === "library", paid ? change?.hunks ?? [] : [], repoAggregates);
      if (r.state === "plan-required") { if (!deepAuto) ghWarn(`deep scan is a paid feature — no source was analysed. Enable it: ${origin}/ci`); }
      else if (r.state === "unavailable") ghWarn(`deep scan unavailable (${r.status}) — verdict unaffected.`);
      else {
        deepRows = heisenFeed(r.response.findings, deep.units.map((u) => u.path));
        libRows = libKind?.kind === "library" ? libraryCandidates(r.response.candidates, deep.units.map((u) => u.path)) : [];
        libOutcomes = libKind?.kind === "library" ? r.response.candidateOutcomes : null;
        libRanked = libKind?.kind === "library" && r.response.candidatesRanked === true;
        changeBlock = change?.hunks.length ? validChangeReview(r.response.changeReview) : null;
        deepUnanswered = unansweredFiles(r.response.unansweredPaths);
        deepLine = `${r.response.scanned} file(s) analysed${deep.fromPr ? ` (${deep.fromPr} changed by this PR, sent first)` : ""}${deep.skipped ? ` (+${deep.skipped} over the cap, not sent)` : ""}${unansweredNote(r.response.unanswered)}${Number.isInteger(r.response.scoped) && r.response.scoped > 0 ? ` · ${r.response.scoped} analysed only where this PR changed them (and their callers)` : ""}`;
      }
    }
  }

  // 5c. HOSTED AI review (ai-review on, no ai-review-key): a PAID slot asks slopGrade to run it with slopGrade's key.
  //     The hunks go only to the CANONICAL origin, and only once the verdict says this repo is paid. Fail-open.
  if (aiHostedHunks) {
    if (origin !== DEFAULT_ORIGIN) ghWarn("AI review skipped — no ai-review-key, and the hosted review runs only on the canonical slopGrade origin.");
    else if (!paid) printAiReview({ error: "no ai-review-key, and the hosted AI review needs a paid slot — nothing was sent", sent: [], skipped: aiHostedHunks.length, hosted: true }, AI_REVIEW_DEFAULT_MODEL);
    else {
      const post = (url, body) => fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body, signal: AbortSignal.timeout(AI_REVIEW_TIMEOUT_MS + 30_000) });
      const first = await requestHostedReview(post, origin, oidcToken, sha, aiHostedHunks);
      printAiReview(first, AI_REVIEW_DEFAULT_MODEL);
      // Entry-point pass, hosted (0.17.0): same condition as with your key; the server re-checks it and the surface.
      if (wantsFocusedPass(surfaceDelta(aiHostedHunks), first)) {
        printAiReview(focusedResult(await requestHostedReview(post, origin, oidcToken, sha, aiHostedHunks, "focus")), AI_REVIEW_DEFAULT_MODEL);
      }
    }
  }

  // 6. Human-readable report (server strings sanitized before hitting the log).
  line(`\nslopGrade Firewall — tenant isolation`);
  line(`  pattern       : ${v.pattern}${v.tenantKey ? ` (key: ${v.tenantKey})` : ""}`);
  line(`  conformance   : ${v.conformancePct == null ? "n/a" : v.conformancePct.toFixed(1) + "%"}`);
  line(`  hard leaks    : ${v.hardLeaks}${v.byId ? `  (+${v.byId} by-id conditional)` : ""}`);
  line(`  mode          : ${v.reliable ? "GATE-able (explicit scoping)" : "ADVISORY (ORM — dataflow ceiling)"}`);
  for (const l of (Array.isArray(v.leaks) ? v.leaks : []).slice(0, 10)) line(`    - ${leakText(l)}`);
  if (v.hiddenLeaks > 0) line(`    ... +${v.hiddenLeaks} more leak(s) hidden — see them all and block them in CI: ${origin}/ci`);

  const feed = []; // normalized {file,line,rule,detail,severity} for the inline PR comment feed (CodeRabbit-style)

  // `file=` is a workflow-command argument: sanitize it like every other server string (no `,`/`::` spoof).
  // GitHub's property escapes (% first) : a `,` or `:` in a path stays the REAL path, so the annotation attaches to the
  // file (the old `_` replacement pointed at a file that does not exist).
  const wfFile = (f) => sanitizeLogLine(f).replace(/%/g, "%25").replace(/:/g, "%3A").replace(/,/g, "%2C");
  for (const p of (Array.isArray(v.leaks) ? v.leaks : []).map(parseLeak)) {
    if (p.file) { console.log(`::${p.advisory ? "warning" : "error"} file=${wfFile(p.file)},line=${p.line},title=slopGrade Firewall${p.advisory ? " (advisory)" : ""}::${p.message}`); feed.push(leakFeedRow(p)); }
  }
  // Every detector pack the server returned — DATA-DRIVEN (collectPackBlocks), never a hardcoded key list: a pack
  // missing from a static list would be silently dropped from the log, the feed and the SARIF (release-audit B-P0-2).
  for (const { key, label, block } of collectPackBlocks(v)) {
    // A pack in the server's CALIBRATION WINDOW (pro packs not yet swept on the corpus) reports everything but never
    // blocks : its findings annotate as warnings and count as advisory in the feed, so the summary never claims a
    // « blocking » finding the check did not block on.
    const calibrating = block.advisory === true;
    // A non-product repo (see purpose above) reports the same findings as warnings that never block.
    const demoted = !calibrating && purposeAdvisory;
    const advisory = calibrating || demoted;
    line(`\nslopGrade Firewall — ${label}: ${block.count} finding(s)${calibrating ? " (advisory — calibration window)" : demoted ? ` (advisory — ${purpose.purpose} repository)` : ""}`);
    const rows = Array.isArray(block.findings) ? block.findings : [];
    const findings = advisory ? advisoryOrder(rows) : rows;
    // Location: most packs put "file:line" in `table`; the AC family (accessControl/dbSafety) puts a DB TABLE NAME
    // there + the real path in `file` — findingLocation resolves both, so annotations/feed/SARIF land on the RIGHT file.
    for (const f of findings) {
      const loc = findingLocation(f);
      // The free tier withholds the rule name + detail (rule "gated", empty detail): say so, and say where to unlock,
      // instead of printing an empty annotation.
      const detail = f.detail && String(f.detail).trim()
        ? String(f.detail)
        : `${label} finding here — the exact rule and the remaining findings are unlocked with the gate: ${origin}/ci`;
      if (loc.file) {
        // An active `.slopgrade-exceptions` entry accepts this one finding : reported as excepted, never blocking. It
        // carries no origSeverity, so the PR-scoped count below does not see it either.
        const exc = advisory ? null : exceptionFor(exceptions.active, { pack: key, rule: f.rule, file: loc.file, line: loc.line });
        if (exc && (f.severity === "high" || f.severity === "critical")) exceptedBlocking++;
        const warnOnly = advisory || Boolean(exc);
        console.log(`::${warnOnly ? advisoryLevel(f.severity) : "error"} file=${wfFile(loc.file)},line=${loc.line},title=slopGrade Firewall::[${sanitizeLogLine(f.rule)}] ${sanitizeLogLine(detail)}`);
        // origSeverity lets the exit decision below count what WOULD have blocked, to print the purpose line only then.
        // The reason rides in the feed row too (review + SARIF), not only in the pack header line (e2e 2026-10-27).
        const note = calibrating ? "(advisory — calibration window)" : demoted ? `(advisory — ${purpose.purpose} repository)`
          : exc ? `(excepted until ${exc.until} by ${exc.owner} — ${exc.reason})` : "";
        feed.push({ file: loc.file, line: loc.line, pack: key, rule: f.rule, detail: note ? `${detail} ${note}` : detail, severity: warnOnly ? advisorySeverity(f.severity) : f.severity,
          ...(note ? { advisoryNote: note } : {}), ...(demoted ? { origSeverity: f.severity } : {}) });
      }
    }
    for (const f of findings.slice(0, 10)) line(`    - ${sanitizeLogLine(f.table ?? "")}  [${sanitizeLogLine(f.rule)}] ${sanitizeLogLine(f.detail && String(f.detail).trim() ? f.detail : "(detail withheld on the free tier)")}`);
    if (block.hidden > 0) line(`    ... +${block.hidden} more hidden — enable the gate to see them all: ${origin}/ci`);
  }

  let deepSummary = null; // for the Step Summary : the run page must say what Deep Scan found and why it did not block
  if (deepLine !== null) {
    const { fresh, confirmed } = splitAgainstFeed(deepRows, feed);
    // Opt-in `deep-scan-block`: a NEW finding (no pack reported that line) is blocking (high) and counts toward the gate;
    // otherwise it stays an advisory warning. A confirming row is never re-annotated (its pack already reported it).
    const mode = deepBlock ? "blocking — opted in" : "advisory";
    line(`\nslopGrade Firewall — deep scan (heisen taint engine, ${mode}): ${deepLine}${deepRows.length ? ` · ${fresh.length} new finding(s), ${confirmed.length} confirming an existing one` : " · 0 finding(s)"}`);
    if (deepUnanswered) line(deepUnanswered);
    let bcDemoted = 0;
    for (const f of fresh) {
      // A tooling path (scripts/, tests/, perf/ … — src/deep-scan.mjs TOOLING_PATH) never blocks: not request-serving code.
      const tooling = deepBlock ? toolingPath(f.file) : null;
      // A finding no external attacker can reach (src/deep-guard.mjs : command-line input, vendored or test code,
      // a posture setting, the page's own URL …) never blocks either ; the reason rides in the note below.
      const guard = deepBlock && !tooling ? deepGuard(f, (p) => readFileSync(join(root, p), "utf8")) : null;
      const promote = deepBlock && !tooling && !guard && !(repoAggregates && applyBlockConfidence(f));
      if (promote) deepBlocking++; // Preserve the existing purpose-policy accounting below.
      const blocksHere = promote && !purposeAdvisory;
      const confidence = deepBlock && !promote && !tooling && !guard ? (f.blockConfidence ?? f.block_confidence) : null;
      // The reason rides in `detail`, so the log line, the PR review (summary + inline comment) and SARIF all say WHY the
      // row does not block — not only the annotation (e2e 2026-10-27 : the review showed a bare 🟡 medium).
      const confidenceNote = confidence ? ` (advisory — block confidence ${confidence.score.toFixed(2)} below ${confidence.tau.toFixed(2)})` : "";
      if (confidence) bcDemoted++;
      // A row that would block but sits in a non-product repo says so as well (same channels).
      const purposeNote = promote && !blocksHere ? ` (advisory — ${purpose.purpose} repository)` : "";
      const toolingNote = tooling ? ` (advisory — tooling path ${tooling})` : "";
      const guardNote = guard ? ` (advisory — ${guard})` : "";
      const note = toolingNote || guardNote || confidenceNote || purposeNote;
      const base = note ? { ...f, detail: `${f.detail}${note}`, advisoryNote: note.trim() } : f;
      const row = promote ? { ...base, severity: blocksHere ? "high" : "medium", ...(blocksHere ? {} : { origSeverity: "high" }) } : base;
      console.log(`::${blocksHere ? "error" : "warning"} file=${wfFile(row.file)},line=${row.line},title=slopGrade Firewall deep scan::[${sanitizeLogLine(row.rule)}] ${sanitizeLogLine(row.detail)}`);
      line(`    - ${sanitizeLogLine(row.file)}:${row.line}  [${sanitizeLogLine(row.rule)}] ${sanitizeLogLine(row.detail)}`);
      feed.push(row);
    }
    if (bcDemoted) line(`  ${bcDemoted} new finding(s) kept as warnings by block confidence (score below the engine threshold) — they do not block. Opt out: block-confidence: "false".`);
    deepSummary = { findings: fresh.length, mode: deepBlock ? "blocking" : "advisory", kept: bcDemoted };
  }
  // Library mode: candidates are a SEPARATE triage list — notices, never in `feed` (so never in the gate, the PR review
  // blocking count or SARIF). The measured caveat is printed with them, so nobody reads them as proven findings.
  // Under the "auto" default (--library-mode-auto) an application never asked for library mode : say nothing.
  if (libKind && libKind.kind !== "library" && !libraryAuto) line(`\nslopGrade Firewall — library mode requested, but this repo looks like an application (${libKind.why}) — library candidates are only listed for published packages.`);
  if (libKind?.kind === "library" && deepLine !== null) {
    line(`\nslopGrade Firewall — library mode: ${libRows.length} candidate(s) to triage — a public function's parameter reaches a sink. NOT proven: on real CVEs about 2 in 3 such hits remain after the fix.`);
    const outcomes = candidateOutcomesLine(libOutcomes);
    if (outcomes) line(`  ${outcomes}`);
    if (libRanked) line(`  ${CANDIDATES_RANKED_NOTE}`);
    for (const c of libRows.slice(0, 50)) {
      console.log(`::notice file=${wfFile(c.file)},line=${c.line},title=slopGrade library candidate (triage)::[${sanitizeLogLine(c.rule)}] ${sanitizeLogLine(c.detail)}`);
      line(`    - ${sanitizeLogLine(c.file)}:${c.line}  [${sanitizeLogLine(c.rule)}] candidate`);
    }
    if (libRows.length) line(`  ${CANDIDATE_DISMISS_HINT}`);
  }
  // Change review: PR hunks the diff-reading 55M scores as likely to WEAKEN security — notices, never in `feed` (so
  // never in the gate, the blocking count or SARIF). An unanswered batch is said, never read as « nothing flagged ».
  // Change review is paid only : a public repo gets the taint scan, never the diff reviewer.
  if (changeReview && !changeAuto && deepLine !== null && !paid) line(`\nslopGrade Firewall — change review is a paid feature — no PR hunk was sent.`);
  if (changeReview && deepLine !== null && paid) {
    // Under the "auto" default a push run has no PR to review by design : say nothing. A PR whose base git could not
    // diff is still said, auto or not — that is a real gap.
    const isPr = env.GITHUB_EVENT_NAME === "pull_request" || env.GITHUB_EVENT_NAME === "pull_request_target";
    if (!change) { if (!(changeAuto && !isPr)) line(`\nslopGrade Firewall — change review: not a pull request run (or git could not diff the base) — nothing reviewed.`); }
    else if (!change.hunks.length) line(`\nslopGrade Firewall — change review: no changed hunk in an engine-modelled language.`);
    else if (!changeBlock) line(`\nslopGrade Firewall — change review unavailable — verdict unaffected.`);
    else {
      line(`\nslopGrade Firewall — change review (heisen-slop-55m, triage): ${changeBlock.flagged.length} of ${changeBlock.reviewed} PR hunk(s) look like they weaken a security check${unreviewedNote(changeBlock)}${change.skipped ? ` · ${change.skipped} over the cap, not sent` : ""}.`);
      // Its own line : sanitizeLogLine cuts at 240 characters, and appended to the summary the claim was cut mid-word.
      line(`  Held-out: 36% of security fixes undone caught at 0.23% false alarms per hunk; on real CVE-introducing commits, 19% of commits flagged vs 2.1% of ordinary commits, the note on the buggy hunk in 3.9%.`);
      if (change.hunks.some((h) => C_HUNK.test(h.path))) line(C_REVIEW_NOTE);
      if (change.hunks.some((h) => CPP_HUNK.test(h.path))) line(CPP_REVIEW_NOTE);
      if (change.hunks.some((h) => RUST_HUNK.test(h.path))) line(RUST_REVIEW_NOTE);
      for (const f of changeBlock.flagged.slice(0, 20)) {
        console.log(`::notice file=${wfFile(f.path)},line=${f.newStart},title=slopGrade change review (triage)::this change may weaken a security check (p=${f.p.toFixed(4)}) — ${noticeHint(change.hunks, f)}`);
        line(`    - ${sanitizeLogLine(f.path)}:${f.newStart}  p=${f.p.toFixed(4)}`);
      }
      // The review-suggested band : its own title so it never reads as a triage flag, never in `feed` / SARIF.
      if (changeBlock.review?.length) {
        line(reviewBandHeading(changeBlock.review.length));
        line(REVIEW_BAND_NOTE);
        for (const f of changeBlock.review) {
          console.log(`::notice file=${wfFile(f.path)},line=${f.newStart},title=slopGrade change review (review suggested)::lower confidence (p=${f.p.toFixed(4)}) — worth a second look before merge — ${noticeHint(change.hunks, f)}`);
          line(`    ~ ${sanitizeLogLine(f.path)}:${f.newStart}  p=${f.p.toFixed(4)} (review suggested)`);
        }
      }
    }
  }

  // One-click fixes (0.10.1) — a verified, line-local secure rewrite rides in the finding's inline comment as a GitHub
  // « Commit suggestion ». Computed from the runner's own checkout + its own (sanitized) hits : nothing leaves.
  if (!noFix && feed.length) {
    const safeRel = (f) => typeof f === "string" && f && !f.startsWith("/") && !/^[a-zA-Z]:/.test(f) && !f.split(/[\\/]/).includes("..");
    const fixes = attachFixes(feed, fixableHitIndex(wireAll), (file, ln) => (safeRel(file) ? readFileSync(join(root, file), "utf8").split(/\r?\n/)[ln - 1] ?? null : null));
    if (fixes) line(`\nslopGrade Firewall — ${fixes} one-click fix(es), verified in your runner — posted as « Commit suggestion » on the PR line.`);
  }

  // « Clean as you code » (0.10.0) — on a pull request, split the feed by what THIS PR is responsible for (introduced on
  // its changed lines / already in a file it touched / debt elsewhere) and gate on the introduced part only. A 6-file PR
  // used to get the repo's whole backlog (26 findings, 0 of them its own) and, in gate mode, be blocked by it. Push runs
  // and an unreadable diff keep the whole-repo behaviour (said out loud), so a diff hiccup never waves a finding through.
  const readEvent = () => { try { return JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, "utf8")); } catch { return null; } };
  const prCtx = resolvePrContext(env, readEvent);
  const ghToken = env.GITHUB_TOKEN || env.FW_GH_TOKEN;
  let prDiff = null;
  if (prCtx && ghToken) {
    const d = await fetchPrDiff(prCtx, ghToken, fetch, (m) => ghWarn(`${m} — this run judges the whole repo instead of this PR's changes.`));
    if (d.ok) prDiff = d;
  }
  const classified = prDiff ? classifyAgainstDiff(feed, prDiff) : null;
  if (classified) {
    const n = (s) => classified.filter((f) => f.scope === s).length;
    line(`\nslopGrade Firewall — this PR: ${n("introduced")} introduced · ${n("touched")} already in the files it changed · ${n("debt")} pre-existing elsewhere (${prDiff.files.size} file(s) in the diff).`);
  }

  // The finding feed — posted as ONE PR review (the summary in its body + every on-diff finding inline), so the PR
  // author gets ONE notification, not one email per finding (F8 2026-09-14 : a findings-heavy PR emailed ~40 times).
  // Fail-open + dedup so a re-run adds only new findings, never a wall of comments (pr-suggest.mjs).
  if (feed.length) {
    const deps = { readEvent, log: (m) => line(m), warn: (m) => ghWarn(m), diff: prDiff };
    const blocking = feed.filter((f) => f.severity === "high" || f.severity === "critical").length;
    const summary = classified
      ? diffSummaryMarkdown(classified, { origin, gateMode, wholeRepo: gateScopeOf(v) === "repo", offer })
      : `## 🛡 slopGrade Firewall\n\n**${blocking}** blocking (critical/high) · ${feed.length - blocking} advisory · ${feed.length} finding(s) located.\n\nBlocking findings fail the check when the gate is enabled on this repo. See all findings + enable the gate: ${origin}/ci`;
    const review = await postFindingReview(env, feed, summary, deps);
    if (review.review !== "skipped" || review.comments) line(`\nslopGrade Firewall — ${review.comments} finding(s) inline in ONE PR review (${review.review}) — one notification, not one per finding.`);
  }

  // SARIF — built from the SAME normalized feed the log + PR review use, so all three channels agree: cross-tenant
  // leaks via v.leaks (rule cross-tenant-isolation-leak), and EVERY detector pack via the feed, EACH carrying its own
  // pack rule id. The AC family (accessControl/dbSafety) now flows through the feed too — findingLocation resolves it to
  // its real `file` — so it is no longer lumped under the cross-tenant rule nor dropped (B#2). `feed` cross-tenant rows
  // are excluded here because v.leaks already carries them (no double alert).
  const sarifFindings = feed.filter((f) => f.pack !== "cross-tenant");
  const sarif = buildSarif(v.leaks ?? [], { version: CLIENT_VERSION, findings: sarifFindings });
  // Make a cap VISIBLE, never silent — but only when it ACTUALLY truncates. Count the real mappable candidates (the
  // same predicates buildSarif applies) so the warning fires on genuine overflow, not at exactly the cap, and names the
  // true count. buildSarif keeps the HIGHEST-severity results, so the dropped ones are the lowest-severity.
  const sarifCandidates = (Array.isArray(v.leaks) ? v.leaks : []).reduce((n, l) => n + (parseLeak(l).file ? 1 : 0), 0)
    + sarifFindings.filter((f) => typeof f.file === "string" && f.file).length;
  if (sarifCandidates > MAX_SARIF_RESULTS) {
    ghWarn(`SARIF capped: ${sarifCandidates} findings exceed GitHub's ${MAX_SARIF_RESULTS}-result Code Scanning limit — the highest-severity ${MAX_SARIF_RESULTS} are uploaded; the rest are in the log and the PR feed.`);
  }
  // Back-compat: --sarif <path> still writes the file (for an artifact or a manual codeql-action/upload-sarif step).
  if (sarifPath) {
    try { writeFileSync(sarifPath, JSON.stringify(sarif, null, 2)); line(`  SARIF written: ${sarifPath}`); }
    catch (e) { ghWarn(`could not write SARIF to ${sanitizeLogLine(String(sarifPath))} (${errMsg(e)}).`); }
  }
  // Upload to Code Scanning ourselves — the Security tab + inline PR annotations (tracked across commits, dismissible),
  // with NO extra workflow step to wire and no SHA to pin. Default on; FW_UPLOAD_SARIF=false opts out. Fail-soft: it
  // never throws, never changes the verdict, and stays quiet (an info line, not a warning) when the permission is absent.
  let sarifUploaded = "skipped";
  if (env.FW_UPLOAD_SARIF !== "false") {
    sarifUploaded = await uploadSarifToCodeScanning(env, sarif, { log: (m) => line(m), warn: (m) => ghWarn(m) });
  }

  // 7. Exit decision — the PURE, tested free/paid boundary. Blocks on --gate + EITHER a reliable+entitled cross-tenant
  // hard leak OR >=1 blocking detector finding (packBlocking, critical|high — already server-paywalled to 0 unless
  // entitled). The build-block message NAMES the real reason(s).
  // On a PR with a readable diff the counts are SCOPED to what the PR introduced (scopedBlocking) ; otherwise the
  // server's whole-repo counts, exactly as before.
  // Server kill switch (0.10.1) : `gateScope: "repo"` → whole-repo counts even on a PR (the split is still shown).
  const scopeOverride = classified && gateScopeOf(v) === "repo";
  if (scopeOverride) line(`\nslopGrade Firewall: the server set the gate to judge the whole repo on this run (PR scoping paused).`);
  // Rows demoted by the repo purpose are counted at their ORIGINAL severity here, so we know what would have blocked.
  const restored = classified ? classified.map((f) => (f.origSeverity ? { ...f, severity: f.origSeverity } : f)) : null;
  const scoped = restored && !scopeOverride ? scopedBlocking(v, restored, { deepBlocking, diff: prDiff }) : null;
  const gateHard = scoped ? scoped.hardLeaks : Number(v.hardLeaks) || 0;
  // Whole-repo path : the server's count minus the findings an active exception accepts (the scoped path already reads
  // the excepted rows at their demoted severity).
  let gatePack = scoped ? scoped.packBlocking : Math.max(0, (Number(v.packBlocking) || 0) - exceptedBlocking);
  let gateDeep = scoped ? scoped.deepBlocking : deepBlocking;
  // Non-product repo : pack + Deep Scan blocks become advisory (cross-tenant hard leaks are NOT touched).
  if (purposeAdvisory && gatePack + gateDeep > 0) {
    console.log(sanitizeLogLine(`\n${purposeAdvisoryLine(purpose)}`, 480)); // longer than line()'s 240 : the override hint must never be cut
    gatePack = 0; gateDeep = 0;
  }
  const decision = firewallVerdict({ gateMode, reliable: v.reliable, hardLeaks: gateHard, gateEntitled: v.gateEntitled, packBlocking: gatePack, deepBlocking: gateDeep });
  // Action outputs — surface the verdict + counts to downstream steps (a Slack alert, gating another job, a badge).
  // Fail-soft, no-op off CI. Emitted here (once the verdict is known) — the no-verdict early returns above set none.
  emitOutputs(env, {
    verdict: decision.kind,                    // advisory | gate-blocked | gate-unpaid | gate-pass
    blocked: decision.block === true,          // did the gate fail the build?
    "hard-leaks": Number(v.hardLeaks) || 0,
    "blocking-findings": gatePack + gateDeep,  // what the decision counted (PR-scoped on a pull request)
    "new-findings": classified ? classified.filter((f) => f.scope === "introduced").length : "",
    "preexisting-blocking": scoped ? scoped.preexistingBlocking : "",
    conformance: v.conformancePct == null ? "" : Number(v.conformancePct).toFixed(1),
    entitled: v.gateEntitled === true,
    "sarif-uploaded": sarifUploaded === "uploaded",
  }, appendFileSync);
  // Rendered run-page report (GitHub Step Summary) — a scannable, clickable verdict at the top of the run. Unlike the
  // PR review it also shows on push runs (no PR to comment on). Clickable file:line via the PR head sha (blob base).
  // Fail-soft: it never changes the verdict or breaks the build (no summary file / write error → silently skipped).
  try {
    const blobBase = githubBlobBase(env, (prCtx && prCtx.headSha) || env.GITHUB_SHA || null);
    const scope = classified ? { introduced: classified.filter((f) => f.scope === "introduced").length, blocking: gateHard + gatePack + gateDeep, preexistingBlocking: scoped.preexistingBlocking } : null;
    const deep = deepSummary ? { ...deepSummary, blocking: gateDeep } : null;
    emitStepSummary(env, stepSummaryMarkdown(v, { origin, blobBase, decision: decision.kind, scope, offer, deep }), appendFileSync);
  } catch (e) { ghWarn(`step summary skipped (${errMsg(e)}).`); }
  const ofPr = scoped ? " introduced by this PR" : "";
  const receipt = receiptLine(v);   // what judged this run (src/receipt.mjs) — quote it to contest a block
  if (receipt) line(receipt);
  if (decision.kind === "gate-blocked") {
    const reasons = [];
    if (v.reliable && gateHard > 0 && v.gateEntitled) reasons.push(`${gateHard} hard cross-tenant leak(s)${ofPr}`);
    if (gatePack > 0) reasons.push(`${gatePack} blocking security finding(s)${ofPr} (injection/crypto/secrets…)`);
    if (gateDeep > 0) reasons.push(`${gateDeep} deep-scan finding(s)${ofPr} (deep-scan-block opted in)`);
    console.log(`::error title=slopGrade Firewall::${reasons.join(" + ") || `${gateHard} hard cross-tenant leak(s)`} — build blocked.`);
    return 1;
  }
  if (gateMode && scoped && scoped.preexistingBlocking > 0) {
    line(`\nslopGrade Firewall: ${scoped.preexistingBlocking} pre-existing blocking finding(s) this PR did not introduce — reported, not blocking (the gate blocks only what a PR adds). Burn the debt down: ${origin}/ci`);
  }
  if (decision.kind === "gate-unpaid") {
    // No price in the client (0.11.0) : the server's offer says why and who acts ; an older server gets a plain link.
    line(`\nslopGrade Firewall: ${v.hardLeaks} hard leak(s) found, but this repo is ADVISORY — non-blocking. ${offer ? offerLogLine(offer) : `Enable the gate to block: ${origin}/ci`}`);
    return 0;
  }
  line(`\nslopGrade Firewall: ${gateMode ? "no blocking hard leaks." : "advisory (non-blocking)."}${offer ? ` ${offerLogLine(offer)}` : ""}`);
  return 0;
}

// Entrypoint only when run directly — imported (tests) it runs nothing, so the logic is unit-testable.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const argv = process.argv.slice(2);
  main(argv, process.env).then((code) => { process.exitCode = code; }).catch((e) => {
    const strictClosed = argv.includes("--strict") && argv.includes("--gate");
    console.log(`::warning title=slopGrade Firewall::client error (${sanitizeLogLine(errMsg(e))}) — ${strictClosed ? "failing CLOSED (--strict)" : "failing open"}.`);
    process.exitCode = strictClosed ? 1 : 0;
  });
}
