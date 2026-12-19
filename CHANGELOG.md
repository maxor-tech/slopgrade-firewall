# Changelog

All notable changes to the open-source slopGrade Firewall client are documented here. This project adheres to
[Semantic Versioning](https://semver.org/) and [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [0.19.1] — 2026-12-18

### Fixed
- **The listing, README and security policy say when source leaves your runner.** They said that source stays in the runner
  by default. Since 0.13.6 that is true for private repos only: on a public repo the deep scan is on by default and sends
  the source of at most 80 files. The listing also said that injection and secrets block; they report. Text only, no
  behaviour change.

## [0.19.0] — 2026-11-19

### Added
- **AI review: a « missing rate limit » alone is a hardening note.** A flag of the entry-point pass whose class names
  only a missing rate limit, quota or cost bound is listed in the run log as a rate-limit hardening note and is no
  longer annotated on the pull request. A rate limit named together with another weakness (unbounded input, missing
  authentication) stays a notice; the first pass is unchanged. On 203 labeled AI-written entry-point commits the
  review's security claims on clean commits fall from 13 to 6 of 163, with the same labeled flaws named (17 of 28).
  Development numbers: the rule was chosen on that data.
- **Dependency scan: « imported by your code » (Go).** OSV Go advisories name the affected packages; when the
  repository's own Go code (not `vendor/`, `testdata/` or `_test.go`) imports one of them, the version gets the title
  « imported by your code », says which package, is always annotated and comes right after the KEV ones. It only raises
  a warning, never hides one: a call through another module is not seen. Measured (PREREG / READ-DEPS-6): of 231 pull
  requests that added a Go module version with a published advisory, own code imported an affected package in 32
  (13.9 %).
- **Dependency scan: « affected symbol referenced by your code » (Go).** OSV Go advisories also list the affected
  functions and methods. When a file that imports the affected package writes `name.Func`, the version gets this
  title, shows what was matched and sorts right after the KEV ones, before « imported ». For a method only the type name
  is matched, and the message says so (`http2.Server (affected: Server.ServeConn)`). A name match, not a call graph; it
  only raises a warning. Measured (PREREG / READ-DEPS-7): 19 of the same 231 pull requests (8.2 %, 95 % interval 5.3 to
  12.5); the shipped matcher agreed with an independent reference on 231 of 231.

### Changed
- **AI review: test files are not sent to the model.** Test-file hunks are left out of the prompt and counted; the run
  log says « N test-file hunk(s) not sent (tests are not reviewed) ». On 222 labeled AI-written entry-point pull
  requests they were 17.5 % of the prompt input and no labeled flaw rested on one, so a review with your key costs
  about 16 % less there. A test fixture whose extension is otherwise low-priority (`tests/fixtures/x.txt`) is a test
  file too.

### Fixed
- **No « unknown flag --dependency-scan » warning on every run.** The Action passes `--dependency-scan` by default (and
  `--dependency-scan-all` with `dependency-severity: "all"`), but the CLI did not list them as known flags, so each run
  of 0.18.0 printed a warning annotation (the scan itself ran). The flags are now known, `--help` describes every flag
  the Action passes, and a test reads the flags from `action.yml`.

## [0.18.0] — 2026-11-10

### Added
- **Dependency scan, on by default.** On a pull request that adds or changes a `package-lock.json` (v1, v2, v3), the
  package versions the PR adds are checked against OSV from the runner; each one with a published advisory is a
  warning on the lockfile with its advisory ids. Only `{ecosystem, name, version}` of packages from the public npm
  registry or its public mirrors (Yarn, npmmirror / taobao, cnpm, Tencent) is sent, to `api.osv.dev`, never to
  slopGrade; a company registry is never sent. Never blocking; `dependency-scan: "false"` turns it off. Measured on the
  release run (READ-DEPS-1 as amended): 363 of 1,750 pull requests that changed a `package-lock.json` (20.7 %) added a
  version whose advisory was already published at PR time; the parser matched an independent parse on 1,220,423 of
  1,220,423 entries. (A first read, 366, ran with a draft parser that had no registry filter.)
- **Dependency scan: Go `go.sum` and Ruby `Gemfile.lock`.** Go: module versions that are built (a `/go.mod`-only line
  is skipped), modules under the repository's own GitHub owner never sent. Ruby: top-level specs from rubygems.org only.
  Measured (READ-DEPS-2b): 246 of 990 go.sum PRs (24.8 %) and 26 of 729 Gemfile.lock PRs (3.6 %) added a version with an
  advisory published at PR time; parsers = independent parse on 160,872 of 160,872 entries.
- **Dependency scan: pnpm, yarn, Python, Rust and PHP lockfiles.** `pnpm-lock.yaml` (v5, v6, v9), `yarn.lock` (v1 and
  Berry), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock` and `composer.lock`. Only public-registry packages are
  kept (pypi.org, crates.io, packagist.org, the npm registry and its public mirrors); pnpm and Berry do not record the
  registry, so the repository owner's own npm scope is never sent. A pnpm file reformatted with 4-space indentation and
  an old yarn v1 `name:` header with no range are read. Measured on the release run (READ-DEPS-3): `yarn.lock` 119 of 562
  PRs (21.2 %), `pnpm-lock.yaml` 103 of 545 (18.9 %), `poetry.lock` 12 of 52, `uv.lock` 22 of 208, `Cargo.lock` 9 of 67,
  `composer.lock` 20 of 331, `Pipfile.lock` 0 of 8 added a version with an advisory published at PR time; the parsers
  matched an independent parse (PyYAML, tomllib, json) on 1,317,288 of 1,317,288 entries.
- **Dependency annotations by severity (`dependency-severity`, default `high`).** Each advisory's GitHub severity is
  read from its OSV record. Annotated: a KEV version, or a version that is not dev-only and is HIGH / CRITICAL or
  unrated. LOW, MODERATE and dev-only versions are listed and counted in the run log. Measured (READ-DEPS-5): 571 of 920
  warned lockfile changes keep an annotation, 2,826 of 6,916 versions, 42 of 42 KEV. `"all"` annotates every version.
- **Actively exploited first (CISA KEV).** A version whose advisory (or its CVE alias) is on the CISA Known Exploited
  Vulnerabilities list gets the title « actively exploited (CISA KEV) » and leads the list. A KEV or alias lookup
  failure keeps every finding and says the priority is missing.
- **Dependency monitor between pull requests.** On a `schedule`, `push` or `workflow_dispatch` run the scan checks every
  version the lockfiles pin, so an advisory published after a merge shows up on the next run.

### Changed
- **AI review: first-pass notices at confidence ≥ 0.5 only.** Every published figure of the first pass is measured at
  0.5; a lower flag is now listed in the run log and counted, not annotated. The entry-point pass keeps its own
  measured cut (0.3).

## [0.17.0] — 2026-11-10

### Added
- **AI review: an entry-point pass.** When a PR adds a network entry point (route, handler, socket event, server, MCP
  tool — `src/surface-delta.mjs`, deterministic) and the first pass flagged nothing at 0.5, a second focused call checks
  authentication, ownership, input bounds and rate on each new entry point, and prints flags at confidence ≥ 0.3 as
  « slopGrade AI review (entry point, triage) » notices. Measured (slopGrade research N3B, pre-registered, 150 fresh
  AI-written commits in exactly that condition, blind labels): 17 of 19 real flaws caught (89.5 %, CI 68.6–97.1),
  60.7 % of flags real (CI 42.4–76.4). The surface detector matches the research detector on all 928 labeled commits
  of the earlier set. With `ai-review-key`, or hosted on a paid slot: a second request with `pass: "focus"` that the
  server accepts only after this run's first pass flagged nothing at 0.5 and its own surface check finds a new entry
  point (one per run, same daily cap). Never blocking.

### Changed
- **Docs state exactly what leaves the runner, without a « $0 » promise.** The free tier on a private repo still
  posts only a structural fingerprint; the deep scan and the opt-in AI review send code and are billed (your provider,
  or token cost on a paid slot).
- **`deep-scan-block` figures re-measured as shipped in 0.16.0**: on 52,534 replayed pull requests of the 61,661-repo
  release run it blocked 143, 43 of them for a real flaw (was 245 / 46 on the 2026-10-24 run). Generated from
  `benchmark-figures.json` by `scripts/sync-pr-figures.mjs`.

## [0.16.0] — 2026-11-10

### Changed
- **A Deep Scan finding in tooling code never blocks**, even with `deep-scan-block`: build and release scripts, tests,
  benchmarks, fixtures, examples and generated doc assets (`scripts/`, `tests/`, `perf/`, `sbin/`, `_static/`, `*_test.go`
  …). It stays a warning that says « (advisory — tooling path scripts/) ». `docs/`, `tools/` and `tasks/` still block,
  because two real flaws in the release labels lived there. Release run re-scored as shipped: Deep Scan block precision
  22.3 % → 24.0 % (held-out 21.4 % → 23.3 %), no true positive lost.
- **A Deep Scan finding no external attacker can reach never blocks**, even with `deep-scan-block`. It stays a warning
  that says why (« (advisory — command-line input) »). Deterministic rules, no AI at run time:
  - the source is a command-line argument (`sys.argv`, `process.argv`, `os.Args`, `parse_args()` …)
  - the file is vendored third-party code (`site-packages/`, `venv/`, `vendor/`, `node_modules/`, `*.min.js` …)
  - the file is a test the tooling rule does not name (`test.js`, `testapp/`, `*-tests/`, `calibration/`)
  - a posture setting with no data flow: cleartext gRPC, wildcard CORS, widened file permissions
  - a redirect built from the page's own `location.href`, or `location.hash` given to jQuery `$()` as a selector
  - an outgoing request in browser-side code (the visitor's browser fetches, not your server)
  Weak crypto, TLS verification off, CSRF off and insecure cookies still block: rules for them removed real flaws.
  The rules come from the reasons an AI verifier gave when it rejected a blocking finding on the 61,661-repo release run.
  Re-scored as shipped: Deep Scan block precision 24.0 % → 30.9 % (held-out 23.3 % → 31.6 %), no true positive lost.
  The rules were found on the same PRs, so that figure is optimistic. Out of sample, on 241 blocked PRs from other
  commits of the same repos with earlier independent labels: 18.7 % → 21.6 %, 0 true positives among the 67 labeled
  findings the rules cleared (95 % upper bound 5.4 %), every justified block kept.

### Fixed
- **Three kinds of teaching repository now read as teaching**, so their pack and Deep Scan blocks are advisory:
  - course folders named « 01. Fundamentals » (a period and a space before the topic)
  - study material for a named security certification (« the knowledge required to obtain the OSCP certification »)
  - a book's companion code (« 《书名》源码目录 », 随书源码, 配套源码)
  Measured on the 61,661-repo release run, re-scored as shipped: Deep Scan block precision 21.9 % → 22.3 %, no true
  positive lost. On 6,936 working-tree repos, 2 change purpose, both teaching repos.

## [0.15.2] — 2026-11-09

### Fixed
- **An advisory cross-tenant leak no longer blocks the PR that introduces it.** The server marks a by-id IDOR finding
  (`idor-by-id`) advisory and never counts it as a hard leak, but the client dropped that flag: the finding became a
  blocking cross-tenant row, and in gate mode a PR that added its line was blocked while the server reported 0 hard
  leaks. It now prints as a warning, reads « (advisory) », and never counts toward the block. 250 of the 61,661 repos
  of the release benchmark carry such findings, 23 of them on a verdict that can block. A hard leak blocks as before.

## [0.15.1] — 2026-11-09

### Changed
- **The AI review states what it measures on AI-written code.** On 8,165 public commits with an AI co-author trailer,
  `claude-opus-5-5` flagged 126 (1.5 %). A blind second reviewer judged 72 of the 87 flags it could decide real (83 %,
  95 % CI 74–89 %); in 811 unflagged commits it found a flaw in 18 (2.2 %), so about 3 in 10 flawed commits get a flag.
  The run log line and the README say so.
- **The cost figure is the one for AI-written PRs**, which are larger than CVE fixes: median $0.027, mean $0.044, 9 in
  10 under $0.11, the largest $0.38 (was median $0.016 on 90 CVE commits).
- The README no longer says the hosted review is off: it is on for paid repos. Anthropic does not train on the code
  and deletes it within 30 days.

## [0.15.0] — 2026-11-09

### Added
- **Hosted AI review on a paid slot.** With `ai-review: "true"` and no `ai-review-key`, a paid repo sends the PR hunks
  (the same order and budget as with your own key) to `app.slopgrade.ai/api/ci/ai-review` after the verdict, with the
  run's OIDC proof. slopGrade runs the default model with its key and drops the code; only counts are kept. A free repo
  with no key sends nothing and reads one warning. Notices only, never blocking; a refusal (no paid slot, not turned on
  yet, daily cap of 200, provider error) prints one warning with the reason.

## [0.14.1] — 2026-11-09

### Added
- **The AI review states what it cost.** The run log prints the input and output tokens your provider billed for the
  call, read from the provider's answer (never estimated; absent when the provider does not return them). Measured on
  90 commits with `claude-opus-5-5` at list price: median $0.016 per PR, 9 in 10 under $0.05, the largest $0.13.

## [0.14.0] — 2026-11-09

### Added
- **AI review, opt-in, with your own key** (`ai-review: "true"`, `ai-review-key`, `ai-review-model`; pull requests
  only; default off). A reasoning model reads every hunk of the PR (no 64-hunk cap) and lists the hunks whose change
  introduces an exploitable flaw. The call goes from your runner to Anthropic with your key; nothing passes through
  slopGrade. Flags are notices on their file and line and never change the verdict. Every error prints one warning and
  the run goes on. Source hunks are sent before tests, docs and generated files, so padding cannot push code past the
  400,000-character budget.
- **Measured, blind, with this module** (flag = confidence ≥ 0.5): with the default `claude-opus-5-5`, 88 of 100
  validation CVE changes and 56 of 60 CVEs published after the model's cutoff were flagged; 15 of 600 ordinary commits
  were flagged, and 10 of those match a published CVE of the same class in that repo (5, 0.8 %, match none). Any other model is stated as unmeasured in the run log.

### Changed
- **What leaves your runner:** with `ai-review` on, the PR's changed lines (3 lines of context) go to Anthropic. With it
  off, nothing changes.

## [0.13.11] — 2026-11-08

### Fixed
- **The README and the action inputs now say what really blocks.** They said that public repos and the first private
  repo block on « cross-tenant + the 22 OSS classes », and that a paid slot blocks on every calibrated class. The live
  catalog blocks on cross-tenant + XSS in PHP output for free, and adds timing-unsafe signature checks on a paid slot.
  Every other class reports as a warning. The blocking lists now come from the catalog (`benchmark-figures.json`
  `blocking`, refreshed by `node scripts/sync-pr-figures.mjs --catalog`), and `--check` plus a test fail when the copy
  drifts. Blocking behavior does not change.

## [0.13.10] — 2026-11-05

### Fixed
- **An advisory pack keeps a low severity.** Every advisory finding was reported as medium, so the server's order never
  reached a reader. A low finding is now a notice in the log and a SARIF note, and it reads after stronger findings in its
  pack. Blocking is unchanged, and a finding above low still reads as medium.

## [0.13.9] — 2026-11-05

### Added
- **The client lends its syntax tree to the paid extractors.** They run as their own module on the runner, with no parser
  of their own, so rules that read the tree could not run there. No source leaves the runner, and only fingerprints are sent, as before.

## [0.13.8] — 2026-11-04

### Fixed
- **The deep scan summary keeps its finding count.** 0.13.7 put the unanswered paths in the summary line. A log line is
  capped at 240 characters, so long paths cut off the rest of the line. The paths now have their own line.

## [0.13.7] — 2026-11-04

### Fixed
- **The deep scan log names the files it did not answer.** It used to print only a count, so a reader could not see
  which files the scan never covered. At most 5 are named, then `+N more`.
- **`src/client-lib.mjs` is scanned again.** It held raw NUL bytes in a regular expression, and the engine refuses such
  a file whole. The expression is now written with escapes and matches the same characters.

## [0.13.6] — 2026-11-04

### Changed
- **Private repos are opt-in again.** On the "auto" default the deep scan now runs on public repos only, read from the
  run's own OIDC `repository_visibility` claim. A paid private repo sends no source until it sets `deep-scan: "true"`,
  and its run log invites it to. A token this client cannot read counts as private. This reverses the 0.13.1 default for
  private repos ; `deep-scan: "true"` and `deep-scan: "false"` are unchanged.

## [0.13.5] — 2026-11-04

### Changed
- **The deep scan runs on public repos, free, by default.** On 8,669 real CVE pairs (vulnerable file flagged, fixed file
  not, right class) the blocking static gate catches 7, Semgrep's public rules at high severity 108, the deep scan's proven
  flows 132. A public repo's source is already public, so nothing private leaves. Taint scan only : change review stays
  paid. Findings are notices ; `deep-scan-block` stays opt-in. `deep-scan: "false"` opts out.
- **Measured claims state where the note lands.** CVE-introducing commits are large (median 8-25 hunks vs 2-5), so a
  commit-level rate is mostly size : a no-model rule scores 35-43 % at the same alarm. The band now states 11-16 % on the
  buggy change (7-9 % at random) ; the triage line adds 3.9 % on the buggy hunk.

## [0.13.4] — 2026-11-04

### Changed
- **The « review suggested » band no longer names JS/TS and Python.** A pre-registered check on never-used repos
  (READ-R32, read once, live engine) measured the band at 15.2 % (JS/TS, 525 commits) and 15.9 % (Python, 327) of fresh
  ordinary commits flagged, above the 12.5 % bar ; the server removed both bands (slopgrade#1616). Go (12.4 %), Java (8.4 %)
  and PHP (11.1 %) were confirmed ; Ruby (136 commits) stays unconfirmed. The heading, note and action.yml now name only
  the four languages. Triage notices are unchanged for every language.

## [0.13.3] — 2026-11-03

### Changed
- **The « review suggested » band covers Python, Go, Java, PHP and Ruby** (server 2026-11-03, each language at its own
  cut = 10 % of its ordinary commits flagged). Real CVE-introducing commits that get a notice with the band : Python 47 %
  (731 commits, live served model), Go 46 % (970), Java 42 % (1,027), PHP 48 % (993), Ruby 34 % (233 — small pool) on
  the SZZ held-out ; JS/TS 39 % as in 0.13.2. The run-log heading and note name every language with its rate.

### Fixed
- **`library-mode: auto` no longer explains itself on application repos** : since 0.13.1 the default turned library mode on
  for every paid run, so every application repo read « library mode requested, but this repo looks like an application »
  (seen live on slopgrade#1612). Under the `"auto"` default (`--library-mode-auto`) an application now hears nothing ;
  an explicit `library-mode: "true"` still prints the explanation. Same for `change-review: auto` on a push run : no more
  « change review: not a pull request run — nothing reviewed » on every push (`--change-review-auto`) ; a pull request
  whose base git cannot diff still says so.

## [0.13.2] — 2026-11-03

### Added
- **Change review : a « review suggested » band** (JavaScript / TypeScript, paid repos, needs the server of 2026-11-03).
  Up to 5 hunks that score just under the triage threshold print as notices titled `slopGrade change review (review
  suggested)`, apart from the triage notices, never blocking. Measured on the served model : with them, 39 % of 304 real
  JS CVE-introducing commits get a notice vs 10 % of 13,597 ordinary commits ; the triage notices alone give 13 % vs 2 %.
  Other languages get no band until their own curve is measured.

### Fixed
- **The change-review claim was cut mid-word in the run log** : it was appended to the summary line, and every log line
  is cut at 240 characters. It now prints on its own line, whole.

## [0.13.1] — 2026-11-03

### Changed
- **Deep scan on by default for paid repos** : `deep-scan`, `change-review` and `library-mode` default to `"auto"`.
  On a **paid** repo the Action now sends the source of the sink-bearing files and the PR's diff hunks to the hosted
  engine (taint engine + the diff-reading 55M), and says so in the log on every run (`--deep-scan-auto`). A free or
  public repo sends nothing and prints nothing about it, exactly as before. Why : the static packs catch almost no real
  CVE code (0 paired blocks on the 8,277 of 8,669 OSV real-CVE pairs that are not PHP superglobal reads) ; the diff reviewer flags
  19 % of real CVE-introducing commits vs 2.1 % of ordinary commits. All three stay notices, never blocking
  (`deep-scan-block` is still opt-in). Opt out with `deep-scan: "false"` ; `"true"` keeps the old explicit mode.
- **Repo-purpose classifier on by default** : in a course, lab, CTF, webshell or offensive-tool repo, pack and Deep
  Scan blocks become advisory annotations (the reason is printed in the log; cross-tenant leaks still block).
  Measured on the blind-labelled blocking rows : xss 52/87 → 51/73, 13 of the 14 removed rows were not true positives.
  Keep blocking on with `purpose: product` in `.slopgrade.yml`, or turn the classifier off with
  `SLOPGRADE_PURPOSE_CLASSIFIER=off`.

### Added
- **Opt-in untrusted sources** : the Action input `untrusted-inputs: "cli,queue"` makes CLI arguments (`sys.argv`,
  argparse values, `process.argv`, `os.Args`, `ARGV`) and / or queue payloads (SQS / Lambda records, Kafka / RabbitMQ /
  Pub-Sub message bodies) untrusted for the injection checks of THIS repo. Off by default : a CLI tool runs with its own
  user's privileges. The run log names what was turned on.
- **Per-repo pre-pass for the paid packs** : when the paid bundle exports `PRO_PREPARE`, the client runs it once over
  the walked files and passes its result to each paid pack. It runs in your CI and nothing new leaves the runner. The
  timing-comparison pack uses it to check whether a request handler calls the function. A bundle without it, or a
  pre-pass that throws, runs every pack as before.

### Fixed
- **Path traversal** : a value returned by a helper in the same file whose body sanitizes or contains the path
  (basename / realpath + startswith / commonpath / a `..` check) is no longer a traversal source ; a helper that only
  joins keeps the taint (mirror of maxor-tech/slopgrade#1604).
- **XSS value flow** : a superglobal that only selects one of two literals, `innerHTML` from a constant table entry, a
  response that is not HTML (attachment, XML, JSON, plain text) and an inline `<>"` strip no longer count as an HTML sink
  (blind-labelled evidence harvests v7 / v8, 2026-11-02 ; mirror of maxor-tech/slopgrade#1599).
- **XSS** : Jinja `Markup(...).striptags()` and PHP `strip_tags` return plain text with every tag removed, so they no
  longer count as an HTML sink value (found by the targeted evidence harvest v7, 2026-11-02, labelled blind).
- Found by the second independent test set (v2, 600 other unseen repos, labelled blind) :
  - SSRF : the Ruby `open(params[…])` / `Net::HTTP` rule applies to Ruby files only — a Python
    `open(params["path"], "w")` is a dict lookup and a file write. `Net::HTTP.get(URI(params[:url]))` now fires.
  - XXE : `const LIBXML_NOENT = …` declares the constant ; it passes no flag to a parser.

## [0.13.0] — 2026-11-01

Depth release (expert-panel roadmap) : SQL injection read on the syntax tree (tree-sitter, vendored), statements
instead of physical lines, sanitizers by their effect, framework / MCP / LLM sources, ORM by-id access, SnakeYAML
version awareness, a verdict receipt and scoped exceptions. Mutation invariance : a call split across lines 3/9 → 9/9,
several statements on one line 0/13 → 13/13. Cross-tenant (BOLA) benchmark : 12/12 vulnerable cases flagged, 1/13 false
flag (advisory).

### Added
- **SQL injection on the syntax tree** for Python, JavaScript and TypeScript (`src/ts-ir.mjs`, `src/sqli-ir.mjs`,
  `src/sqli-best.mjs`). The tree reads expressions, not lines : only a sink's first argument is the statement (a bound
  parameter is safe), values flow through assignments / destructuring / tuples, placeholder lists
  (`','.join('?' for _ in xs)`) are constant text. The line reader's inter-procedural and cross-file hits are kept.
  Measured on 5,300 public repos : every shared hit kept, the product-code false flags of the line reader removed, no
  new product-code hit. Other languages keep the line reader.
- `vendor/tree-sitter/` : the tree-sitter runtime and four grammars, copied unchanged from
  `@vscode/tree-sitter-wasm@0.3.1` (MIT, WebAssembly — no native code, no install, no network ; hashes in its
  `NOTICE.md`). If it cannot load, every file keeps the line reader.
- **ORM by-id access** (`src/orm-access.mjs`) for the cross-tenant check : Django ORM (`Model.objects.get(pk=…)`,
  `get_object_or_404`), ActiveRecord (`Model.find`, `find_by`), Spring Data (`xRepository.findById`,
  `findByIdAndOrgId`) and GORM (`db.First(&m, "id = ?", …)`), with each ORM's model columns (models.py, db/schema.rb,
  JPA `@Entity`, GORM structs). They feed only the server's **advisory** IDOR check and never the tenant
  classification, so no blocking verdict changes. Go request accessors (`c.Param`, `URL.Query().Get`, `mux.Vars`)
  count as request ids.
- **`.slopgrade-exceptions`** — accept one finding (pack or rule · file · optional line) until a date, with an owner and
  a reason. It is still reported, as excepted, and no longer blocks ; past its date it blocks again. Read from the base
  branch on a pull request. Cross-tenant leaks, globs and open-ended entries are refused.
- **Verdict receipt** in the CI log (app commit · pro bundle · pack ledger · blocking-policy hash), shape-checked.
- **Framework, MCP and LLM sources** (`src/sources.mjs`) : Spring / .NET / Flask / FastAPI handler parameters, Next.js
  `searchParams`, Laravel `$request->input`, `req.cookies` / `req.headers`, MCP tool arguments and LLM output are
  untrusted ; the SQL and path sinks gain the JdbcTemplate / JPA / RawSQL / Laravel / Rails / GORM / Prisma raw and the
  PHP / Java file APIs.
- **Access facts** of a by-id query (`idFromRequest`, `ownerCheckNear`) for the server's advisory IDOR check.

### Changed
- `insecureDeser` : **SnakeYAML version awareness**. The client reads the repo's SnakeYAML major from `pom.xml`,
  `build.gradle[.kts]` or `gradle/libs.versions.toml` (a Spring Boot 3.1+ parent counts as 2.x ; the lowest major
  wins). SnakeYAML 2.x rejects global tags, so a load is gated : it fires only with a request source on the line. An
  unknown version, 1.x, or a `setTagInspector(…)` in the file stays HIGH. A Java `yaml.load` now carries the SnakeYAML
  label (it used to get the PyYAML one), and a `Yaml(new SafeConstructor(…))` load is not reported.
- The extractors read **statements, not physical lines** : a call broken across lines is read whole, and several `;`
  statements on one line in order.
- A **sanitizer acts by its effect** : an escaping call cleans only the value it returns ; an ignored result, a safe
  sink or a bare `if (x)` no longer clears a request value. SSRF taint follows a new variable when it controls the host.

### Security
- **Comment evasion closed** (expert-panel red team). A trailing comment no longer decides a taint sink or sanitizer :
  `el.innerHTML = h; // sanitize` and `console.log(c); // validate` used to clear the taint of a request value, so the
  finding vanished. And the decompiled-source skip now applies only to `.java` / `.kt` / `.cs` files with the decompiler
  banner in the first 5 lines or the JADX marker directly above a type declaration : one `// Decompiled with CFR` comment
  in a JS / Python file used to switch the injection extractors off for the whole file. No labelled row changes.

### Fixed
- Found by an independent test set (178 findings on 600 repos never used for tuning, labelled blind) :
  - path traversal : `Image.open(BytesIO(data))`, `pdfplumber.open(BytesIO(...))`, `Image.open(upload.file)` decode an
    uploaded in-memory stream, not a path. The same `.open` on a request-chosen path still fires.
  - `weakCrypto` : an `"rc4"` object key, module metadata (`name: "rc4"`), or a label map (`'arc4': 'ARC4'`) names a
    module or an option ; a cipher setting (`cipher: "rc4"`) and an API use still fire.
- Cross-tenant : a Prisma `where: { id }` **shorthand** is an id constraint. `update({ where: { id }, data })` was
  read as an unscoped update, a false hard leak that blocked the build. Found by the new BOLA benchmark.
- ORM IDOR advisories (measured on 5,300 public repos) : a controller that uses Pundit / CanCan / Django object
  permissions / Spring method security anywhere in the file counts as checked ; Spring `existsById` is a probe, not
  an access.
- `insecureDeser` : an in-memory **deep clone** (an object written to a `ByteArrayOutputStream` through an
  `ObjectOutputStream`, then read back from that buffer's own bytes) is self-produced data, not attacker input. It is
  now gated like a local-file stream. Labelled wrong blocks 16 → 13 ; every labelled true finding still fires (3/3).
  A buffer that also receives raw bytes, or an `ObjectInputStream` over any other stream, stays HIGH.
- `insecureDeser` : a YAML load of a file the code opens from its own disk (`with open(p) as f: yaml.load(f)`,
  `InputStream s = new FileInputStream(file); yaml.load(s)`) is the trusted local-file case. It is now gated.
  Labelled wrong blocks 13 → 6 ; every labelled true finding still fires (3/3). A string, a parameter, a
  request-chosen path or a variable reassigned after the open stays HIGH.
- `cmdi` : the PHP rules read only the code inside `<?php … ?>` blocks. CSS text around a PHP echo
  (`top: expression(eval(…<?php echo … $_GET … ?>))` in a `*.css.php` theme) is not a PHP `eval`. Labelled wrong
  blocks 5 → 2 ; every labelled true finding still fires (2/2). A `?>` inside a quoted string does not close a block.
- `xxe` : `setExpandEntityReferences(true)` (the JAXP default) on a factory that also disallows the DOCTYPE, or turns
  both external general and parameter entities off within 20 lines, loads no external entity. Labelled wrong blocks
  1 → 0. A factory with only one entity kind off, or a feature turned on, still fires.
- `weakCrypto` · `insecureDeser` · injection rules : a **decompiled** source file (JADX `/* loaded from: … */`, CFR,
  Procyon, FernFlower, JD, JetBrains decompiler headers in its first 60 lines) is a decompiler's output, not the pull
  request author's code, and is skipped like a packed build. Labelled design blocks 7 → 0 ; no labelled true finding is
  in a decompiled file.

## [0.12.2] — 2026-10-31

Precision release : the PR-replay benchmark labels (run2) re-checked on the current extractors, every labelled
file re-scanned at its commit. Wrong blocks still firing : weakCrypto 15 → 0, cmdi / path traversal / sqli / xss
38 → 23. Every labelled true finding still fires (49/49).

### Fixed
- `weakCrypto` : a bare `"rc4"` that is one item of a **name list** (a keyword list, a build manifest, a
  javascript-obfuscator `stringArrayEncoding: ["rc4", "base64"]`), a bare literal only inside a **trailing comment**,
  and a Java **enum constant** `DES("6", "…"),` are not cipher uses. A list made only of cipher names, an object value
  (`"cipher": "rc4"`) and every API use still fire.
- A rule named after a language (`php-`, `ruby-`/`rails-`, `py-`, `node-`/`react-`, `java-`) fires only on that
  language's files : `ruby-exec` no longer fires on Java or Python, `py-open` no longer on Java.
- A packed or vendored single-file build (long joined lines, such as Adminer) is skipped by the injection extractors.
- `xss` : an echo of a ternary that only compares the superglobal and outputs two literals is not XSS.
- Path traversal : `fopen` / `readfile` / `file_get_contents` on a literal `http(s)://` URL is a fetch, not a local
  path (`include` of a URL still fires) ; a sink whose first argument is a plain quoted path is a constant file.

## [0.12.1] — 2026-10-27

### Fixed
- A Deep Scan finding kept as a warning by block confidence now says why in **every** channel : the PR review (summary bullet + inline comment), the log line and the SARIF message carry `(advisory — block confidence 0.13 below 0.45)`, not only the annotation. A count line under the Deep Scan header says how many findings block confidence kept as warnings and how to opt out. In the PR review such a row wears ⚪ **advisory** instead of 🟡 medium, and a long detail is trimmed before the note, never through it.
- The same holds for the two other reasons a finding does not block : a pack in the server calibration window `(advisory — calibration window)` and a non-product repository `(advisory — teaching repository)` now carry their reason in the PR review and SARIF, with the ⚪ advisory badge. Found on a live end-to-end PR, where the review showed a bare 🟡 medium with no reason.
- **Annotations landed on line 0 with no title — for every pack, every customer.** GitHub separates workflow-command properties with commas ; the Action wrote `line=8 title=…` with a space, so GitHub read the line as « 8 title=… », stored line 0 and dropped the title. The check-run annotations therefore never showed inline on the diff. All five file annotations (cross-tenant, packs, Deep Scan, library candidates, change review) now write `line=8,title=…` ; a test parses every emitted annotation with GitHub's grammar.
- The Step Summary (run page) says what this PR blocks on (`This PR 2 new findings · 0 blocking`) and, when Deep Scan ran, what it found, what blocked and how many findings block confidence kept as warnings.
- Every run printed « Node.js 20 is deprecated » because the Action pinned `actions/setup-node` v4 : now pinned (by SHA) to v7.1.0, which runs on node24. The README snippet uses `actions/checkout@v7`.

## [0.12.0] — 2026-10-27

First tagged release after 0.11.2 : it also carries the 0.11.3 fixes below.

### Changed
- **Block confidence is ON by default in the GitHub Action.** With Deep Scan enabled, it sends three numbers
  (`repo_off`, `repo_teach`, `readme_len`) plus schema/extractor versions; README text never leaves the runner.
  Set `block-confidence: "false"` to opt out. Direct CLI use remains opt-in with `--block-confidence`.
  The hosted switch `SLOPGRADE_BLOCK_CONFIDENCE` must also be ON. Demoted Deep Scan annotations now state
  the block-confidence score and threshold, each to two decimals; other annotation text is unchanged.

### Fixed
- `weakCrypto` no longer reads a parenthesised catalog literal (`"DES(Unix)"`, a hash-identifier table) or a `DESKeySpec` type in a signature as a cipher use ; `new DESKeySpec(` and `DESKeySpec.x(` still fire (benchmark 2026-10-26, dev split : 5 wrong blocks).

### Added
- **Repository purpose.** A deterministic, local classifier (`src/repo-purpose.mjs`, `repoPurpose()`) tells product repos from
  teaching / lab / CTF / offensive-tool repos. With `--gate`, a non-product repo gets its **pack and Deep Scan blocks as
  advisory warnings**, with the reason and the override printed in the log. Cross-tenant hard leaks still block.
  - Signals: README title / first paragraph, manifest description + keywords, top-level directory names, repository name.
  - A pull request reads all of it from the **base branch**, so it cannot reclassify its own repo.
  - Override: `purpose: product` in `.slopgrade.yml` (also read from the base branch). Opt-in: `SLOPGRADE_PURPOSE_CLASSIFIER=on` (default off while it is calibrated).
  - Measured on fresh held-out pull requests no rule was tuned on (benchmark 2026-10-25): static PR-block precision
    26.3 % → 31.3 %, Deep Scan 16.0 % → 17.4 %, no right block lost.

## [0.11.3] — 2026-10-25

Two false-block shapes found on the 52,577-PR benchmark (dev split), fixed in the same code as the hosted copies.

### Fixed
- `weakCrypto` no longer reads an import-path table as a cipher : a bare `"rc4"` / `"rc2"` whose key is an import path
  (`"crypto/rc4": "rc4"`) is a package name. Real RC4 / RC2 cipher calls still fire.
- `sqli` no longer flags PHP `->execute([...])` / `->execute(array(...))` : the values are bound to a prepared
  statement. Inline SQL built from request data still fires.

## [0.11.2] — 2026-10-24

Fixes found by replaying the client on 52,577 real open-source pull requests (benchmark 2026-10-24).

### Fixed
- Sample, tutorial and lab directories are no longer scanned : `*-examples`, `*-samples`, `*-demo(s)`, `example(s)-*`,
  `tutorial(s)`, `courses`, `labs`, `workshop(s)` are excluded from the walk (matched relative to the repo root, so a
  repository itself named `acme-demo` is still scanned) and ranked last for Deep Scan.
- `weakCrypto` no longer reports a release tag as a cipher : a bare `"rc4"` / `"rc2"` literal in a version file, a
  `PRE` / `prerelease` / `version` assignment or a list of pre-release tags is not a hit. Real RC4 / RC2 cipher calls
  still fire.
- Cross-tenant « RLS not enabled » findings now carry the file and line of the table definition (`rls.loc` in the
  fingerprint, bounded by the sanitizer), so a pull request is charged only for the tables it touches.

### Changed
- Copy: `deep-scan-block` precision now states the pull-request figure next to the real-CVE floor (≥78%, 25 of 32): on 52,577 ordinary open-source pull requests it blocked 259, 46 of them for a real flaw. No behavior change.

## [0.11.1] — 2026-10-23

### Changed
- README ready to be the GitHub Marketplace listing: what the Action catches and what is free come first, then a
  9-line **Quick start** pinned to the current release (it replaced a `<sha>` placeholder that failed on copy-paste).
  The full option block follows. A test fails any release whose Quick start does not pin `package.json`'s version.
- The README's link to slopgrade.ai pricing carries UTM tags (`utm_source=github&utm_medium=readme`), so traffic from
  the listing is attributable without a tracking pixel. No code change.

## [0.11.0] — 2026-10-23

### Added
- **Advisory offer.** When a private repo runs advisory, the server now says **why** it does not block and **who acts**
  (`offer` in the verdict). The run summary, the PR comment footer and the log render it:
  - a **Team member** whose repo is outside the Team pool gets « Ask your Team owner to cover this repo » (the owner
    gets « cover it from your pool »);
  - an account on the free plan gets the Team plan.
  The offer is validated before rendering: known reason, bounded sizes, links only on the origin the client called,
  markdown/HTML metacharacters stripped. An older server sends no offer → the previous generic link.

### Fixed
- The client no longer hard-codes prices. The advisory log line quoted retired per-repo prices ("from $24/repo/mo …");
  the summary banner said "not blocking on the free tier" even for a Team member's repo. The README pricing section now
  states the current plans (Team $299/mo flat for 50 private repos, then $4 / $3 per extra repo; Enterprise).
- In gate mode, the PR comment no longer says "the gate blocks only on critical/high findings this PR introduces" on a
  repo that has no blocking gate.

## [0.10.31] — 2026-10-22

### Changed
- `deep-scan-block` real-CVE block precision RE-MEASURED on the deployed engine (heisen-slop 7840066): **at least 78%
  (25 of 32 blocks) on the held-out GitHub-advisory split**, was 69–73%. Two engine rules turn a known false block into
  an abstention (Go `http.ServeFile` of the request's own URL path ; a Python statement call to a validator). The figure
  is a floor : every block on the fixed file counts as false. Benchmark precision (~94%) unchanged. Copy + version only.

## [0.10.30] — 2026-10-18

### Changed
- C note figures RE-MEASURED on the int8 SERVED model (deployed engine b421f19), replacing the §4.18 PyTorch
  numbers that shipped under "served as int8". On ccr-heldout-c (0 training overlap): **17.3% get a notice (189 of
  1,091), on the buggy hunk 3.3%** (PyTorch read 18.24% / 199), and **2.2% (180 of 8,196) of ordinary C commits**
  (PyTorch 2.26% / 185). The alarm is within noise; recall is ~0.9 pt lower on the served int8 than the PyTorch read.
  An honesty fix: the shipped number now matches the model the client actually hits. Copy + version + tests only.

## [0.10.29] — 2026-10-18

### Changed
- C++ hunks are now scored by **diff-v22** on a C++-EXCLUSIVE route (the same model as C, at its own C++ cutoff
  0.94041), which REPLACES diff-v17 and the union on C++ hunks (heisen-slop docs/55M-REAL-CVE.md §4.19, pre-registered,
  held-out read once; served as int8). On ccr-heldout-cpp real C++ CVE advisories: **11.3% get a notice (18 of 159), on
  the buggy hunk 1.9%**, vs 1.9% (3 of 159) for diff-v17 on the same set; **1.8% (48 of 2,652) of ordinary C++ commits**
  of fresh repos. The 0.10.22 C++ figures (diff-v17, 12% / 1.9% on a 217-advisory set) are superseded.

## [0.10.28] — 2026-10-17

### Changed
- C hunks are now scored by **diff-v22**, which REPLACES diff-v20 on the C-exclusive route (heisen-slop
  docs/55M-REAL-CVE.md §4.18, pre-registered, held-out read once; served as int8). v22 = the v21b recipe (PrimeVul
  trusted-introducing positives + real-diff negatives) on a fresh held-out split. On ccr-heldout-c (0 training overlap)
  real C CVE advisories: **18.2% get a notice (199 of 1,091), on the buggy hunk 3.4%**, vs 13.47% for diff-v20 on the
  same set; **2.3% (185 of 8,196) of ordinary C commits** (diff-v20: 2.20%). Higher recall at essentially the same false
  alarm; the int8 served model agrees with PyTorch on 99.49% of decisions at the cutoff. The 0.10.27 C figures (diff-v20,
  11.7% / 2.33% on the 1,426-advisory set) are superseded.

## [0.10.27] — 2026-10-16

### Changed
- C hunks are now scored by a **C-exclusive detector** (diff-v20) that REPLACES the served union on C, instead of the
  union measured before (heisen-slop docs/55M-REAL-CVE.md §4.17, pre-registered, held-out read once; served as int8).
  On **1,426 unseen real C CVE advisories** the commit that introduced the bug got a notice in **11.7%** (167), on the
  buggy hunk in 2.1%; **2.3% of 8,196 ordinary C commits** of fresh repos got one (191; 95% interval 2.0-2.7%). This is
  both higher recall and lower false alarm than the union it replaced (8.84% / 4.06%). The 0.10.21–0.10.25 union C
  figures (10% of 1,091; 3.4% of 8,049) are superseded.

## [0.10.26] — 2026-10-15

### Changed
- The hosted engine now scores Rust hunks with a Rust-only detector (diff-v19) on top of the served detectors
  (heisen-slop docs/55M-REAL-CVE.md §4.16, pre-registered, read once). On **214 unseen Rust CVE advisories** the commit
  that introduced the bug got a notice in **10.3%** (22; the served detectors alone: 1.9%), on the buggy hunk in 2.3%;
  **1.8% of 6,107 ordinary Rust commits** of fresh repos got one (95% interval 1.5-2.1%). More Rust bugs are caught at
  about twice the false-alarm rate of 0.10.23. The Rust note and `action.yml` state the new figures. No egress change.

## [0.10.25] — 2026-10-15

### Fixed
- The C false-alarm figure was too low. A pre-registered check on a larger pool of fresh repos (heisen-slop
  docs/55M-REAL-CVE.md §4.14, read once) found that **3.4% of 8,049 ordinary C commits** (277; 95% interval 3.1-3.9%)
  get a notice, not 2.2% (8 of 356). The summary and `action.yml` now state 3.4%. Recall is unchanged (10% of 1,091
  C advisories). A stricter C cutoff was tried and failed its pre-registered recall bar, so C is scored as before.

## [0.10.24] — 2026-10-14

### Changed
- The change-review summary now names the languages of the hunks that were not reviewed, e.g. `13 not reviewed
  (partial: C++ 12, Python 1)`. A C++ detector outage on the hosted engine now costs only the C++ hunks; the rest of
  the batch is still reviewed (heisen-slop #70). An older server without the per-language count keeps the old wording.
- Only known language keys with a positive whole count are printed; anything else from the server is dropped.

## [0.10.23] — 2026-10-14

### Added
- `change-review` reads **Rust** (`.rs`). **Egress:** with change review on, the changed lines of Rust files are now
  sent (opt-in and paid-repo rules unchanged; listed by `--print-payload`).
- The hosted engine scores Rust with its served detectors, unchanged (heisen-slop docs/55M-REAL-CVE.md §4.13).
- Held-out, at this 64-hunk cut: the commit that introduced the bug got a notice in **8.3% of 230 Rust CVE
  advisories** (19), on the buggy hunk in 2.2%; **1.0% of 6,298 ordinary Rust commits** of fresh repos got one (95%
  interval 0.8-1.3%). Most notices are false alarms; no notice is not a clearance.
- With this release change review covers the C family requested: C (0.10.21), C++ (0.10.22), Rust (0.10.23).

## [0.10.22] — 2026-10-14

### Added
- `change-review` reads **C++** (`.cpp` `.cc` `.cxx` `.hpp` `.hh`). **Egress:** with change review on, the changed
  lines of C++ files are now sent (opt-in and paid-repo rules unchanged; listed by `--print-payload`).
- The hosted engine scores C++ hunks with a C++-only detector (heisen-slop docs/55M-REAL-CVE.md §4.12); the other
  languages' scores are unchanged by construction. Its cutoff was calibrated on one half of 2,262 fresh C++ repos and
  checked once on the other half.
- Held-out, measured at this 64-hunk cut: the commit that introduced the bug got a notice in **12.4% of 217 unseen C++
  CVE advisories** (27), on the buggy hunk in 1.8%; **1.9% of 3,493 ordinary C++ commits** got one (95% interval
  1.5-2.4%). Most notices are false alarms; no notice is not a clearance.
- Three earlier C++ attempts failed their bar (false alarms 3.9-4.7%) and were not shipped; the doc lists them.
- `.h` stays C. Rust has too few advisories: not sent. The deep scan is unchanged (no C / C++ engine).

## [0.10.21] — 2026-10-13

### Added
- `change-review` reads **C** (`.c` / `.h`) again, measured this time at the Action's own cut (64 hunks per PR).
  **Egress:** with change review on, the changed lines of C files are now sent (opt-in and paid-repo rules unchanged;
  listed by `--print-payload`).
- Why 0.10.19 was withdrawn: its C numbers scored up to 400 hunks per commit; the Action sends 64.
- What changed: the bar was fixed before any number (heisen-slop docs/55M-REAL-CVE.md §4.10); validation adds OSV
  OSS-Fuzz C fixes; the served models are unchanged; held-out was read once, at 64.
- Held-out, per C advisory: the commit that introduced the bug got a notice in **10.5% (114 of 1,091)**, on the buggy
  hunk in 1.5% (16); **2.2% of ordinary C commits (8 of 356, 95% interval 1.1-4.4%)** got one. Compared with the
  withdrawn 0.10.19 claim (11% vs 1.6%), the ordinary-commit rate is HIGHER. Most C notices are false alarms; no notice
  is not a clearance.
- `.h` is read as C, also in C++ repos. C++ failed the bar (4.1%) and Rust has too few advisories: neither is sent.
  The deep scan is unchanged (no C engine). The other languages lose 0.1 point on validation from sharing the 64 slots.
- A notice now says "review the added code" when its hunk removes nothing (it said "review the removed lines" always);
  the run summary adds the C measurement when C hunks were reviewed.

## [0.10.20] — 2026-10-13

### Removed
- `change-review` no longer sends C (`.c` / `.h`) — 0.10.19 is withdrawn. Its measurement scored up to 400 hunks per
  C commit; the Action sends 64. Re-cut to the Action's 64 (heisen-slop docs/55M-REAL-CVE.md §4.9), the C validation
  set gives 4.0% of C introducing commits flagged vs 0.9% of ordinary C commits — below the bar fixed before the
  measurement (5%). C commits are large: 15% of them exceed 64 hunks, and the bug often sits past the cap. The hosted
  reviewer still accepts C, so a better measured C path can return without a server change. Every other language is
  unchanged (19% of real CVE-introducing commits vs 2.1% of ordinary commits).

## [0.10.19] — 2026-10-13

### Added
- `change-review` reads **C** (`.c` and `.h`). The hosted reviewer accepts C since heisen-slop #58; measured once on
  held-out real C CVEs (docs/55M-REAL-CVE.md §4.9): 10.7% of 1,669 C commits that really introduced a CVE get a notice,
  against 1.60% of 376 ordinary C commits — before this, C hunks were not sent (0%). C++ is not measured, so not sent.
  Only change review reads C: the deep scan has no C engine and its file list is unchanged. In a PR that mixes C with
  other languages, the C hunks share the 64-hunk cap (removals first, as before). Opt-in and egress rules unchanged:
  the C hunks are listed by `--print-payload` like the others.

## [0.10.18] — 2026-10-13

### Changed
- `change-review`: the stated measurement follows the hosted engine, whose new-vulnerable-code detector now pairs diff-v9
  with **diff-v13** (heisen-slop #57, docs/55M-REAL-CVE.md §4.8: trained with advisory-grade positives traced from NVD
  fix commits). Held-out once, cutoffs frozen: 19% of 5,468 real CVE-introducing commits get a notice (was 17%), against
  2.1% of ordinary commits (was 1.9%); the notice points at the buggy hunk in 3.9% of them (was 2.7%); 36% of security
  fixes undone still caught, at 0.23% false alarms per hunk (was 0.21%). Text only — nothing changes in what is sent.

## [0.10.17] — 2026-10-12

### Changed
- `change-review`: the stated measurement follows the hosted engine, which now serves **two detectors as one verdict**
  (heisen-slop #54, docs/55M-REAL-CVE.md §4.7): the reversed-fix set (a removed check) OR a new pair trained on the
  commits that really introduced CVEs (new vulnerable code). Held-out once, cutoffs frozen: 17% of 5,468 real
  CVE-introducing commits get a notice (was 9%), against 1.9% of ordinary commits (was 1.0%); the notice points at the
  buggy hunk in 2.7% of them (was 0.7%); 36% of security fixes undone still caught, at 0.21% false alarms per hunk.
  The `p` of a notice is now the engine's calibrated score (each detector's cutoff at 0.5). Text only — nothing changes
  in what is sent.

## [0.10.16] — 2026-10-12

### Changed
- `change-review` now reviews **new files and hunks over 40 lines**, cut into 40-line windows; 0.10.15 dropped them. 52%
  of the commits that really introduced a held-out CVE put the bug in such a hunk (heisen-slop docs/55M-REAL-CVE.md §4.6).
  Measured once on held-out with the same served model and threshold (SZZ, 5,468 CVEs):

  | | 0.10.15 | 0.10.16 |
  |---|---:|---:|
  | buggy line reaches the reviewer | 48% | 82% |
  | introducing commit gets a notice | 6.2% | 9.0% |
  | the notice points at the buggy hunk | 0.48% | 0.68% |
  | ordinary commit gets a notice | 0.78% | 0.96% |

  Still a guard against removed checks, weak at new vulnerable code — `action.yml`, `--help` and the run summary say so.
  Egress: the same rule (the PR's changed lines + 3 lines of context, at most 64 hunks); a new file's lines are changed
  lines and now count. The cut mirrors heisen-slop `scripts/action_hunks.py` (identical on 953 hunks of 200 real commits).

## [0.10.15] — 2026-10-12

### Fixed
- `change-review`: the stated measurement no longer over-claims. 0.10.13–0.10.14 said "36% of the
  vulnerability-introducing changes caught". That 36% was measured on security fixes played BACKWARDS (a check removed),
  not on the commits that really brought each vulnerability in. Measured once on those real commits (SZZ: git blame on
  each fix, 5,468 held-out CVEs, heisen-slop docs/55M-REAL-CVE.md §4.6): 6% of introducing commits get a notice, against
  0.8% of ordinary commits, and the notice points at the buggy hunk in 0.5% of them. The option is a guard against removed
  security checks, not a finder of new vulnerable code — `action.yml`, `--help` and the run summary now say both. Text
  only; no change to what is sent.

## [0.10.14] — 2026-10-12

### Changed
- `change-review`: the stated measurement follows the model the hosted engine now serves (the mean of three diff-reading
  55M models, one process each, heisen-slop #51). Held-out, per advisory, over 6,269 real CVE fixes of every kind: 36% of the
  vulnerability-introducing changes caught at 0.20% false alarms per hunk (was: 34% at 0.3%, one model, CWE-modeled
  advisories only). Text only — `action.yml`, `--help`, the run summary line. No change to what is sent.

## [0.10.13] — 2026-10-10

### Added
- `change-review` input (`--change-review`, opt-in, needs `deep-scan`, pull requests only). The PR's diff hunks (changed
  lines + 3 lines of context, at most 64, removals first) go to heisen-slop's diff-reading 55M. It lists the changes
  likely to WEAKEN security — most often a removed validation check, which no taint engine sees. Printed as triage
  notices, never blocking. Held-out real CVE fixes: 34% of vulnerability-introducing changes caught at 0.3% false
  alarms per hunk.

## [0.10.12] — 2026-10-09

### Changed
- **A refused run now says why.** When the server answers without a verdict (non-2xx), the CI warning prints the
  server's machine code and message, not only the status. Example: `server refused (HTTP 402: account-locked) — Team
  trial ended: add a card on app.slopgrade.ai to reactivate the account. — no verdict.` Only a plain code is
  echoed, the message is capped at 160 characters, and the line still goes through the log sanitizer. Behavior is
  unchanged: no verdict, exit 0 (unless `--strict`).

### Fixed — a free or public repo never uploads source to the deep scan
- With `deep-scan: "true"`, the client used to send the selected files' source whatever the plan, and the server
  refused them (402) after receiving them. The client now reads the plan from the verdict it already has and sends
  source **only for a paid repo**. On a free or public repo it prints `deep scan is a paid feature — no source was
  sent` and uploads nothing. `--print-payload` states the same condition.

### Fixed — the 22 free detectors re-synced with their calibrated server copies
Calibration fixes made to the hosted copies of these extractors had not reached this client. They ship here now,
measured on a 101-repository real-code corpus (178,535 files) through the full CI path:
- **SQL injection** — a bare `params` bind-parameter variable (`cursor.execute(sql, params)`) is no longer a user
  source ; Ruby `params` must be accessed (`params[:x]`, `params.require`, …) ; a ternary between two constant strings
  no longer taints ; `find_by_sql("… '#{params[:name]}'")` now fires. Go and .NET gain the intra-function taint pass
  (`q := "SELECT …" + r.FormValue(…)` … `db.Query(q)` ; `var sql = "…" + id` … `new SqlCommand(sql, …)`).
- **Command injection** — sources must be accessed (`request.args`, `req.query`, …) : the word `request` inside a
  constant path and a local `req` variable no longer fire ; the `child_process` module form with the request value
  inside the command now fires ; a Ruby backtick inside a quoted string (an exception message) no longer fires.
- **Path traversal** — only a bare `open()` / `send_file()` fires (`opener.open(req)`, `Image.open(requests.get(…))`
  and methods named `open` did) ; a hash / uuid of the request value is not traversable.
- **SSRF** — Ruby `open` must be the Kernel call on `params[…]` (`fs.open(params.x)` in TypeScript did).
- **Weak crypto** — names inside messages / comparisons (`strcasecmp($c, 'rc4')`, an "ARC4 key" error string) and a
  class named `DES` no longer fire ; `RC2.Create()` and `new RC4(` are recognised.
- **Insecure deserialization** — a ruamel `YAML()` instance's `.load`, a local-file `unsafe_load` / `ObjectInputStream`
  without a request source, and a typed `[JsonProperty(TypeNameHandling…)]` member are no longer findings.
- **XXE** — a `LIBXML_NOENT` that is tested or cleared, and `DtdProcessing.Parse` next to `XmlResolver = null`, no
  longer fire.
- **Secrets** — GitLab, Google OAuth client-secret, SendGrid, npm and Square credential formats ; a Slack token with no
  digit (a hand-written placeholder) no longer fires.

## [0.10.11] — 2026-10-01

### Added
- **Deep scan: PR-scoped analysis.** On a pull request, each changed file the deep scan sends also carries the line
  ranges the PR changed (`changed: [[start, end], …]`). The ranges are read locally with `git diff -U0` from the base
  commit to the checked-out tree: line numbers only, no extra source, no network. GitHub's merge-commit checkout gets
  the numbers of the files actually sent.
- The hosted engine then analyses only the functions those lines touch and their in-file callers (heisen-slop
  `0cb20cb`; slopgrade route PR #1224). On OSV PyPI real-CVE fixes: 0 vulnerable files lost versus whole-file analysis,
  held-out paired 59 → 65, flagged-on-both-sides 76 → 54, engine time about −25 %.
- These files are analysed whole, exactly as before:
  - new files;
  - files with more than 2,000 ranges;
  - quoted paths;
  - every file on a push run;
  - every file when git cannot answer.
- The deep-scan line says how many files were analysed PR-scoped. A slopGrade server that predates the field ignores it.

## [0.10.10] — 2026-09-30

### Added
- **Deep scan: PHP.** `.php` / `.phtml` files are now deep-scan units (the hosted heisen-slop engines gained a PHP taint
  engine: xss, SQL, command, code, path, open-redirect, SSRF, deserialization, XXE). PHP sink markers are spelled so an
  ordinary Python / Ruby / JS file never becomes a marker (`echo` / `<?=`, never a bare `print`; an `include` of a
  `$var`, `__DIR__` or a concatenation, never a bare `require`). PHP superglobals count as a request source for the
  file ranking. Needs a slopGrade server that knows PHP (`/api/ci/heisen`, slopgrade PR #1199 — in production since
  2026-09-29): an older server refuses the WHOLE deep-scan request as soon as one unit has an extension it does not model.

## [0.10.9] — 2026-09-29

### Added
- **Library mode: candidates ordered by this repo's history.** When the server reorders the triage list by what this
  repo's maintainers fixed or dismissed before (slopgrade `candidatesRanked`: per class, fixed floats up, marked
  `heisen-ignore` sinks), the section says so in one line. Nothing is printed when there is no history yet.

## [0.10.8] — 2026-09-29

### Added
- **`.slopgradeignore`** — exclude paths the default exclusions miss (docs or marketing copy that shows vulnerable code,
  generated files). Gitignore-style subset: bare names match at any depth, a `/` anchors at the root, `*` / `**` / `?`.
  Applied to the free walk and the paid (pro) walk, so ignored files are never read and never fingerprinted.
- **Self-exemption guard:** on a pull request the file is read from the BASE branch (`git show origin/<base>:…`), never
  from the PR head — a PR that adds `src/` cannot hide its own findings. Match-everything patterns (`*`, `**`, `/`),
  negations and lines over 200 chars are refused with a warning; at most 200 patterns.

## [0.10.7] — 2026-09-28

### Added
- **Library mode: what became of the last run's candidates.** When the server compares this run's library candidates with
  the previous library run's (slopgrade `candidateOutcomes`), the triage section prints one line: resolved (gone, file
  scanned again, no `heisen-ignore` at the sink) · dismissed (the sink line is marked `heisen-ignore`) · still open · new
  · not re-scanned. Nothing is printed on a first library run, a partial scan or an older server.
- The triage section now says how to quiet a reviewed candidate: a `heisen-ignore: <reason>` comment on the sink line (or
  on a comment line just above) — the engine honours it on candidates since heisen-slop `aea8aa9`, like on findings.

### Changed
- A candidate's annotation line is the detector's own sink line when it sends one (one candidate per sink line since
  heisen-slop `aea8aa9`; before, one per class), else read from the evidence as before.

## [0.10.6] — 2026-09-28

### Added
- **Library mode** (`library-mode: "true"`, opt-in, with `deep-scan`). For a repo recognised as a **published package**
  (from its manifest, locally — applications are never affected and the log says so), the deep scan also lists the taint
  engine's **library-tier candidates** — a public function's parameter reaching a sink — as `::notice` annotations to
  triage. They are never findings: not in the gate, the PR review count or SARIF. Measured on real CVEs (paired: the
  vulnerable file flagged AND its fix not): recall about 1% → 9% (JavaScript), 1.5% → 5.6% (Python); about 2 in 3
  candidates remain after the fix. Package detection on a 32-repo check: 22 of 22 applications stay applications, 9 of 10
  libraries are recognised (a private monorepo root is conservatively treated as an application).

## [0.10.5] — 2026-09-28

### Changed
- **Deep scan: the files most likely to hold a flaw are sent first, and up to 80 of them.** On a large repo the file cap
  decided coverage, and ordering was by name inside two coarse groups. Measured on a 22-repo walk (repo-wide findings
  that fall inside the sent files): **76% → 91%**. Now, in order: this PR's files · files an extractor already flagged ·
  an unambiguous config rule (TLS verification off, `@csrf_exempt`, debug on, JWT unverified, ECB / weak cipher,
  insecure cookie flag, world-writable mode, XXE-enabling parser option) · a request value AND an injection-grade sink
  in the same file · a request value · any other marker. Inside each group, production code goes before dev-only paths
  (examples, scripts, tests, fixtures, benchmarks, docs) — never excluded, only ranked later. Examples: outline's four
  `rejectUnauthorized: false` files (of 942 candidates) and Ghost's admin SSRF handler were previously cut.
- Cap raised from 40 to **80 files** (2M characters unchanged). The slopGrade route stops dispatching past its time
  budget, so a large set degrades to « partial » in the log, never to a missing result. A file with no security marker
  is still never sent.

## [0.10.4] — 2026-09-28

### Changed
- **Deep scan: on a pull request, the files it changed are sent first.** The deep scan sends at most 40 files; on a
  large repo the PR's own code could fall past the cap (a 313-candidate repo sent a new request→shell helper 36th — one
  more request-reading file and it was never analysed). The PR's changed files are now read **locally from git**
  (`base...head` from the event — no network, no token), so `--print-payload` still lists exactly what is sent. A changed
  file is still sent only when it carries a security marker or an extractor hit — being in the PR never widens egress.
  Shallow checkouts or runs where git cannot answer keep the previous order. The log says how many analysed files the
  PR changed.

## [0.10.3] — 2026-09-28

### Fixed
- **Deep scan now reaches every detector the hosted engine runs.** The lexical pre-filter that decides which files MAY
  be sent (`deep-scan: "true"`) only knew the injection-era sinks, so 93 of the 116 (language × class) cells the hosted
  engines model could never be reached from a file without a free-extractor hit — Go `db.Query(`, Java `executeQuery(`,
  and every configuration rule (TLS verification off, JWT `none`, weak crypto, permissive CORS, insecure cookies, XXE,
  CSRF off, debug mode, world-writable modes, JNDI, LDAP, XPath, NoSQL, ReDoS, prototype pollution, SSTI…). The
  pre-filter is now one marker family per modelled class, pinned by a test that feeds one engine-verified positive per
  cell (`src/__tests__/fixtures/heisen-classes.json`). A file with no security marker is still never sent, and the caps
  (40 files / 2M characters) are unchanged.
- **Under the 40-file cap, files that read request input go first.** After the extractor-hit files, a marker file that
  also reads a request value (Flask/Django/aiohttp `request.*`, Express `req.*`, Rails `params[`, Go `r.*`, servlet
  `getParameter`, Spring `@RequestParam`…) is sent before a marker-only one — the likeliest place for a real flow.

## [0.10.2] — 2026-09-27

### Changed
- **Honest precision for `deep-scan-block`.** The README, the `deep-scan-block` input description and `--help` quoted
  only the benchmark number (~94%, « about 1 false block in 17 »). Measured on real-world CVE code — GitHub advisory
  files in their vulnerable and fixed versions, 49 blocks adjudicated one by one — the taint engine's blocks are right
  69–73% of the time (about 1 false block in 3–4), mostly because a project's own validation function is not
  recognised. Both numbers are now stated. No behavior change: the deep scan stays advisory by default and blocking
  stays opt-in.

## [0.10.1] — 2026-09-27

### Added
- **One-click fixes.** A finding with a deterministic, line-local secure rewrite — TLS verification off (`verify=False`,
  `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true`, `danger_accept_invalid_…(true)`),
  debug on in production (`app.run(debug=True)`, `<compilation debug="true">`) or `yaml.load` — gets a GitHub
  « Commit suggestion » inside its inline PR comment. Computed and **verified in your runner** (the finding's own detector
  no longer matches the rewritten line, and only a short span of the line changes) ; nothing leaves. New input
  `fix: suggest` (default) | `off`. The slopGrade /ci page already promised « N of these findings have a verified fix » —
  this is the client half it was pointing at.
- **Server kill switch for the PR-scoped gate.** The « clean as you code » rule lives in the Action and users pin tags,
  so a bad rule used to need a new release every user adopts. The server can now answer `gateScope: "repo"` to put
  every client ≥ 0.10.1 back on whole-repo counts at once (the introduced / debt split is still shown, and the review
  says the gate is temporarily judging the whole repo). Absent / any other value keeps the PR scope.

### Changed
- `action.yml` description shortened to fit the GitHub Marketplace listing (was ~280 chars) ; the `firewall-mode`
  input now says that on a pull request only what the PR introduces counts.

## [0.10.0] — 2026-09-26

Found by running slopGrade on its own repo : a 6-file PR got the repo's whole backlog — 26 findings, none on its own
lines, zero inline — and in gate mode would have been blocked by findings nobody in the PR touched.

### Changed
- **Clean as you code — the gate judges a pull request on what it introduced.** On a PR the client reads the diff
  and splits every finding into **introduced** (on a line the PR added or changed), **already in a file it changed**,
  and **existing debt elsewhere**. The blocking counts are scoped to the introduced part (`scopedBlocking`): pre-existing
  debt is reported, never blocks the PR. Push runs, and a PR whose diff can't be read (e.g. a private repo without
  `pull-requests: read`), keep the whole-repo counts and say so. Fail-closed where it matters: a blocking finding the
  client can't locate counts against the PR — except unlocated cross-tenant leaks (the server locates at most 20) on a
  PR that touches no schema file, which would otherwise block every PR of a repo with a leak backlog.
- **The PR review leads with the PR.** « This PR introduces N findings » (inline on its lines), then the ones already in
  the files it changed, then the debt as one count + a link — instead of « 26 finding(s) located ».
- **Step Summary** says what the gate counted on a PR (« Blocked — 1 blocking finding introduced by this PR »), plus the
  pre-existing blocking count, never the repo-wide totals it did not block on.

### Added
- Outputs `new-findings` and `preexisting-blocking` (empty off-PR). `blocking-findings` is now what the decision
  counted (PR-scoped on a pull request).
- The PR diff is read across all pages (GitHub's 3000-file cap), not the first 100 files, and once per run — the
  inline feed reuses it.

## [0.9.3] — 2026-09-26

Found by running slopGrade on its own repo.

### Fixed
- **Server-only tables were reported as cross-tenant hard leaks on the free tier.** The client never extracted the
  client-role `GRANT … TO anon|authenticated|public` / `REVOKE … FROM …` facts, and the egress boundary
  (`sanitizeFingerprint`) dropped `rls.granted` / `rls.revoked` anyway — so the server could never tell a REVOKE'd,
  server-only table from a client-reachable one. Both are now extracted (table names only, the same metadata class as
  `rls.on` / `rls.policy`) and whitelisted through the boundary with the same coercion.
- **Located cross-tenant leaks vanished from annotations, SARIF, the PR review and the Step Summary.** The server
  sends leaks as objects `{kind, table, file, line}`; the client parsed them as strings, so the log printed
  `[object Object]` and no leak ever got a location. `parseLeak` / `leakText` now read the object form (the legacy
  string form still works).

## [0.9.2] — 2026-09-26

### Fixed
- **Wrong price in the CI log and the README.** Both said « $8–29/repo/mo (volume pricing) »; the price is graduated —
  $24/repo/mo for repos 1–4, $15 for 5–10, $11 for 11–20 (20 repos = $296/mo) — or Team $299/mo flat for unlimited
  repos (source: slopgrade `lib/pricing.ts` FIREWALL_TIERS / TEAM_FLAT). 14-day free trial, no card, unchanged.

## [0.9.1] — 2026-09-26

### Fixed
- **Public and free-private repos were told « this repo is PAID … the pro extractors did not load » on every run.**
  The guard keyed on `gateEntitled`, which is also true for public and free-oss repos (they have the free gate, never the
  paid catalogue). It now keys on the server's exact `gateLevel === "paid"` (falls back to `gateEntitled` for a server
  that predates it).
- README / action.yml: the free tier **does** block — on public repos and on your first private repo (cross-tenant +
  the 22 OSS classes). The previous text said private repos never block.

### Added
- A paid repo that has not opted into the deep scan gets one `::notice` in the CI log saying how to enable it. Public
  and free-oss repos are never invited (the deep scan would answer them `402`).

## [0.9.0] — 2026-09-26

Blocking on the deep scan — your choice, with the cost stated.

### Added
- **`deep-scan-block` input / `--deep-scan-block` flag (default `false`).** With `deep-scan: "true"` and
  `firewall-mode: gate`, a **new** deep-scan finding (a `file:line` no detector pack reported) fails the check: it
  annotates as an error, counts in the `blocking-findings` output, and the block message names it. Measured block
  precision of the taint engine on held-out labeled code: 68/72 (~94%); 17/21 on the strictest slice (CodeQL Python).
- A finding that only confirms a line a pack already reported never counts twice.

### Unchanged
- Default behavior: the deep scan stays advisory; without `deep-scan`, no source leaves the runner. `--deep-scan-block`
  without `--deep-scan` is ignored with a warning. Advisory mode never blocks.

## [0.8.0] — 2026-09-26

The hosted taint engine, as an opt-in: cross-function flows the intra-function packs cannot see.

### Added
- **`deep-scan` input / `--deep-scan` flag (default `false`, paid repos).** Sends the source of a bounded set of
  sink-bearing files (≤ 40 files / 2M chars — extractor-hit files first, then files with a sink marker; a file with no
  sink marker is never sent) to `https://app.slopgrade.ai/api/ci/heisen`, which forwards it to the heisen taint engine
  and drops it (never logged, never stored). Findings follow a request value to its sink **across functions**.
  Measured on a paid sandbox with all 122 packs loaded: a request → helper → `check_output(shell=True)` flow reported
  by no pack is found by the deep scan.
- `--print-payload` lists the files the deep scan would send (`deepScan.files`), so the audit promise covers it.

### Security
- **The one mode that sends code is off unless you turn it on**, goes only to the canonical origin (never a custom
  `SLOPGRADE_ORIGIN`), and a server answer can only annotate a file this run actually sent. README, action and package
  descriptions now say « no source egress **by default** ».

### Behavior
- Advisory: deep-scan findings annotate as warnings and never fail the check (calibration window). A finding on a line
  another pack already reported is counted as a confirmation, not annotated twice. `402` (not paid), 5xx, network or a
  malformed answer are warnings — the verdict and exit code are never affected.

## [0.7.9] — 2026-09-19

The primary control for the paid pro-extractor path: cryptographic authenticity, not just integrity.

### Security
- **The pro bundle is verified against a pinned Ed25519 public key before it is ever written or executed.** The sha256
  check only proves the bytes weren't corrupted — the server supplies both the bundle and its hash, so a compromised
  server or a CA-valid MITM could match its own hash. A signature verified against a key the client *ships*
  (`PRO_BUNDLE_PUBKEY`) cannot be forged by whoever controls the response. An unsigned/invalid bundle is **never run** —
  the client degrades to the free packs. (`verifyBundleSig`, Ed25519 via `node:crypto`.)
- Ships **inert** until the public key is pinned: with `PRO_BUNDLE_PUBKEY` empty the check is skipped (unchanged
  behavior). Activation is a coordinated rollout — the server signs first (env private key), then this key is pinned.

## [0.7.8] — 2026-09-19

Runner-safety hardening of the paid pro-extractor path, from a wider adversarial security review.

### Security
- **The closed-source pro bundle is fetched ONLY from the canonical origin.** A custom `SLOPGRADE_ORIGIN` (staging, or
  an attacker who set `SLOPGRADE_ALLOW_CUSTOM_ORIGIN`) now falls back to the free packs instead of downloading and
  executing code from that origin — closing an RCE-via-custom-origin path.
- **The pro response is size-capped before parsing.** The body is read through a bounded reader (and a `content-length`
  pre-check) so an oversized/compromised response can no longer OOM the runner (`res.json()` was unbounded).
- **The bundle is written to a private (0700) unique temp dir with an exclusive (`wx`) flag and removed after import**,
  closing the predictable-filename symlink/TOCTOU race on shared self-hosted runners.

### Notes
- These reduce the blast radius of the pro path; the primary control — an Ed25519 signature over the bundle with a
  pinned public key (so a compromised server / MITM can't ship runnable code at all) — is tracked as the next step.

## [0.7.7] — 2026-09-19

### Fixed
- **Access-control / db-safety findings now land on their real file, with their own rule, in every channel.** These
  packs put a *DB table name* in `table` (not a `file:line`) and the real path in a separate `file` field. The old code
  located them via `table` — producing a bogus path like `orders:1`, mislabeling them as `cross-tenant-isolation-leak`
  in the SARIF, and dropping them from the inline PR feed entirely. A new `findingLocation()` resolves location from
  `file` when `table` isn't a `file:line`, and the redundant, wrongly-labeled SARIF path was removed — so the log, the
  PR review, and Code Scanning all show these findings on the right file under their own pack rule (`accessControl`,
  `dbSafety`, …), once each.

### Docs
- README documents that fork PRs get a read-only `GITHUB_TOKEN`, so the PR feed + Code Scanning upload are skipped
  fail-soft on external-contributor runs (the gate still runs).

## [0.7.6] — 2026-09-19

Hardening from an adversarial review of the v0.7.2–0.7.5 GitHub-native work.

### Fixed
- **The SARIF result cap no longer drops the most critical findings.** When a repo exceeds the 25 000-result limit,
  results are now sorted by severity before truncating, so `error`-level findings (SQLi, crypto, secrets…) are kept and
  only the lowest-severity ones are dropped — previously the cap kept insertion order, so criticals (built last) were
  sliced off first while low-severity notes survived.
- **Code Scanning upload retries on 429 (rate limit), not just 5xx**, and honors a `Retry-After` header — the most
  transient, most-retryable status was previously treated as a permanent failure.
- **The SARIF `uri` is now sanitized** (control characters stripped, like `message.text` already was), so a
  server-controlled path can't carry control bytes into the consumer's Security tab. `ident()` is control-stripped too.
- **`--strict --gate` no-verdict runs now emit outputs.** A fail-closed run (exit 1) with no server verdict used to
  write nothing to `$GITHUB_OUTPUT`, so a downstream `if: outputs.blocked == 'true'` read an empty string and could
  deploy anyway. A `verdict=no-verdict` / `blocked` sentinel is now emitted before every no-verdict early return.
- **The truncation warning is precise** — it fires only on genuine overflow (counting real candidates) and names the
  true count, instead of false-firing at exactly the cap.

### Changed
- The 403 message no longer assumes a missing permission: it notes the scope may already be granted and GitHub could be
  rate-limiting.

## [0.7.5] — 2026-09-18

### Changed
- **A SARIF result cap is now visible, not silent.** When a repo is large enough to hit the 25 000-result cap, the run
  logs a clear warning that Code Scanning shows only the first N and the rest are in the log + PR feed — closing the
  one remaining rough edge of the cap (the findings were never lost, but the truncation was previously unannounced).

### Added
- **A README badge snippet** consumers can add to show the diff is checked by the slopGrade Firewall.

## [0.7.4] — 2026-09-18

Consume the verdict in your own workflow, and harden the Code Scanning upload for huge repos and flaky networks.

### Added
- **Action outputs.** The step now surfaces `verdict` (advisory / gate-blocked / gate-unpaid / gate-pass), `blocked`,
  `hard-leaks`, `blocking-findings`, `conformance`, `entitled`, and `sarif-uploaded` (via `$GITHUB_OUTPUT`) — so a
  downstream step can act on the result (post to Slack, gate another job, render a badge) without re-parsing logs.

### Changed
- **The Code Scanning upload retries once on a transient 5xx / network error** (with a short backoff, mirroring the
  verdict POST) — a flaky moment no longer silently drops the upload. A 403 (missing scope) and other 4xx stay
  no-retry: they're permanent states, not transient.
- **The SARIF is capped at 25 000 results** (`MAX_SARIF_RESULTS`) so a very large repo never exceeds GitHub's per-run
  SARIF limit and 413s the upload; the truncated findings still appear in the log and the PR feed.

## [0.7.3] — 2026-09-18

Findings now land in GitHub's own Security tab — inline on the PR, tracked across commits, dismissible — with one permission line and no extra workflow step.

### Added
- **Automatic upload to GitHub Code Scanning.** The gate now posts its SARIF to the repo's Security tab itself
  (`uploadSarifToCodeScanning` → `POST /code-scanning/sarifs`), so findings also appear **inline on the PR "Files
  changed" tab**, tracked across commits and dismissible — GitHub's native security surface, **free on public repos**.
  It uses the caller's own `GITHUB_TOKEN` against their own repo (nothing new leaves the runner; slopGrade is never
  contacted for it), needs `permissions: security-events: write`, and requires **no** `codeql-action/upload-sarif` step
  and **no** action SHA to pin. Default on; `upload-sarif: "false"` opts out. A clean run uploads an empty report so
  fixed alerts auto-resolve.
- **The SARIF now carries every detector pack**, not just the cross-tenant and access-control findings — the same
  normalized feed the inline PR comments use, so the log, the PR review and Code Scanning all show the same findings.

### Changed
- `sarif-file` is now purely optional (write the SARIF to a file for a build artifact or a manual upload step); the
  Code Scanning upload runs whether or not a file path is set.

### Notes
- Fail-soft, as ever: without `security-events: write` (or on a private repo without GitHub Advanced Security) the
  upload quietly no-ops with a one-line hint — never a warning annotation, never a broken build, verdict unchanged.

## [0.7.2] — 2026-09-18

A rendered report on every run page — including push runs, where PR comments never appear — with every leak a one-click jump to the exact line.

### Added
- **A GitHub Step Summary is written on every run.** The gate now renders a markdown report to `$GITHUB_STEP_SUMMARY`
  (`stepSummaryMarkdown` + `emitStepSummary`): a verdict banner (✅ clean / ⚠️ advisory / ❌ blocked), the pattern +
  tenant key + conformance facts, the blocking-pack count, and the leak list — visible on the run page for **push runs
  too**, not just PRs (the inline review + sticky comment channels only fire when there's a PR to comment on).
- **Every `file:line` leak is a clickable link** to the exact line at the run's head SHA
  (`githubBlobBase` + `fileLink` → `<server>/<repo>/blob/<sha>/<file>#L<n>`). Off CI (no repo/SHA in the env) it
  degrades to plain code text — never a broken link. A paid repo's advisory report links straight to the offending line.

### Notes
- Purely additive and display-only: the gate's verdict and exit code are **unchanged**. The Step Summary is fail-soft
  (a write error is swallowed) and a no-op off CI, so it can never break a build.

## [0.7.1] — 2026-09-14

One PR notification instead of dozens, and a loud signal when a paid repo isn't getting its full catalogue.

### Changed
- **The finding feed posts as ONE PR review, not one comment per finding.** A findings-heavy PR used to email the
  author once per inline comment (~40 emails on a busy PR). The feed now posts a single review (`POST /pulls/N/reviews`,
  event `COMMENT`) carrying the summary in its body + every on-diff finding inline — one notification. A review rejects
  the whole batch if any comment is off-diff, so findings are first filtered to the PR diff (`parseAddedLines`); the
  off-diff ones remain fully listed in the summary body. Dedup + the 30-comment cap are unchanged; on a review-API
  refusal it falls back to a single summary comment (fail-open).

### Fixed
- **A paid repo no longer downgrades to the free tier silently.** `loadProPacks` returns quietly on a `402` (correct
  for a genuinely-free repo). But when the server verdict says the repo *is* entitled (`gateEntitled`) while the pro
  bundle didn't load, the entitlement chain broke (livemode drift / an unassigned slot / an unlinked repo) and a paying
  customer was getting only the 22 free packs with no signal. The client now warns loudly in that case, pointing at the
  repo's plan + slot at `/ci`.

## [0.7.0] — 2026-09-13

Paid repos now run the **full detector catalogue** — in your runner, with the same zero-egress contract.

### Added
- **Pro extractors for paid repos.** The hosted product judges ~120 detector packs ; this client ships the extractors
  for 22. A repo whose gate is paid now asks `POST /api/ci/pro-extractors` (with its OIDC token) for the closed-source
  extractors of the other ~100 packs, verifies the bundle (size-bounded, sha256-checked), loads it from a temp file
  and runs it **locally** — your source still never leaves the runner ; only fingerprints do. A free repo gets 402 and
  keeps its 22 packs. Every failure path (network, 5xx, hash mismatch, load error) falls back to the free packs with a
  warning — a pro hiccup never costs the verdict.
- **Egress boundary for the pro packs** (`sanitizeProFingerprints`) : a recursive, bounded scrub that keeps numbers,
  booleans and short strings under identifier-like keys and DROPS every key that could name source (`text`, `snippet`,
  `content`, `raw`, `value`, `secret`, `sql`, …). `--print-payload` inside CI now performs the pro ask too, so the
  printed payload stays byte-for-byte what is POSTed on the paid tier.
- **A coverage line on every run** — `slopGrade Firewall: N detector packs (free tier | paid · pro extractors <v>) ·
  M files scanned.` — a clean run is now distinguishable from a run that scanned nothing.
- The POST carries `proVersion` when pro packs ran (server-side diagnostics).

### Changed
- `--print-payload` in CI mints the OIDC token (to ask for the pro bundle) ; it still never POSTs the payload.

## [0.6.2] — 2026-09-13

Release-audit fixes (independent-repo install probe, 2026-09-13). No change to what leaves the runner.

### Fixed
- **All detector classes are now rendered.** The report loop iterated a hardcoded list of six legacy pack keys and
  silently dropped the server's `sqli / cmdi / xss / ssrf / xxe / insecureDeser / pathTraversal / weakCrypto / cors`
  blocks from the CI log, the inline PR feed and the SARIF — only `secrets` ever showed. The loop is now data-driven
  (`collectPackBlocks`: every pack object with a `count`), with one SARIF rule per pack (`buildSarif` `findings`).
- **Free-tier sample is no longer an empty annotation.** A withheld finding (rule `gated`, empty detail) now prints the
  class, the location and where to unlock, instead of `##[error][gated] `.
- **`--strict` fails closed on a blocked custom origin** (`SLOPGRADE_ORIGIN` without the opt-in is a no-verdict path).
- `CLIENT_VERSION` was stuck at `0.6.0`; it now tracks `package.json` (pinned by a test).
- `vendor/` is excluded from the scan (Go/PHP vendored deps, or a vendored copy of this client, no longer
  self-fingerprint).
- Workflow-command `file=` arguments are sanitized like every other server string.

### Changed
- README workflow: the job is named `slop` (the check name that « Protect main » in the app requires — a different job
  name left the protected branch waiting on a check that never runs) ; the free-vs-hosted table now states what the
  free tier actually shows (count + one located sample per class).

## [0.6.1] — 2026-09-11

Pre-publish hardening. No behavior change to detection or the exit boundary; the test suite is unchanged and green.

### Security
- **The composite action passes argv as an array** (`action.yml`), never a word-split string — a consumer who wires
  an untrusted value into `sarif-file` can no longer shell-inject in their own runner.

### Changed
- **Docs/comment hygiene for public release**: internal calibration-corpus references were removed from source
  comments. The free/paid boundary is now stated in the README ("Free vs hosted" + a price anchor), and the
  gate-unpaid CLI nudge names the price and the 14-day, no-card trial.

### Packaging
- `files` now ships `SECURITY.md` + `CHANGELOG.md`. Added a CI workflow (`node --test` on Node 22) and a
  `CONTRIBUTING.md`.

## [0.6.0] — 2026-09-10

Feed + default-gate release — the firewall now reports like a reviewer and defaults to blocking.

### Added
- **Inline PR comment feed**: every finding (cross-tenant leak *and* detector-pack finding) posts as an inline
  review comment on the exact `file:line`, plus a single summary comment updated in place. The feed is deduped
  (one marker per location) and capped at 30 comments. It posts only when the caller grants
  `permissions: pull-requests: write` and uses the caller's OWN `GITHUB_TOKEN` — findings post to the caller's PR
  and never reach slopGrade. No-op off-PR.
- **`packBlocking`** exit source: in gate mode, a blocking detector finding (critical|high — injection / crypto /
  secrets…) blocks the check on its own. The count is server-paywalled to 0 unless the repo is entitled, so the
  free tier is never blocked by it. Defaults to 0 — an older server response (no field) is unchanged.

### Security
- **Detector fingerprints now egress by whitelist** (`sanitizePackFingerprints`), matching the cross-tenant
  fingerprint. Every pack hit is rebuilt at the POST boundary to only `{file, line, kind}` plus the known scalar
  tags (`entropy`, `placeholder`, `high`, `secCtx`, `srcCtx`) — any other field is dropped before it can leave the
  runner, so a future extractor bug can never grow a source-bearing field that rides to the server. `--print-payload`
  shows exactly what is POSTed, byte-for-byte.

### Changed
- **`firewall-mode` default is now `gate`** (was `advisory`). A non-entitled repo in gate mode still stays
  advisory (the paywall fails open), so the default flip never blocks a free repo; it does surface the gate for
  entitled repos without an explicit opt-in. Set `firewall-mode: advisory` to restore report-only behavior.
- The block message now names the reason (the cross-tenant leak count and/or the blocking security-finding count).

## [0.5.0] — 2026-09-08

First public release of the open-source client — the **free tier**: the 10 highest-severity classes, run 100%
locally with zero source egress.

### Added
- **10 flagship detection classes** across JS/TS, Python, Go and .NET: SQL injection, command injection, XSS,
  SSRF, XXE, insecure deserialization, path traversal, hardcoded secrets, broken/weak crypto, and CORS
  reflected-origin. Each emits only `{file, line, kind}` — for hardcoded secrets, the value is discarded in the
  extractor and never leaves the runner.
- **Zero source egress**: the client posts only a structural fingerprint (file paths + `{file, line, kind}`).
  `--print-payload` prints the exact payload and exits, so you can audit what would be sent.
- **Zero-secret auth**: a short-lived GitHub OIDC token, audience-bound to the server origin. No PAT, nothing stored.
- **`--gate`** (block on a reliable hard leak in an entitled repo) · **`--strict`** (fail closed when no verdict) ·
  **`--sarif <path>`** (SARIF + inline PR annotations) · **`--help`**. Default is advisory (never blocks).
- Fail-open everywhere: a missing token, a 20s timeout, a network/server error never breaks your build.
- Origin-override guard: a custom `SLOPGRADE_ORIGIN` runs dry unless `SLOPGRADE_ALLOW_CUSTOM_ORIGIN=1`.
- Zero npm dependencies (only `node:*`). Node >= 22.

### Notes
- Detectors run **intra-function**. Cross-function / cross-file dataflow, the additional security classes, and the
  calibrated false-positive suppression are part of the hosted product at https://www.slopgrade.ai.
- Pin the commit **SHA** (`@<sha40>`) to freeze the exact code that runs in your CI.
