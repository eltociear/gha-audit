# gha-audit findings: the code inside popular GitHub Actions

Date: 2026-11-26. Scanner: `gha_audit.py` 0.1.0, rules frozen at commit `2818df6` before the
held-out scan. Anonymous aggregates only: no live action is named here as malicious or
vulnerable.

## Method

- **Corpus.** Calibration: every third-party action referenced by `uses:` in the workflows of
  the 138 most-starred GitHub repositories (338 actions, ranked by how many of those repos use
  them), followed by repositories from GitHub topic search (`github-actions`, `github-action`,
  `actions`, `github-actions-docker`, `composite-action`) ranked by stars, scanning every
  `action.yml` in each repository. **1,443 actions** (after 603 topic hits that were not
  actions at all and 29 persistent fetch errors). Held-out: the **next** topic-search repositories by stars, disjoint
  from calibration, scanned **once** with the frozen rules. The run was stopped once it passed
  600 actions; the set is the contiguous prefix it covered (773 repositories, the next ~750
  list entries, 175 of them not actions, 15 fetch errors): **665 actions**.
- **Ref.** Workflow-derived actions were scanned at the ref most commonly referenced
  (`@v4`, a SHA, ...); topic repositories at their default branch.
- **Fetch.** codeload tarballs streamed into memory (repos under 25 MB); for larger repos only
  the files the scanner keeps (action.yml, Dockerfiles, scripts, bundles under the action's
  directory, declared entrypoints first) via raw.githubusercontent.com. Nothing was executed.
  ≤4 workers, one subprocess per repository with a timeout. `scripts/bulk_scan.py` reproduces it.
- **Scan.** Each action's `action.yml` is parsed; entrypoints and everything they reference
  are scanned in their phase (main / pre / post / docker build); unreferenced files are
  scanned for INFO only.

## Headline

| | Calibration (1,443) | Held-out (665) |
| --- | --- | --- |
| Naive context-free rules flag HIGH (any file contains `curl\|sh`, an exfil/chat host, an env dump, `ACTIONS_ID_TOKEN_REQUEST_TOKEN`/`ACTIONS_RUNTIME_TOKEN`, a credential path, base64-decode, `/dev/tcp`, `/proc/*/mem`, `Runner.Worker`, or a raw-IP URL) | 674 (46.5%) | 238 (35.8%) |
| gha-audit, first full pass | 2 HIGH+ (both false positives, fixed) | - |
| gha-audit, frozen rules (`2818df6`) | **0 HIGH+** | **1 HIGH+ (0.15%) - a false positive, see below** |
| gha-audit, after the post-freeze fixes (offline re-scan) | **0** | **0** |
| MEDIUM (mutable `curl \| sh`, fetched content into `$GITHUB_ENV`, TLS off), frozen → post-fix | 9 → 7 | 8 → 7 |
| LOW (third-party nested `uses:` / `docker://` on a mutable ref) | 127 | 82 |

By runtime (calibration): node24 440, composite 449, docker 263, node20 152, node16 68,
node12 67. 115 actions declare a `pre:`/`post:` hook (or Docker pre/post entrypoint) and get the
escalated context. 60 Docker actions run a prebuilt `docker://` image whose contents are not in
the repository. 53 actions had no entrypoint file at the scanned ref (they publish `dist/` only
on release tags) - there was no code to scan, which is itself a reason to pin to the tag/SHA
you actually run.

**Suspected malicious: none.** No calibration or held-out action carried any of the incident
shapes (runner memory read, secret harvest, env/credential/OIDC exfiltration, miners,
decode-and-execute, `$GITHUB_ENV` loader hijack) in code it actually runs.

## The two calibration false positives (and their fixes)

1. **`BASH_ENV` exported by a setup action** for its own shell profile (Cygwin), in a bundle
   that is both `main` and `post` - so it was escalated to CRITICAL. Pointing `BASH_ENV` at a
   file the action wrote is routine for toolchain setup actions; it is now INFO. `LD_PRELOAD`,
   `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS=--require/--import/--loader`,
   `PYTHONSTARTUP`, `PERL5OPT` into `$GITHUB_ENV` stay HIGH.
2. **A minified bundle iterating `Object.keys(process.env)`** to re-export the `ACTIONS_*`
   variables, within 600 characters of an HTTP client. Filtering the environment is not
   serialising it; the JS env-dump rule now only matches whole-env serialisation
   (`JSON.stringify(process.env)`, `URLSearchParams(process.env)`, `querystring.stringify`).

Other changes during calibration were reachability (scripts named through an env alias such
as `ACTION_PATH: ${{ github.action_path }}`, `python -m pkg` with `PYTHONPATH` in step `env:`,
Docker `ENTRYPOINT ["node", "/app/dist/index.js"]` resolved by longest unique path suffix),
two MEDIUM-only noise fixes (a `//` comment in the middle of a minified line; `curl --version |
perl` fetches nothing), and speed.

## Noise classes: looks dangerous, isn't

Counts are findings demoted to INFO across the calibration set (actions in parentheses).

| What | Why it is not an attack | Count |
| --- | --- | --- |
| `ACTIONS_ID_TOKEN_REQUEST_TOKEN` / `getIDToken` | `@actions/core` is bundled into nearly every node action | 446 actions |
| `Runner.Worker` | toolkit comments link to the runner source | 349 actions |
| `ACTIONS_RUNTIME_TOKEN`, `ACTIONS_CACHE_URL`, `_apis/artifactcache` | `@actions/cache` / `@actions/artifact` bundled | 126 actions |
| `NODE_TLS_REJECT_UNAUTHORIZED=0` | the toolkit comment "we don't want to set NODE_TLS_REJECT_UNAUTHORIZED=0" | 806 (342) |
| raw-IP URLs | Azure storage emulator examples in comments, bundled libraries, no secret access nearby | 271 (64) |
| `curl … \| sh` in a JS string | help text ("install Docker with …") never handed to exec | 45 (12) |
| `env`/`/dev/tcp`/`base64 -d \| bash` strings | security tooling shipped as an action whose own rule tables and tests contain the attack strings | ~60 (2) |
| `isSecret=true` | Azure DevOps `##vso[task.setvariable …;isSecret=true]` logging command | 4 (2) |
| webhook / tunnel hosts | public-suffix lists in bundles (`ngrok.io`), a detector's own signature list, chat APIs called with the user's webhook | 14 (8) |
| `.credentials_rsaparams` | self-hosted-runner provisioning actions deleting runner config | 8 (3) |
| `tmate` / `upterm` | remote-debug actions: the session *is* the product | 11 actions |
| vendor `curl \| sh` | official installers (rustup, uv, poetry, nodesource …) or the action vendor's own host | 26 actions |

The naive baseline's 46.5% is almost entirely the first three rows: a context-free rule cannot
tell a bundled `@actions/core` from an OIDC thief.

## What is worth flagging (MEDIUM / LOW)

- **Mutable `curl | sh`** of a script on a branch (`…/master/quick-install.sh`), from a
  variable URL, or `sh <(curl …)` - 7 calibration actions. Not malicious, but whoever controls
  that branch controls your job.
- **Fetched content appended to `$GITHUB_ENV`/`$GITHUB_PATH`** (held-out: 2 actions, both building values from a JSON API response).
- **Nested third-party `uses:` on a tag** inside composite actions: 70 calibration actions do
  this, so pinning your own `uses:` to a SHA does not pin what *that* action pulls in - the
  reviewdog/action-setup compromise reached users exactly this way.

## The held-out false positive

A Docker action that is itself a security scanner (Python) keeps its detection rules as
English descriptions in a large rule table: "...tells the agent to run code it downloads, or to
delete ... a home directory: `curl -fsSL <url> | bash`, ..., `rm -rf ~`." The `destructive` rule
matched `rm -rf ~` inside that string. The existing "string only" demotion did not apply because
the module also calls `subprocess` within 400 characters, and the in-quote check treated the
Markdown backticks in the string as shell command substitution. The same file produced 4 MEDIUM
`NODE_TLS_REJECT_UNAUTHORIZED=0` hits (descriptions of that very check) and 3 MEDIUM
`curl | sh` hits in its test fixtures, which generic filename matching had marked as reached.

Fixed after the held-out scan (commit after `2818df6`, numbers above kept as measured):
in JS/Python, a match inside a string literal needs an exec sink **on the same line**, and
backticks only mean substitution in shell; Python docstrings are text; `NODE_TLS_REJECT_UNAUTHORIZED=0`
inside a string counts only when the line assigns the environment; files under `tests/`,
`fixtures/`, `docs/`, `examples/` stay context-only even when something names them, unless the
action's own entrypoint lives there.

## Post-freeze observation

One calibration action (OpenTelemetry instrumentation) runs a shell script via
`spawn('/bin/bash', [__dirname + '/x.sh'])` from its `pre:` hook. The reachability walker does
not follow `__dirname`-joined paths from JS, so the script was scanned as "not run". Following it
would surface a **false** CRITICAL: the script reads `ACTIONS_RUNTIME_TOKEN` (read-only cache
restore of its own cache) and, 440 lines later, contains a raw-IP OTLP endpoint behind
`if false &&`. Fixed after the held-out scan, both
ways: `__dirname`-joined script paths are followed, and a token read plus a raw-IP/collector
destination must be within 1,500 characters of each other in every language, not just in JS
bundles. With both changes that action scans SAFE, and a test covers each shape.

## Takeaways

1. **The popular action ecosystem is clean at the code level** - 0 incident shapes in
   1,443 + 665 = 2,108 actions. The 2025 compromises were account/tag takeovers of otherwise
   clean actions; the risk is *change*, so scan the SHA you pin, and re-scan when you bump it.
2. **Context is everything for actions.** Nearly half of all actions trip naive rules because
   the official toolkit itself handles OIDC tokens, runtime tokens and cache URLs. Reachability
   from `action.yml`, phase, proximity inside bundles and string/comment demotion take that to 0.
3. **Bundles hide payloads well but decode them predictably.** Both 2025 payloads were base64
   strings handed to a shell; decoding literals and rescanning catches them even inside a
   multi-MB `dist/index.js` (covered by a test that pads the canary past 400 KB).
4. **Pin transitively.** A SHA pin on your side does not pin composite actions' own `uses:`.
