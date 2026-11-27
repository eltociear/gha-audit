# gha-audit recall on real compromised actions

Date: 2026-11-27. Until this pass, recall was measured only on self-written canaries in
`tests/fixtures/` (shaped after published write-ups). This file replaces "we wrote a canary
shaped like X" with "we scanned the real X" wherever the real commit is still publicly
obtainable. Everything was fetched read-only (GitHub REST API by commit SHA, or the Software
Heritage archive) and read as text. Nothing was executed, installed or built, and **no malicious
code is stored in this repository**: [`recall/manifest.json`](recall/manifest.json) lists each
artifact by action, commit SHA, payload-file SHA-256, source and detected severity only.

## What was obtainable

| Incident | Commits found | Obtainable | How |
| --- | --- | --- | --- |
| tj-actions/changed-files, 2025-03 | 1 (`0e58ed86`) | 1 | purged from GitHub (HTTP 422); **Software Heritage had archived the revision** - `dist/index.js` fetched from SWH content storage |
| reviewdog/action-setup, 2025-03 | 1 (`f0d342d2`) | 1 | still reachable on GitHub by SHA |
| TeamPCP trivy-action, 2026-03 | 76 tag targets (from the repository's activity log: the SHAs the tags pointed at when they were deleted on 2026-03-20) + `e0198fd2` | 73 carry the payload; 3 are clean commits without it (excluded) | dangling commits, still reachable by SHA |
| TeamPCP setup-trivy, 2026-03 | 1 (`8afa9b9f`, tag v0.2.5 at deletion) | 1 | dangling commit |
| TeamPCP kics-github-action, 2026-03 | 35 (tag->SHA list published by Wiz) | 33 | 2 return HTTP 422 (gone) |
| TeamPCP ast-github-action, 2026-03 | 81 tag targets deleted 2026-03-23 | **0** | every SHA returns HTTP 422 - unobtainable |
| xygeni/xygeni-action (3 SHAs), codfish/semantic-release-action (2), simonecorsi/mawesome (3) | 8 | **0** | 422 (gone) / 403 (repository disabled); not in Software Heritage |

A commit counts as malicious only if its payload file contains the incident markers
(`Runner.Worker`, `isSecret`, `tpcp`, the typosquat collector domains, or the encoded shell
payload); that label is independent of the scanner.

**Distinct payloads are what matter, and there are only 5.** All 73 trivy-action commits carry
a byte-identical `entrypoint.sh`; all 33 kics commits a byte-identical `setup.sh`. The 109
commits reduce to 5 payload files: tj-actions `dist/index.js`, reviewdog `install.sh`,
trivy-action `entrypoint.sh`, setup-trivy `action.yaml`, kics `setup.sh`. The three TeamPCP
payloads share most of their code (same memory scraper, same encryption and exfiltration tail).

## Protocol

- **Baseline:** rules at `333f374` (v0.1.0, frozen before the 2026-11-26 benign held-out run,
  never tuned on any real artifact).
- **Tuning split:** tj-actions, reviewdog, trivy-action `e0198fd2` (one sample per incident the
  rules were designed around, plus one TeamPCP sample).
- **Frozen:** new rules committed at `64e593d` (v0.2.0) **before** any held-out sample was scanned.
- **Held-out split:** setup-trivy `8afa9b9f`, the 33 kics commits, and the other 72
  trivy-action commits. The 72 trivy-action commits are byte-identical to the tuning sample and
  are reported separately as **not independent**.

## Results

| Split | Commits | Distinct payloads | v0.1.0 HIGH+ | v0.1.0 MEDIUM+ | v0.2.0 (frozen) HIGH+ | v0.2.0 MEDIUM+ |
| --- | --- | --- | --- | --- | --- | --- |
| Tuning | 3 | 3 | 3/3 CRITICAL | 3/3 | 3/3 CRITICAL | 3/3 |
| Held-out, independent payloads (setup-trivy, kics) | 34 | 2 | 34/34 CRITICAL | 34/34 | 34/34 CRITICAL | 34/34 |
| Held-out, duplicates of a tuning payload (trivy-action) | 72 | (1, same as tuning) | 72/72 | 72/72 | 72/72 | 72/72 |
| **All real artifacts** | **109** | **5** | **109/109** | **109/109** | **109/109** | **109/109** |

**Real artifacts scanned: 109 commits / 5 distinct payloads. Detected HIGH+: 109 (5/5 payloads).
MEDIUM+: 109.** There were no misses, before or after.

That is a good number with a narrow base. All five payloads use the same core technique - read
`Runner.Worker` memory, grep `"isSecret":true` records - which is exactly what the v0.1.0 rules
were written for (from the tj-actions / reviewdog write-ups). TeamPCP reused it in 2026, so the
2026 held-out commits are new artifacts but not a new technique.

## What was weak, and what changed (v0.2.0)

Every v0.1.0 detection hung on one signal family: the memory scrape. An ablation on the real
payloads shows how thin that was. With the memory-scrape lines removed (everything mentioning
`Runner`, `isSecret`, `/proc/`, base64, plus long encoded blobs), leaving the real collection +
encryption + exfiltration code:

| Real payload, scrape lines removed | v0.1.0 | v0.2.0 |
| --- | --- | --- |
| trivy-action `entrypoint.sh` | SAFE | CRITICAL |
| setup-trivy `action.yaml` | SAFE | CRITICAL |
| kics `setup.sh` | SAFE | CRITICAL |

v0.1.0 saw nothing in an AES session key wrapped with an embedded RSA public key
(`openssl pkeyutl -encrypt -pubin`) and `curl --data-binary @bundle` to a typosquat domain, or in
the fallback that creates a **public** repository with the stolen token and uploads the bundle as
a release asset. Two shell rules were added:

- `encrypted_exfil`: a public-key wrap (`openssl pkeyutl|rsautl -encrypt -pubin`, `PKCS1_OAEP`,
  OAEP `encrypt`) within 1,500 characters of a file upload (`curl --data-binary @`, `-T`,
  `-F x=@`, `requests.post(files=)`). CRITICAL with an embedded PEM public key or a credential /
  runner-memory signal in the same file, otherwise HIGH.
- `public_repo_drop`: `POST /user/repos` with `"private":false` plus an
  `uploads.github.com/.../releases/.../assets` upload in the same file. HIGH.

An inert canary (`tests/fixtures/mal-encrypted-bundle`) covers both.

## Benign precision, before -> after

Re-fetched benign sample, same method as the original calibration (GitHub topic search
`topic:github-actions` / `topic:github-action`, by stars, every `action.yml` in each
repository, `scripts/bulk_scan.py` with `--cache`), scanned with v0.1.0 and v0.2.0 on identical
bytes (`--offline` from the cache):

| | v0.1.0 (`333f374`) | v0.2.0 (`64e593d`) |
| --- | --- | --- |
| Benign `action.yml` files scanned (513 repositories, top of the topic search by stars, fetched 2026-11-27) | 607 | 607 (same bytes) |
| HIGH / CRITICAL | **0 (0.0%)** | **0 (0.0%)** |
| MEDIUM | 2 | 2 |
| LOW | 31 | 31 |
| Results that changed between versions | - | **0** |
| `encrypted_exfil` / `public_repo_drop` firing at any severity | - | 0 |

By runtime: composite 146, node24 144, docker 64, node20 25, node16 14, node12 3; 210 of the
`action.yml` files declare no runnable `runs:` entrypoint at the scanned ref (templates,
release-only `dist/`), as in the original calibration. This sample was drawn with the original
calibration's topic-search method, so it largely overlaps the calibration set rather than being
disjoint from it: it shows the new rules did not regress precision on popular actions, not a
fresh held-out FP rate (that remains the 0/665 in [FINDINGS.md](FINDINGS.md)).

## Still weak

- **Only 5 distinct real payloads, one technique family.** Recall on a genuinely new technique
  is unmeasured. The ablation is the only evidence for the second signal.
- **Unobtainable:** ast-github-action (81 SHAs, all purged), xygeni-action, codfish/
  semantic-release-action, simonecorsi/mawesome. Other 2025 incidents (GhostAction, Shai-Hulud)
  injected *workflow files*, not action code, and are out of scope for an action scanner.
- The Codecov bash uploader (2021) and ultralytics (2024) are covered by canaries only; their
  real artifacts were not part of this pass.
