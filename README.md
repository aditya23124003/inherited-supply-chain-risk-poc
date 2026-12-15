# inherited-supply-chain-risk-poc

A small, reproducible prototype I built while applying for the **OpenSSF Winter-Spring 2027 LFX Mentorship** track (*BEAR: Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*).

It takes 8 well-known open-source repos across Python, npm, and Go, runs **Syft** on each repo's root lockfile, builds a dependency graph in **NetworkX**, pulls **Deps.dev**, **OpenSSF Scorecard**, and **OSV** data with local disk caching, and writes out CSVs, JSON summaries, and a 2x2 plot. Everything here is real data from live tool and API runs on **December 15, 2026**—nothing mocked or filled in by hand.

![Inherited supply-chain risk summary across 8 sample repos](reports/inherited_risk_summary.png)

## How it works

```mermaid
flowchart LR
    A["config/sample_repos.yaml\n(8 repos: PyPI, npm, Go)"] --> B["Shallow git clone\n(--depth 1)"]
    B --> C["Syft (file:<root lockfile>)\nCycloneDX JSON SBOM"]
    C --> D["NetworkX DiGraph\n(manifest direct + SBOM +\nDeps.dev edges + go.mod indirect)"]
    D --> E["Deps.dev v3\n(SOURCE_REPO mapping,\nverified provenance first)"]
    E --> F["OpenSSF Scorecard API\n(overall + per-check scores,\n-1 kept separate)"]
    C --> G["OSV v1 querybatch\n(+ /vulns alias dedup)"]
    D --> H["analysis.py"]
    F --> H
    G --> H
    H --> I["data/*.csv\ndata/analysis_summary.json\nreports/inherited_risk_summary.png"]
```

A couple of deliberate details worth noting:
- **Root lockfile scoping:** Running `syft dir:<repo>` on `axios` or `mocha` originally pulled in hundreds of packages from `/docs/package-lock.json` (and `/tutorials/whatsup/go.mod` / `/api/prometheus/v1/paritytest/go.mod` on Go repos). Switching to `syft file:<repo>/<manifest_hint>` kept the sample honest to each library's actual root manifest.
- **No fake zeros or fake depths:** Missing Scorecard entries and unmapped repos stay labeled (`no_scorecard`, `non_github_repo`, `no_repo_mapping`, `api_error`). Scorecard `-1` (inconclusive/N/A) checks are excluded from failure-rate denominators. Packages with no edge path from the root stay `unknown` instead of getting stamped as depth `2`, and Go `// indirect` modules without a resolved exact hop edge get `depth=""`, `depth_label="transitive"`.
- **Alias deduplication for OSV:** `querybatch` often returns both `GHSA-...` and `PYSEC-...`/`CVE-...` IDs for the same issue, so the pipeline fetches `/v1/vulns/<id>` for unique hits and collapses aliases with union-find. On this run, **131 raw OSV IDs** collapsed to **95 canonical advisories**.

## Quick start / reproduction

You need Python `3.11+`, `git`, `syft`, and network access (only for a cold cache; re-runs use `.cache/`).

```bash
# 1. Install Syft if you don't have it (this run used syft 1.57.2)
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "$HOME/.local/bin"

# 2. Set up the venv and install the package
uv venv --python 3.12
uv pip install -e ".[dev]"

# 3. Run unit tests and lint checks (fully mocked HTTP, no network needed)
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/pytest -v

# 4. Run the real pipeline end-to-end
.venv/bin/bear-poc run
```

Useful flags: `--refresh-repos` re-clones into `/tmp/bear_repos`, `--refresh-sboms` reruns Syft instead of reusing `data/sboms/*.cdx.json`, `--skip-plot` skips matplotlib, and `--config <path>` swaps in a different YAML sample.

With a warm cache, the full run finished in **2.41s** (`cache hits=1169, misses=2, errors=0`). Note that `data/sboms/` and `.cache/` are gitignored, while the generated CSVs, JSON summary, and PNG plot are checked in so anyone can inspect the exact run outputs right away.

## Real findings (Dec 15, 2026 run)

Thresholds used for this run (configured in [config/sample_repos.yaml](config/sample_repos.yaml)):
- "Good" root Scorecard: `>= 6.5`
- "Low" dependency Scorecard: `< 5.0`
- Failing individual Scorecard check: `0 <= score < 5` (`-1` excluded)
- Shared upstream threshold: `in_degree_roots >= 2`

Across **8 repos** from 8 distinct GitHub orgs: **408 dependency occurrences** (**398 unique** `(ecosystem, name, version)` tuples; **175 direct**, **233 transitive**, **0 unknown depth**), **333** unique mapped GitHub repos (**288** with Scorecard records), **70 visibility-gap occurrences (17.2%)**, and **95 canonical OSV advisories** (**131 raw IDs**).

### Root summary (`data/root_summary.csv`)

| Repo | Eco | Commit | Manifest | Root Score | Deps (D / T) | Gaps (%) | Low-Score Deps (D / T) | OSV-Affected Deps (D / T) | Canon. OSVs |
| --- | --- | --- | --- | ---: | --- | ---: | --- | --- | ---: |
| `pytest-dev/pytest` | pypi | `25a8658c901c` | `uv.lock` | 7.9 | 30 (21 / 9) | 8 (26.7%) | 8 (5 / 3) | 6 (3 / 3) | 11 |
| `koajs/koa` | npm | `f01ca56999f0` | `package-lock.json` | 7.7 | 35 (22 / 13) | 1 (2.9%) | 14 (5 / 9) | 0 (0 / 0) | 0 |
| `axios/axios` | npm | `26fd9fd43a0c` | `package-lock.json` | 7.4 | 25 (3 / 22) | 10 (40.0%) | 11 (1 / 10) | 0 (0 / 0) | 0 |
| `cli/cli` | go | `46f1565c7f32` | `go.mod` | 7.4 | 169 (58 / 111) | 21 (12.4%) | 57 (19 / 38) | 0 (0 / 0) | 0 |
| `pallets/flask` | pypi | `49943b5a9441` | `uv.lock` | 7.1 | 78 (25 / 53) | 18 (23.1%) | 19 (5 / 14) | 7 (2 / 5) | 66 |
| `gin-gonic/gin` | go | `c46982bef4e6` | `go.mod` | 6.2 | 32 (15 / 17) | 9 (28.1%) | 15 (7 / 8) | 2 (1 / 1) | 3 |
| `mochajs/mocha` | npm | `7ba3304e7cac` | `package-lock.json` | 6.2 | 24 (16 / 8) | 0 (0.0%) | 14 (10 / 4) | 4 (3 / 1) | 11 |
| `encode/httpx` | pypi | `e347fb5e93b9` | `requirements.txt` | 5.7 | 15 (15 / 0) | 3 (20.0%) | 3 (3 / 0) | 3 (3 / 0) | 9 |

### 1. Common security gaps (unique scored dependency repos, `n=288`)

| Check | Failing / Evaluated | Fail Rate | Inconclusive (`-1`) | Mean Score |
| --- | --- | ---: | ---: | ---: |
| `Branch-Protection` | 174 / 183 | 95.1% | 105 | 1.15 |
| `CII-Best-Practices` | 272 / 288 | 94.4% | 0 | 0.31 |
| `Fuzzing` | 216 / 288 | 75.0% | 0 | 2.50 |
| `SAST` | 194 / 260 | 74.6% | 23 | 2.31 |
| `Pinned-Dependencies` | 155 / 253 | 61.3% | 35 | 3.57 |
| `Code-Review` | 162 / 288 | 56.2% | 0 | 4.25 |
| `Signed-Releases` | 19 / 35 | 54.3% | 253 | 4.29 |
| `Maintained` | 148 / 288 | 51.4% | 0 | 4.76 |
| `Token-Permissions` | 129 / 252 | 51.2% | 36 | 4.82 |
| `Security-Policy` | 146 / 288 | 50.7% | 0 | 4.85 |

Ecosystem split is noticeably different for `Maintained`: **77.8%** (49/63) of unique scored npm deps fell below 5, compared to **50.3%** (74/147) in Go and **32.1%** (25/78) in PyPI. Meanwhile `Vulnerabilities` was only present on **47 / 288** dependency repos (and **0 / 8** root repos) because Scorecard's default 14-check public API run skips it unless the project also uploads an 18-check GitHub Action result.

### 2. Hidden dependency risk

Among the **5 roots scoring `>= 6.5`** (`pytest`, `koa`, `axios`, `cli`, `flask`):
- **5 / 5 (100%)** inherit at least one low-scoring dependency (`< 5.0`), and **5 / 5** inherit them **transitively**.
- **2 / 5 (40%)** (`pytest-dev/pytest` at `7.9` and `pallets/flask` at `7.1`) inherit **OSV-affected dependencies**—both direct and transitive—while the other 3 well-scored roots had 0 OSV hits on their root lockfiles.
- High upstream Scorecard scores don't shield consumers who pin older releases: `cryptography` (`8.5`), `urllib3` (`8.7`), and `idna` (`8.7`) all look strong on Scorecard, yet older versions pinned in the Python lockfiles still matched active OSV advisories.

### 3. Shared ecosystem maintenance priorities (`data/shared_weak_points.csv`)

There were **30 shared upstreams** (`in_degree_roots >= 2` across distinct roots—multiple versions inside one root only count once). **12** landed in `high_priority_support` (either OSV hit on a pinned version or Scorecard `< 5.0`), **3** in `watch`, **7** in `visibility_gap`, and **8** in `healthy`. A few examples:

| Upstream | In-Degree | Eco | Depths (D / T roots) | Scorecard | Canon. OSVs (pinned ver.) | Framing |
| --- | ---: | --- | --- | ---: | ---: | --- |
| `github.com/pyca/cryptography` | 2 | pypi | 2 / 0 | 8.5 | 7 (`45.0.7`, `49.0.0`) | Pinned-version upgrade priority (strong upstream posture) |
| `github.com/urllib3/urllib3` | 2 | pypi | 0 / 2 | 8.7 | 5 (`2.6.3`, `2.7.0`) | Pinned-version upgrade priority (strong upstream posture) |
| `go:golang.org/x/net` | 2 | go | 1 / 1 | `non_github_repo` | 2 (`v0.62.0`) | Visibility gap (`go.googlesource.com`) + pinned advisory |
| `go:golang.org/x/crypto` | 2 | go | 1 / 1 | `non_github_repo` | 1 (`v0.58.0`) | Visibility gap (`go.googlesource.com`) + pinned advisory |
| `github.com/debug-js/debug` | 2 | npm | 1 / 1 | 2.8 | 0 | Low-Scorecard shared package (no OSVs) |
| `github.com/mattn/go-isatty` | 2 | go | 2 / 0 | 3.2 | 0 | Low-Scorecard shared package (no OSVs) |
| `github.com/tartley/colorama` | 2 | pypi | 1 / 1 | 4.1 | 0 | Low-Scorecard shared package (no OSVs) |

## Quirks & caveats I actually hit

- **Ecosystem scope isn't apples-to-apples yet:** Syft skips npm `devDependencies` by default when reading `package-lock.json` (so `axios` and `mocha` only show shipped runtime deps here), while `uv.lock` includes dev/test groups (which is why `pytest` and `ruff` show up inside `flask`'s SBOM). That's also why `flask` shows 66 canonical advisories across dev/test pins rather than just Flask's runtime deps.
- **GitHub-only Scorecard blind spot:** Deps.dev maps `golang.org/x/*` to their canonical origin (`https://go.googlesource.com/...`), which OpenSSF Scorecard doesn't index directly even though read-only mirrors live on GitHub. That accounts for all **17** `non_github_repo` occurrences in Go.
- **Noisy package metadata:** On the first run, `uvicorn` mapped to `github.com/sponsors/encode` (listed as `UNVERIFIED_METADATA`) instead of `github.com/kludex/uvicorn` (listed right below it with `PYPI_PUBLISH_ATTESTATION`). Filtering out non-repo GitHub routes like `sponsors/` and sorting verified provenance first fixed it immediately. One remaining edge case: `numpy@2.4.1` resolved to `github.com/numpy/numpy-release` (no Scorecard) instead of `github.com/numpy/numpy`.
- **Small sample caveat:** With 8 repos, max `in_degree_roots` is 2–3 within any single ecosystem. Treat the percentages here as a sanity check on the pipeline, not an ecosystem-wide census.

## How this maps to BEAR's 5 open design questions & GUAC

1. **Sampling:** This PoC picks 8 repos from 8 distinct orgs manually so cold runs finish fast. In the full project, I'd pull stratified cohorts from OpenSSF Criticality Score (plus a few mid-tier packages so the sample isn't just famous libraries) and explicitly separate runtime vs. dev/test lockfiles.
2. **Thresholds:** Cutoffs live in YAML instead of buried in code, and every report exposes individual check scores alongside the aggregate score—because `cryptography` (`8.5`) and `urllib3` (`8.7`) show why a single number misses pinned-version exposure, and `Branch-Protection`/`CII-Best-Practices` behave very differently across org sizes.
3. **Missing data:** Visibility gaps (`no_repo_mapping`, `non_github_repo`, `no_scorecard`, `api_error`) are first-class rows and percentages, never coerced to `0`. Same for Scorecard `-1` checks.
4. **Depth:** Shortest-path BFS handles real dependency cycles safely, combines Syft edges with Deps.dev `:dependencies` (npm/PyPI) and `:requirements` (Go), falls back to `go.mod` `// indirect` honestly without inventing a hop integer, and leaves genuinely unlinked packages as `unknown`.
5. **Fair reporting:** Shared weak points are framed as maintenance/support priorities and explicitly separate *upstream repo posture* from *consumer pinned-version advisories*—so a well-maintained project isn't lumped in with an abandoned one just because a consumer pinned an old version. Any newly discovered bugs would go through private maintainer disclosure, never public dashboards; this PoC only reads public OSV records.

### Plugging into GUAC during the 12-week mentorship

Right now the custom NetworkX graph + `.cache/` layer keeps the PoC easy to run in 2 minutes with zero services. For the full BEAR pipeline, I'd keep the same CycloneDX generation and data-quality guards (`root` manifest scoping, verified-provenance preference, `-1` handling) and swap the storage/query layer for **GUAC**:
- Ingest Syft CycloneDX SBOMs with `guacone collect files` (or the collector service).
- Run `guacone collect scorecard` and `guacone collect osv` so `CertifyScorecard`, `CertifyVuln`, and `HasSBOM` nodes live in one shared graph.
- Replace the Python aggregation step with GraphQL queries over `IsDependency` paths (with bounded depth) and `CertifyScorecard`/`CertifyVuln` joins, keeping the exact same visibility-gap counters so unindexed dependencies stay explicit in the public dataset.

## Repository layout

- [config/sample_repos.yaml](config/sample_repos.yaml) — sample repos, thresholds, and runtime settings
- [src/bear_poc/models.py](src/bear_poc/models.py) — dataclasses, PURL parsing, normalization, and canonical GitHub repo checks
- [src/bear_poc/config.py](src/bear_poc/config.py) — YAML config loader
- [src/bear_poc/http_cache.py](src/bear_poc/http_cache.py) — atomic disk JSON cache, per-host rate limiting, retries/backoff
- [src/bear_poc/sbom.py](src/bear_poc/sbom.py) — shallow clone, Syft root-manifest SBOM generation, direct/`// indirect` manifest parsing
- [src/bear_poc/graph.py](src/bear_poc/graph.py) — NetworkX directed graph builder and BFS depth tagger
- [src/bear_poc/clients.py](src/bear_poc/clients.py) — Deps.dev v3, OpenSSF Scorecard, and OSV v1 (`querybatch` + pagination + alias union-find)
- [src/bear_poc/analysis.py](src/bear_poc/analysis.py) — root summaries, check failure rates, Q2 hidden risk, Q3 shared priorities
- [src/bear_poc/plots.py](src/bear_poc/plots.py) — 2x2 matplotlib figure generator
- [src/bear_poc/pipeline.py](src/bear_poc/pipeline.py) & [src/bear_poc/cli.py](src/bear_poc/cli.py) — orchestration and `bear-poc` CLI
- [tests/](tests/) — mocked `pytest` unit tests covering normalization, manifests, cycles, caching, OSV pagination/aliases, gaps, and in-degree counts
- [data/](data/) & [reports/](reports/) — generated outputs from the Dec 15, 2026 run
