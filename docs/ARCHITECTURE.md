# Architecture

## The idea

Scanners **report**. One gate **decides**.

A scanner job succeeds when the scanner ran and wrote its report, even if it found problems.
The gate reads all reports, applies one policy and passes or fails the build. This gives a team:

- one place to tune what blocks a merge,
- one place to accept a risk, with an owner and an expiry date,
- one summary to read, not six logs: as a CI job summary and as a web page
  (`security-report.html`).

The gate **fails closed**. A missing report, an empty report, a broken policy file or a crashed
scanner job fails the build. "No findings" and "the scanner did not run" never look the same.

## One engine, three places

```
GitHub Actions  ─┐
Azure DevOps    ─┼─>  scripts/scan.sh <stage>  ─>  pinned Docker images  ─>  reports/
Your laptop     ─┘                                                              │
                                                    scripts/gate.py  <──────────┘
                                                    policy/*.yml
```

The CI files only check out code, call `scan.sh` and move files. So a finding in CI can be
reproduced on a laptop with the same scanner version and the same flags.

Scanner versions are pinned by digest in `scripts/scanners.Dockerfile`.

## Stages

Times were measured on a developer laptop with Docker Desktop, on this small sample app, with
images already downloaded. A fresh CI runner also downloads the scanner images (ZAP is about
1 GB compressed, Semgrep about 450 MB), so expect each job to take longer there.

| Stage | Tool | Why it is there | What it catches | Time here |
|---|---|---|---|---|
| Secrets | gitleaks | A pushed secret is already leaked. Deleting it later is not enough. | Keys, tokens and passwords anywhere in the history of the branch | 6 s |
| SAST | semgrep | Finds insecure code before it runs | Injection, unsafe `eval` and `pickle`, weak settings | 16 s |
| SCA | trivy fs | Most of an application is other people's code | Dependencies with known CVEs | 7 s |
| IaC and config | trivy config | A secure app in a privileged container is not secure | Root user, privileged pods, missing limits | 8 s |
| Container | trivy image | The base image has its own packages | CVEs in OS and language packages. Also writes a CycloneDX SBOM | 47 s |
| DAST | OWASP ZAP | Some problems only show in a running app | Reflected XSS, SQL injection, missing headers | 2 min 40 s |
| Gate | gate.py | One decision | Applies thresholds and the allowlist | a few seconds |

In CI the scanner jobs run in parallel, so the wall time is close to the slowest job (DAST).

### Secrets

Scans `git log` of the current commit, so it needs a full clone. A shallow clone is an error.
It does not scan other branches: a problem on someone's experiment branch must not block `main`.
Values are redacted in reports.

### SAST

Uses the free registry rulesets `p/python`, `p/owasp-top-ten` and `p/secrets`, plus a few rules in
`policy/semgrep/`. The local rules exist because the free rulesets did not report SQL built from
a string or `eval` on request data in the FastAPI sample app. Add your own rules there.
Metrics are off. No login is used. Registry rules are downloaded at run time.

### Dependencies

Reads lock files. Pin **all** dependencies, not only the direct ones, or the scanner cannot see
them. This repository uses `pip-compile --generate-hashes`.

### IaC and config

Scans Dockerfiles and Kubernetes manifests in the whole repository (not `tests/`).

### Container

Builds the image, saves it to a tar file and scans the file. The scanner never gets the Docker
socket. OS packages often have CVEs without a fix. With `only_fixable: true` those are warnings.

### DAST

Starts the image on a private Docker network, waits for the health path, then runs:

1. **ZAP baseline:** a spider and passive checks. Fast and safe.
2. **ZAP API scan:** reads the OpenAPI document and actively attacks each endpoint.

The API scan uses `policy/zap-api.conf`. Without a config file, ZAP only runs a small injection
rule set that skips cross-site scripting.

The scan attacks a throwaway container. **Do not point it at a shared or production system.**

Limits: the app must start without external services, and endpoints behind a login are not
tested. For those, give the app a test mode, or add ZAP authentication for your project.

## Making it faster on large repositories

| Stage | Options |
|---|---|
| All | Cache scanner images and the Trivy database. Run only the stages a change can affect (`stages` input), but keep a full scheduled run. |
| Secrets | On pull requests scan only the new commits (`--log-opts="origin/main..HEAD"`), and the full history nightly. |
| SAST | Use fewer rulesets. Use `.semgrepignore` for generated and vendored code. Scan only changed files on pull requests (`--baseline-commit`). |
| SCA and IaC | Already fast. Skip large folders with `--skip-dirs`. |
| Container | Smaller base images are faster to scan and have fewer findings. Use the Docker layer cache. |
| DAST | This is the slow one. Run the baseline on pull requests and the API scan nightly. Limit the OpenAPI document to the changed service. |

These are suggestions. Only the settings in this repository were tested.
