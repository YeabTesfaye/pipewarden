# PipeWarden

**Six security checks and one clear decision on every pull request.**

PipeWarden is a reusable CI/CD security pipeline for GitHub Actions, with an Azure DevOps version.
It finds leaked secrets, insecure code, vulnerable packages, risky Docker and Kubernetes settings,
and flaws in the running app. It stops a merge only for findings that matter, so developers are not
buried in noise.

It uses free, open-source scanners. No accounts, API keys or tokens.

```mermaid
flowchart LR
    PR([Push or pull request]) --> S[Secrets<br/>gitleaks]
    PR --> C[Code<br/>semgrep]
    PR --> D[Dependencies<br/>trivy fs]
    PR --> I[Docker and Kubernetes<br/>trivy config]
    PR --> M[Container image + SBOM<br/>trivy image]
    PR --> Z[Running app<br/>OWASP ZAP]
    S --> G{Security gate}
    C --> G
    D --> G
    I --> G
    M --> G
    Z --> G
    P[/thresholds.yml<br/>allowlist.yml/] --> G
    G -->|no blocking findings| OK([Pass])
    G -->|blocking findings| NO([Fail])
```

## What you see

Every run writes one report that a manager can read and a developer can act on. This is the real
report for the demo branch, which is full of planted problems:

![PipeWarden report: the change is blocked, with counts and the reason per scanner](docs/screenshots/report-fail.png)

The clean `main` branch passes: [see that report](docs/screenshots/report-pass.png).

## How it helps a team

- **One decision, not six logs.** Scanners report, one gate decides. Any secret, or a Critical or
  High finding, blocks. Medium warns. Low is ignored. You can change this in one file.
- **Accepted risk is temporary.** Every exception has a reason, an owner and an expiry date. When it
  expires, the build fails until someone reviews it.
- **No silent gaps.** If a scanner does not run, the build fails. "Not checked" never looks like
  "clean".
- **Fast.** About 2 minutes on GitHub Actions for the small sample app, because the scans run in
  parallel. Larger projects take longer.
- **Same result on a laptop.** `make scan` runs what CI runs, with Docker only.
- **The pipeline itself is hardened.** Pinned versions, read-only permissions, mapped to the
  [OWASP Top 10 CI/CD risks](docs/CICD_RISKS.md).

## Proof: planted problems and what caught them

The `main` branch is clean and passes. The `demo/vulnerable` branch has these problems, each
marked `PLANTED` in the code, and fails.

| Planted problem | Caught by | Severity | Gate result |
|---|---|---|---|
| Fake AWS-style key in `app/settings.ini` | gitleaks | Secret | Fail |
| SQL built with an f-string | semgrep | High | Fail |
| `eval` on user input | semgrep | High | Fail |
| `python-multipart==0.0.6` with known CVEs | trivy fs (also trivy image) | High | Fail |
| Dockerfile runs as root | trivy config (also semgrep) | High | Fail |
| Old base image with known CVEs | trivy image | Critical and High | Fail |
| Privileged Kubernetes container | trivy config | High | Fail |
| No resource limits | trivy config | Low | Reported, does not block |
| Input reflected without escaping (XSS) | ZAP API scan | High | Fail |
| Missing security headers | ZAP API scan | Medium | Warn |

Details: [vulnerable branch evidence](docs/evidence/vulnerable-branch.md) ·
[main branch evidence](docs/evidence/main-branch.md)

`main` passes with 1 warning: a Trivy rule does not trust `ghcr.io` by default. The scanner reports no
known vulnerabilities in the app image. That does not mean it has none:
[Alpine's data mostly lists issues that already have a fix](docs/DECISIONS.md#alpine-base-image-2026-12-29).

The counts on this page are from two GitHub runs of 2026-12-29: [`main`](https://github.com/YeabTesfaye/pipewarden/actions/runs/52514824306) with 0 blocking
findings and 1 warning, and the [demo pull request](https://github.com/YeabTesfaye/pipewarden/actions/runs/52514869833) with 93 blocking findings and 273
warnings. Later runs can differ, because new vulnerabilities are published every day.

**Live demo:** this [open pull request](https://github.com/YeabTesfaye/pipewarden/pull/3) adds the
planted problems. Every scanner finishes, then the security gate fails the run. The screenshot shows
an earlier run of the same pull request.

![GitHub Actions run with a failing security gate](docs/screenshots/01-pr-checks.png)

## Add it to your repo

Plan about 10 minutes to the first report. Fixing what it finds comes after that and depends on
your code.

**1. Open a pull request that adds `.github/workflows/security.yml`.** Change the `with:` values to
match your app, and replace `COMMIT_SHA` with the full commit SHA of the
[latest release](https://github.com/YeabTesfaye/pipewarden/releases/latest). This
prints it:

```bash
git ls-remote https://github.com/YeabTesfaye/pipewarden.git refs/tags/v1.1.2
```

```yaml
name: security
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  security:
    permissions:
      contents: read
      security-events: write # show findings in the Security tab
      actions: read
    uses: YeabTesfaye/pipewarden/.github/workflows/security.yml@COMMIT_SHA # v1.1.2
    with:
      app-path: .             # folder with your Dockerfile
      image-name: my-app
      app-port: 8000
      health-path: /health
      openapi-path: /openapi.json
      report-only: true       # start here, remove it in step 3
```

| Input | Default | Use |
|---|---|---|
| `app-path` | `app` | Folder with the Dockerfile |
| `image-name` | `sample-app` | Local name of the built image |
| `app-port` | `8000` | Port the app listens on |
| `health-path` | `/health` | Must return 200 when ready |
| `openapi-path` | `/openapi.json` | For the ZAP API scan |
| `stages` | all six | For example `secrets,sast,sca,iac` if there is no web app |
| `semgrep-configs` | `p/python p/owasp-top-ten p/secrets` | Change for other languages |
| `policy-path` | `policy` | Your policy folder |
| `report-only` | `false` | Report without failing |
| `upload-sarif` | `true` | Set `false` if code scanning is not available (private repo without it) |
| `save-image` | `false` | Keep the scanned image as an artifact |

For DAST your image must start on its own, without a database server or other services, and have
an OpenAPI document. If it cannot, remove `dast` from `stages`. If you have no Dockerfile, also
remove `container`.

**2. Read the result.** The workflow runs on that same pull request. Open the run and select
*Summary*: the table shows what would block. The same result as a web page is in the `gate-result`
artifact (`security-report.html`). With `report-only: true` the check is green even when
there are blocking findings, so read the table, not only the check. The most common first finding
is a Dockerfile without a `USER` line, because the container then runs as root.

**3. Start blocking.** Fix the blocking findings or accept them (step 5), then delete the
`report-only: true` line. In a team, do this after a trial period: see the
[adoption plan](docs/ADOPTION.md).

**4. Optional: tune what blocks** in `policy/thresholds.yml` (copy it from this repository):

```yaml
mode: block            # or report-only
scanners:
  semgrep:
    fail_on: [critical, high]
    warn_on: [medium]
  zap:
    fail_on: [critical, high, medium]   # stricter
```

**5. Optional: accept a risk for a limited time** in `policy/allowlist.yml`:

```yaml
accepted_risks:
  - rule: CVE-2099-0001          # rule ID from the gate summary
    package: example-lib         # or: path: app/legacy.py
    reason: The vulnerable function is not called. Upgrade is planned.
    owner: payments-team
    expires: 2027-03-31
```

After the expiry date the build fails until someone fixes the problem or reviews the risk again.

**6. Make `security / Security gate` a required check** in branch protection. GitHub offers the check
in the list after it has run once. The first part of the name is the job name in your workflow file.

## Run it locally

You need Docker and git. No scanner is installed on your machine.

```bash
make scan     # all scanners and the gate, then open reports/security-report.html
make test     # unit tests for the gate (needs Python 3.12 or newer)
make lint     # ruff and mypy
```

No `make` (common on Windows)? Use Git Bash:

```bash
scripts/scan-local.sh              # everything
scripts/scan-local.sh secrets sast # only some stages
```

The first run downloads a few GB of images. Secrets and history scanning look at **committed**
code.

### Stop secrets before the commit

```bash
pip install pre-commit
pre-commit install
```

This runs gitleaks on staged changes and a fast Semgrep check on changed Python files.

## Optional: sign the image

In this repository, set the repository variable `ENABLE_SIGNING` to `true`. On a push to `main`,
the scanned image is pushed to GitHub Container Registry and signed with
[cosign](https://github.com/sigstore/cosign) using GitHub OIDC. There is no signing key to store.
The signature is recorded in a public transparency log, including the repository name.

## Azure DevOps

`azure-pipelines/security-template.yml` is a stage template with the same scanners and the same
gate. `azure-pipelines/azure-pipelines.yml` shows how to use it.

**It is provided as a template and was not run end to end.** Its YAML was checked against the
Azure Pipelines schema.

## Status

| Part | Tested how |
|---|---|
| Scanners, gate and report | Run locally with Docker on both branches |
| GitHub Actions workflow | Run on GitHub: `main` passes, the demo pull request fails at the gate |
| Use from another repository | Tested with a small separate app: one passing and one failing pull request |
| Azure DevOps template | Checked against the schema only, never run |
| Image signing | Never run |

The test from another repository was done with v1.0.0, before the project was renamed. See
[what was not verified](docs/DECISIONS.md#not-verified).

## More

- [Architecture](docs/ARCHITECTURE.md): each stage, what it catches, how long it takes
- [Adoption plan](docs/ADOPTION.md): rollout without blocking the team on day one
- [Pipeline security](docs/CICD_RISKS.md): OWASP Top 10 CI/CD risks
- [Decisions](docs/DECISIONS.md)

## License

[MIT](LICENSE)
