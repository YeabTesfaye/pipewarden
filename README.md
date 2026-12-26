# Secure Pipeline Template

**Add six security checks to your CI/CD with one workflow call, and block only the findings
that matter.**

Free and open-source tools only. No accounts, API keys or tokens.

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

What a team gets:

- **One decision.** Scanners report, one gate decides. Any secret, or Critical or High, blocks.
  Medium warns. Low is ignored.
- **Accepted risk is temporary.** Every exception has a reason, an owner and an expiry date.
- **No silent gaps.** If a scanner does not run, the build fails.
- **Same result on a laptop.** `make scan` runs what CI runs.
- **A hardened pipeline.** Pinned versions, read-only permissions, mapped to the
  [OWASP CI/CD risks](docs/CICD_RISKS.md).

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

`main` passes with warnings. Most are CVEs in the Debian base image that have no fix yet. They are
shown, and start to block when a fix is published.

## Screenshots

> Placeholders. Capture these after pushing, save them in `docs/screenshots/`, then remove the
> HTML comment marks around the image lines.

First: push `main` and `demo/vulnerable`, open a pull request from `demo/vulnerable` to `main`,
and wait for the checks to finish. Do not merge it.

**1. Failing pull request checks** (`01-pr-checks.png`)
Open the pull request, tab *Conversation*, scroll to the checks box, click *Show all checks*.
Capture the box with the red `security / Security gate`.

<!-- ![Failing pull request checks](docs/screenshots/01-pr-checks.png) -->

**2. Job summary table** (`02-job-summary.png`)
In the checks box click *Details* next to `security / Security gate`, then *Summary* at the top
left of the run. Scroll to "Security gate: FAIL". Capture the scanner table and the first blocking
findings.

<!-- ![Job summary](docs/screenshots/02-job-summary.png) -->

**3. GitHub Security tab** (`03-security-tab.png`)
Open *Security* → *Code scanning*. In the search box use `is:open pr:1` (use your pull request
number), because these findings are not on `main`. Capture the alert list.

<!-- ![Code scanning alerts](docs/screenshots/03-security-tab.png) -->

## Add it to your repo in 10 minutes

**1. Create `.github/workflows/security.yml` in your repository.** Replace `YOUR-GITHUB-USER` and
`COMMIT_SHA` (a full commit SHA of this template).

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
    uses: YOUR-GITHUB-USER/secure-pipeline-template/.github/workflows/security.yml@COMMIT_SHA
    with:
      app-path: .             # folder with your Dockerfile
      image-name: my-app
      app-port: 8000
      health-path: /health
      openapi-path: /openapi.json
      report-only: true       # start here, see docs/ADOPTION.md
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

**2. Tune what blocks** in `policy/thresholds.yml` (copy it from this repository):

```yaml
mode: block            # or report-only
scanners:
  semgrep:
    fail_on: [critical, high]
    warn_on: [medium]
  zap:
    fail_on: [critical, high, medium]   # stricter
```

**3. Accept a risk for a limited time** in `policy/allowlist.yml`:

```yaml
accepted_risks:
  - rule: CVE-2099-0001          # rule ID from the gate summary
    package: example-lib         # or: path: app/legacy.py
    reason: The vulnerable function is not called. Upgrade is planned.
    owner: payments-team
    expires: 2027-03-31
```

After the expiry date the build fails until someone fixes the problem or reviews the risk again.

**4. Make `security / Security gate` a required check** in branch protection.

## Run it locally

You need Docker and git. No scanner is installed on your machine.

```bash
make scan     # all scanners and the gate, reports in reports/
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

The scanners and the gate were run locally with Docker on both branches. The GitHub workflows
were checked with `actionlint` and `zizmor`. See [what was not verified](docs/DECISIONS.md#not-verified).

## More

- [Architecture](docs/ARCHITECTURE.md): each stage, what it catches, how long it takes
- [Adoption plan](docs/ADOPTION.md): rollout without blocking the team on day one
- [Pipeline security](docs/CICD_RISKS.md): OWASP Top 10 CI/CD risks
- [Decisions](docs/DECISIONS.md)

## License

[MIT](LICENSE)
