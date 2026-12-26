# The pipeline's own security

A pipeline can read the code and often holds keys to production, so it is a target.
This table maps the [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)
to what this template does. "Your job" marks what a template cannot do for you.

| Risk | What it is | How this template handles it | Where |
|---|---|---|---|
| **SEC-1** Insufficient Flow Control | One person can push code to production without a second check | A single gate job can be a required check. It runs with `always()`, so it is never skipped and counted as passed. **Your job:** branch protection, required reviews, CODEOWNERS. | `security.yml` job `gate`; `ADOPTION.md` |
| **SEC-2** Inadequate Identity and Access Management | Too many people and accounts with too much access | Creates no accounts, users or long-lived tokens. **Your job:** review repository roles and require MFA. | — |
| **SEC-3** Dependency Chain Abuse | A bad package, action or image gets into the build | Actions pinned to full commit SHAs. Scanner images and the app base image pinned by digest. Python packages pinned with hashes. Dependabot updates them, with a 7 day cooldown for actions, images and packages. | `.github/`, `scripts/scanners.Dockerfile`, `requirements*.txt`, `dependabot.yml` |
| **SEC-4** Poisoned Pipeline Execution | A pull request changes what the pipeline runs | Uses `pull_request`, never `pull_request_target` (see below). No secrets to steal. Caller inputs reach scripts through environment variables, not pasted into shell code. When another repository calls the workflow, scripts come from the pinned template commit, not from the pull request. **Your job:** policy files are read from the pull request branch, so require Code Owner review for them. | `ci.yml`, `security.yml` |
| **SEC-5** Insufficient Pipeline-Based Access Controls | A job can reach more than it needs | `permissions: contents: read` at the top. `security-events: write` only on jobs that upload SARIF. `packages` and `id-token` write only on the optional signing job. `persist-credentials: false` on every checkout. Trivy scans a tar file and never gets the Docker socket. | `security.yml`, `ci.yml`, `scan.sh` |
| **SEC-6** Insufficient Credential Hygiene | Secrets in code, logs or too widely shared | gitleaks scans the history, and runs before commit. Reports are redacted. The pipeline needs no secrets. Signing is keyless. | `scan.sh` `stage_secrets`, `.pre-commit-config.yaml` |
| **SEC-7** Insecure System Configuration | Weak settings on the CI system or runners | Uses fresh GitHub-hosted runners with a fixed OS label. Job timeouts and concurrency groups. **Your job:** harden self-hosted runners and never use them for public pull requests. | `security.yml` |
| **SEC-8** Ungoverned Usage of 3rd Party Services | Outside services get access without review | Only actions from GitHub (and Sigstore for optional signing). Scanners run as official images, without vendor logins. Semgrep metrics are off. Downloads at run time: Semgrep rules, the Trivy database and checks. | `scan.sh` |
| **SEC-9** Improper Artifact Integrity Validation | Something other than the tested artifact is deployed | Optional signing pushes and signs the exact image file that was scanned, by digest. SBOM for every build. **Your job:** verify the signature at deploy time. | `ci.yml` job `sign` |
| **SEC-10** Insufficient Logging and Visibility | Nobody can see what happened | SARIF in the Security tab, reports and gate result kept as artifacts, job summary, expiry dates on accepted risks. **Your job:** turn on audit log export and alerts. | `security.yml`, `gate.py` |

## Why `pull_request` and not `pull_request_target`

`pull_request_target` runs in the context of the **base** repository: it can have a write token
and access to secrets. It is meant for tasks such as labelling, which do not run the
contributor's code.

This pipeline builds the contributor's Dockerfile and runs the contributor's application. With
`pull_request_target` and a checkout of the pull request, any stranger could open a pull request
that steals secrets or pushes to the repository.

With `pull_request`, a pull request from a fork gets a read-only token and no secrets. One result:
the SARIF upload may be refused for forks. That step is then allowed to fail, and the gate still
decides.

## Adding a secret safely

The template needs none. If one of your own steps needs a secret (for example a deploy key):

1. Prefer no secret at all: use OIDC federation with your cloud provider.
2. Create a GitHub **environment** (for example `production`), add the secret there, not at
   repository level.
3. Add **required reviewers** to the environment and limit it to the `main` branch.
4. Put the secret only in a separate job with `environment: production`. Never give it to a job
   that builds or runs pull request code.
5. Pass it to the one step that needs it, as an environment variable. Do not use
   `secrets: inherit`.
6. Set an owner and a rotation date.

## Updating pins

Dependabot proposes updates for actions, images and Python packages. Read the release notes
before merging: a pin protects you only if the new version is also reviewed. The pre-commit hooks
are updated with `pre-commit autoupdate --freeze`.

Not pinned, on purpose: Semgrep registry rules and the Trivy vulnerability database. You want the
newest rules and CVEs. The result: the same commit can pass today and fail next week.
