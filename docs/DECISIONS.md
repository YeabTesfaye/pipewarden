# Decisions

Choices made while building the template, and why.

## Structure

1. **One scan script for GitHub, Azure and local runs** (`scripts/scan.sh`). The CI files stay
   thin and the three places behave the same.
2. **Official Docker images, no marketplace scanner actions.** No license keys, no logins.
3. **All scanner images are pinned in `scripts/scanners.Dockerfile`** by tag and digest. It is
   never built. Dependabot can update a Dockerfile, but not a shell variable.
4. **The reusable workflow checks out its own repository** with `job.workflow_repository` and
   `job.workflow_sha`, so callers do not copy scripts. These fields are documented by GitHub but
   are not available on GitHub Enterprise Server, and `actionlint` does not know them yet.
   The template repository must be readable by the caller (public is simplest).
5. **Policy files come from the caller's repository, with the template's as fallback.** The
   template's allowlist is never applied to another repository.

## Scanner behaviour

6. **gitleaks scans the history of `HEAD` only.** By default it reads every branch, so the
   secret on `demo/vulnerable` would fail `main`.
7. **Local Semgrep rules were needed.** The free rulesets reported nothing for the planted
   `eval` and SQL string in the FastAPI app. Two small rules in `policy/semgrep/` cover them.
8. **The ZAP API scan runs the full active rule set.** The default "API-Minimal" policy of
   `zap-api-scan.py` found the SQL injection but not the reflected XSS. Passing a config file
   (`policy/zap-api.conf`) switches to all rules.
9. **Inline ignore comments are disabled** (`--disable-nosem`, `--ignore-gitleaks-allow`), so the
   allowlist is the visible place for accepted risk. Ignore files (`.gitleaksignore`,
   `.trivyignore`) are still honoured; protect them with CODEOWNERS.
10. **Image CVEs without a fix are warnings** (`only_fixable: true`). The clean Debian slim image
    has many of them, including High ones. Blocking on them would block every build, with nothing
    the team can do. They stay visible and start to block when a fix is published.
11. **Unrated ("UNKNOWN") Trivy findings count as Medium**: visible, not blocking.
12. **ZAP has no Critical level.** ZAP High blocks. Missing security headers are Medium or Low in
    ZAP, so they warn. On the demo branch ZAP fails the build because of XSS and SQL injection.
13. **ZAP results are not uploaded to code scanning.** ZAP reports URLs, not source lines. They
    are in the job summary and the artifacts.
14. **Trivy image alerts point to the Dockerfile** in SARIF, because that is the file to change.

## Gate

15. **Fail closed.** Missing or broken reports, bad policy files, unknown stage names and
    unknown keys fail the build.
16. **`report-only` mode** was added for rollout. Broken scanners and expired entries still fail.
17. **An entry is valid through its expiry date** (UTC).
18. **JUnit output** was added so Azure DevOps can show findings in its test view.

## Demo plants

19. **The fake secret is an AWS-style access key ID only.** gitleaks ignores keys ending in
    `EXAMPLE`, so those cannot be used. Without a secret access key, GitHub push protection
    should not block the push (not verified, because nothing was pushed).
20. **The old dependency is `python-multipart==0.0.6`**: it has High CVEs and still installs on
    Python 3.12, so the image and the app keep working for DAST.
21. **The demo `quantity` field became a string** so that `eval` has something to evaluate.

## Pipeline

The base image in the demo Dockerfile is also not pinned by digest. No scanner here reports
that by itself: the CVEs of the old image are what fail the build.

22. **Signing lives in `ci.yml`, not in the reusable workflow.** A reusable job that asks for
    `id-token: write` would force every caller to grant it, even with signing off.
23. **Call the reusable workflow once per run.** Artifact names are fixed. For several
    applications in one repository, use separate workflow files.
24. **Ruff has no security rules here.** Security findings belong to the pipeline scanners, and
    `make lint` must also pass on the demo branch.
25. **The license holder is "Secure Pipeline Template contributors".** Change it to your name if
    you wish.

## Not verified

- The GitHub Actions workflows were checked with `actionlint` and `zizmor`, and the scripts they
  call were run locally (also in a Linux container). They have **not** run on GitHub.
- The SARIF upload to code scanning has not been tried.
- The signing job has not been run.
- The Azure DevOps template was validated against the Azure Pipelines YAML schema with the
  template conditions expanded. It has **not** run on Azure DevOps.
- `actions/*` SHAs and image digests were read from GitHub and Docker Hub on 2026-12-27.
