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
    This includes language packages such as pip, which Trivy reports with a path inside the image.

## Gate

15. **Fail closed.** Missing or broken reports, bad policy files, unknown stage names and
    unknown keys fail the build.
16. **`report-only` mode** was added for rollout. Broken scanners and expired entries still fail.
17. **An entry is valid through its expiry date** (UTC).
18. **JUnit output** was added so Azure DevOps can show findings in its test view.

## Demo plants

19. **The fake secret is an AWS-style access key ID only.** gitleaks ignores keys ending in
    `EXAMPLE`, so those cannot be used. Without a secret access key, GitHub push protection
    does not block the push (confirmed when the branch was pushed).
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

## Second-repository test and release (2026-12-29)

26. **The test app is [devsecops-example-app](https://github.com/YeabTesfaye/devsecops-example-app).**
    The workflow was added by copying the README snippet. It ran on the first try. The gate policy
    was not changed to get a pass.
27. **The first report had two blocking findings**, both for a container running as root. The app
    was fixed, then `report-only` was removed. The same pull request passed in blocking mode and
    was merged.
28. **Problems found and fixed here:** image alerts pointed to `./Dockerfile` when `app-path` is
    `.`, so GitHub could not link them to a file. The README did not say where to get the commit
    SHA, how to read a green `report-only` check, or when to turn blocking on.
29. **"In 10 minutes" was removed from the README heading.** Measured: 5 minutes from an empty
    workflow file to a pass in blocking mode, with two pipeline runs of about 2 minutes each. But
    the app was tiny and an AI agent did the typing. The README now says to plan about 10 minutes to the
    first report, an estimate for a person, and that fixing findings comes on top.
30. **The planted flaw is SQL built from user input**, with fake data. The gate blocks it for that
    reason only: one Semgrep finding and one ZAP finding. The pull request stays open as proof.
31. **The Upwork notes were removed from the repository.** They are not part of the template. Git
    history was not rewritten: the old version has no secrets.
32. **`main` is protected.** Changes need a pull request and a passing `security / Security gate`
    from GitHub Actions. The rules apply to admins. Force-pushes and deletion are blocked. No
    approvals are required, because there is one maintainer who cannot approve their own work. The
    branch does not have to be up to date before a merge; the pipeline runs again on `main`.
33. **Releases use a plain tag on a commit of `main`**, so `git ls-remote` prints the commit SHA to
    pin. Users should pin the SHA, not the tag, because a tag can be moved.
34. **All seven suggested topics were kept:** devsecops, github-actions, security, sast, sca,
    container-security, ci-cd. Each one matches a stage or the purpose of the project.

## Not verified

- On GitHub Actions (2026-12-29) `main` passed, the demo pull request failed at the gate, and the
  SARIF results reached code scanning. The reusable workflow was called from one other public
  repository, not from a private one and not on GitHub Enterprise Server.
- The signing job has not been run.
- The Azure DevOps template was validated against the Azure Pipelines YAML schema with the
  template conditions expanded. It has **not** run on Azure DevOps.
- `actions/*` SHAs and image digests were read from GitHub and Docker Hub on 2026-12-27.
