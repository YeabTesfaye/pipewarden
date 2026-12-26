# Upwork portfolio entry

## Title

DevSecOps Pipeline: Security Scans in CI/CD Without Slowing Teams

## Description

I built a reusable CI/CD pipeline that checks every pull request for leaked secrets, insecure
code, vulnerable dependencies, risky Docker and Kubernetes settings, and live web flaws. It
blocks only the findings that matter, and every exception has an owner and an expiry date. It
works with GitHub Actions, includes an Azure DevOps template, and can be added to an existing
repository with a few lines.

## Portfolio images

Use these, in this order (see "Screenshots" in the README for how to capture them):

1. `01-pr-checks.png`: the failing pull request checks. Use it as the cover.
2. `02-job-summary.png`: the gate summary with the findings table.
3. `03-security-tab.png`: the alerts in the GitHub Security tab.
4. Optional: the pipeline diagram at the top of the README.

## Skill tags

1. DevSecOps
2. GitHub Actions
3. CI/CD
4. Application Security
5. Docker

## Before you publish

- Add the Azure DevOps claim only as written above: it is a template that was not run end to end.
- Check that the workflows pass on `main` and fail on the demo pull request.
