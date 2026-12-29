# Evidence: `main`

Source: [GitHub Actions run of 2026-12-29](https://github.com/YeabTesfaye/pipewarden/actions/runs/52511186800), commit `77389fd`. Exit code of the gate: **0**.

Scanner databases and rules change over time, so your numbers can differ.

## Gate summary

✅ Security gate: PASS

**0** blocking · **1** warnings · **0** accepted · **0** errors · mode: `block`

| Scanner | Fail | Warn | Accepted | Ignored |
|---|---:|---:|---:|---:|
| gitleaks | 0 | 0 | 0 | 0 |
| semgrep | 0 | 0 | 0 | 0 |
| trivy-fs | 0 | 0 | 0 | 0 |
| trivy-config | 0 | 1 | 0 | 0 |
| trivy-image | 0 | 0 | 0 | 0 |
| zap-baseline | 0 | 0 | 0 | 3 |
| zap-api | 0 | 0 | 0 | 93 |

## The container image

The scanner reports no known vulnerabilities in the image. That is not the same as having none:
Alpine's data mostly lists issues that already have a fix. See
[decision 45](../DECISIONS.md#alpine-base-image-2026-12-29).

## The warning

Trivy trusts only the Amazon, Azure and Google registries by default, so it warns about the `ghcr.io`
placeholder image in the sample manifest.

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| warn | medium | trivy-config | KSV-0125 | k8s/deployment.yaml:26 | Container app in deployment sample-app (namespace: sample-app) uses an image from an untrusted registry. |
