# Evidence: `main`

Scanned on 2026-12-29 with `scripts/scan-local.sh` (what `make scan` runs). Exit code of the gate: **0**.

Scanner databases and rules change over time, so your numbers can differ.

## Gate summary

✅ Security gate: PASS

**0** blocking · **134** warnings · **0** accepted · **0** errors · mode: `block`

| Scanner | Fail | Warn | Accepted | Ignored |
|---|---:|---:|---:|---:|
| gitleaks | 0 | 0 | 0 | 0 |
| semgrep | 0 | 0 | 0 | 0 |
| trivy-fs | 0 | 0 | 0 | 0 |
| trivy-config | 0 | 1 | 0 | 0 |
| trivy-image | 0 | 133 | 0 | 0 |
| zap-baseline | 0 | 0 | 0 | 3 |
| zap-api | 0 | 0 | 0 | 93 |

## Warnings (they do not block)

| Scanner | Severity | Count |
|---|---|---:|
| trivy-config | medium | 1 |
| trivy-image | high | 53 |
| trivy-image | medium | 80 |

The `trivy-image` rows are CVEs in the Debian base image without a fixed version (`only_fixable: true`).

## Non-image warnings

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| warn | medium | trivy-config | KSV-0125 | k8s/deployment.yaml:26 | Container app in deployment sample-app (namespace: sample-app) uses an image from an untrusted registry. |
