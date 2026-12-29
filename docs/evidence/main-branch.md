# Evidence: `main`

Scanned on 2026-12-29 with `scripts/scan-local.sh` (what `make scan` runs). Exit code of the gate: **0**.

Scanner databases and rules change over time, so your numbers can differ.

## Gate summary

✅ Security gate: PASS

**0** blocking · **68** warnings · **0** accepted · **0** errors · mode: `block`

| Scanner | Fail | Warn | Accepted | Ignored |
|---|---:|---:|---:|---:|
| gitleaks | 0 | 0 | 0 | 0 |
| semgrep | 0 | 0 | 0 | 0 |
| trivy-fs | 0 | 0 | 0 | 0 |
| trivy-config | 0 | 1 | 0 | 0 |
| trivy-image | 0 | 67 | 0 | 0 |
| zap-baseline | 0 | 0 | 0 | 2 |
| zap-api | 0 | 0 | 0 | 93 |

One image CVE counts once, with every affected package listed: 66 repeated rows were merged.

## Where the warnings come from

**67 are CVEs in Debian packages of the base image.** 16 are High and 51 are Medium. None
has a fixed version yet, so there is nothing to install. The app and its Python packages have none.

Trivy writes one row per installed package: 133 rows for these 67 CVEs. The gate counts each CVE
once and lists every affected package.

| Debian source package | CVEs | Rows in the Trivy report |
|---|---:|---:|
| sqlite3 | 28 | 28 |
| perl | 11 | 11 |
| gcc-14 | 6 | 18 |
| util-linux | 5 | 45 |
| glibc | 4 | 8 |
| tar | 3 | 3 |
| acl | 2 | 2 |
| systemd | 2 | 4 |
| ncurses | 1 | 4 |
| pam | 1 | 4 |
| openssl | 1 | 3 |
| attr, bzip2, dpkg | 3 | 3 |
| **Total** | **67** | **133** |

**One is a Kubernetes rule.** Trivy trusts only the Amazon, Azure and Google registries by default, so
it warns about the `ghcr.io` placeholder image in the sample manifest.

## Non-image warnings

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| warn | medium | trivy-config | KSV-0125 | k8s/deployment.yaml:26 | Container app in deployment sample-app (namespace: sample-app) uses an image from an untrusted registry. |
