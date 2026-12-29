# Evidence: `demo/vulnerable`

Source: [GitHub Actions run of 2026-12-29](https://github.com/YeabTesfaye/pipewarden/actions/runs/52514869833) of the demo pull request, commit `8feb17f`. The report shows `2156ad0`, the test merge with `main` that GitHub scans. Exit code of the gate: **1**.

Scanner databases and rules change over time, so your numbers can differ.

## Gate summary

❌ Security gate: FAIL

**93** blocking · **273** warnings · **0** accepted · **0** errors · mode: `block`

| Scanner | Fail | Warn | Accepted | Ignored |
|---|---:|---:|---:|---:|
| gitleaks | 1 | 0 | 0 | 0 |
| semgrep | 3 | 1 | 0 | 0 |
| trivy-fs | 5 | 1 | 0 | 3 |
| trivy-config | 2 | 2 | 0 | 5 |
| trivy-image | 80 | 267 | 0 | 0 |
| zap-baseline | 0 | 0 | 0 | 3 |
| zap-api | 2 | 2 | 0 | 106 |

One image CVE counts once, with every affected package listed: 239 repeated rows were merged.

## Report excerpts

### Fake secret (gitleaks)

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| fail | high | gitleaks | aws-access-token | app/settings.ini:4 | aws-access-token has detected secret for file app/settings.ini at commit (hash)... |

### Insecure code: SQL string formatting, `eval` and more (semgrep)

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| fail | high | semgrep | missing-user | app/Dockerfile:9 | By not specifying a USER, a program in the container may run as 'root'. This is a security hazard. If an at... |
| fail | high | semgrep | sql-built-from-string | app/db.py:26 | SQL is built by formatting a string. Use a parameterized query: execute("... WHERE name = ?", (name,)). |
| fail | high | semgrep | unsafe-eval-or-deserialization | app/main.py:46 | eval, exec and pickle run code. Never pass data from a request to them. Parse the value with int(), json.lo... |
| warn | medium | semgrep | allow-privilege-escalation-true | k8s/deployment.yaml:33 | In Kubernetes, each pod runs in its own isolated environment with its own set of security policies. However... |

### Old dependency (trivy fs)

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| fail | high | trivy-fs | CVE-2024-24762 | app/requirements.txt:187 | python-multipart: &#96;python-multipart&#96; is a streaming multipart parser for Python. When us ... (fixed in 0.0.7) |
| fail | high | trivy-fs | CVE-2024-53981 | app/requirements.txt:187 | python-multipart: python-multipart: python-multipart has a DoS via deformation &#96;multipart/form-data&#96; bounda... |
| fail | high | trivy-fs | CVE-2026-24486 | app/requirements.txt:187 | python-multipart: python-multipart: Python-Multipart: Arbitrary file write via path traversal vulnerability... |
| fail | high | trivy-fs | CVE-2026-42561 | app/requirements.txt:187 | python-multipart: python-multipart: python-multipart: Denial of Service via excessive multipart part header... |
| fail | high | trivy-fs | CVE-2026-53539 | app/requirements.txt:187 | python-multipart: python-multipart: Python-Multipart: Denial of Service via crafted form-urlencoded bodies ... |

### Dockerfile and Kubernetes (trivy config)

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| fail | high | trivy-config | DS-0002 | app/Dockerfile:1 | Specify at least 1 USER command in Dockerfile with non-root user as argument |
| fail | high | trivy-config | KSV-0017 | k8s/deployment.yaml:26 | Container 'app' of Deployment 'sample-app' should set 'securityContext.privileged' to false |
| warn | medium | trivy-config | KSV-0001 | k8s/deployment.yaml:26 | Container 'app' of Deployment 'sample-app' should set 'securityContext.allowPrivilegeEscalation' to false |
| warn | medium | trivy-config | KSV-0125 | k8s/deployment.yaml:26 | Container app in deployment sample-app (namespace: sample-app) uses an image from an untrusted registry. |
| ignore | low | trivy-config | DS-0026 | app/Dockerfile:1 | Add HEALTHCHECK instruction in your Dockerfile |
| ignore | low | trivy-config | KSV-0011 | k8s/deployment.yaml:26 | Container 'app' of Deployment 'sample-app' should set 'resources.limits.cpu' |
| ignore | low | trivy-config | KSV-0015 | k8s/deployment.yaml:26 | Container 'app' of Deployment 'sample-app' should set 'resources.requests.cpu' |
| ignore | low | trivy-config | KSV-0016 | k8s/deployment.yaml:26 | Container 'app' of Deployment 'sample-app' should set 'resources.requests.memory' |
| ignore | low | trivy-config | KSV-0018 | k8s/deployment.yaml:26 | Container 'app' of Deployment 'sample-app' should set 'resources.limits.memory' |

### Old base image (trivy image), first 8 blocking rows

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| fail | critical | trivy-image | CVE-2024-45491 | image (libexpat1) | libexpat1: libexpat: Integer Overflow or Wraparound (fixed in 2.5.0-1+deb12u1) |
| fail | critical | trivy-image | CVE-2024-45492 | image (libexpat1) | libexpat1: libexpat: integer overflow (fixed in 2.5.0-1+deb12u1) |
| fail | critical | trivy-image | CVE-2026-33845 | image (libgnutls30) | libgnutls30: gnutls: GnuTLS: Denial of Service via DTLS zero-length fragment (fixed in 3.7.9-2+deb12u7) |
| fail | critical | trivy-image | CVE-2026-42010 | image (libgnutls30) | libgnutls30: gnutls: gnutls: Authentication Bypass via NUL Character in Username (fixed in 3.7.9-2+deb12u7) |
| fail | critical | trivy-image | CVE-2024-37371 | image (libgssapi-krb5-2, libk5crypto3, libkrb5-3, libkrb5support0) | libgssapi-krb5-2: krb5: GSS message token handling (fixed in 1.20.1-2+deb12u2) |
| fail | critical | trivy-image | CVE-2026-31789 | image (libssl3, openssl) | libssl3: openssl: OpenSSL: Heap buffer overflow on 32-bit systems from large X.509 certificate processing (fixed in 3... |
| fail | critical | trivy-image | CVE-2026-13221 | image (perl-base) | perl-base: perl: Perl: Incorrect regular expression processing via large regular expressions (fixed in 5.36.0-7+deb12u4) |
| fail | critical | trivy-image | CVE-2026-42496 | image (perl-base) | perl-base: perl-archive-tar: perl-archive-tar: Path traversal via crafted symlinks allows arbitrary file access (fixe... |

Another 38 vulnerabilities of this image have no rating yet. They are part of the 267 warnings.

### Running app (ZAP API scan): XSS, SQL injection, missing headers

| Result | Severity | Scanner | Rule | Location | Message |
|---|---|---|---|---|---|
| fail | high | zap-api | 40012 | http://target:8000/greet | Cross Site Scripting (Reflected) |
| fail | high | zap-api | 40018 | http://target:8000/items | SQL Injection |
| warn | medium | zap-api | 10038-1 | http://target:8000/greet | Content Security Policy (CSP) Header Not Set |
| warn | medium | zap-api | 10020-1 | http://target:8000/greet | Missing Anti-clickjacking Header |
| ignore | low | zap-api | 10021 | http://target:8000/greet | X-Content-Type-Options Header Missing |
| ignore | low | zap-api | 10021 | http://target:8000/health | X-Content-Type-Options Header Missing |
| ignore | low | zap-api | 10021 | http://target:8000/items | X-Content-Type-Options Header Missing |
| ignore | low | zap-api | 10021 | http://target:8000/openapi.json | X-Content-Type-Options Header Missing |

ZAP's proof for the XSS finding (from `zap-api.json`):

```
URL:      http://target:8000/greet?name=%3C%2Fp%3E%3CscrIpt%3Ealert%281%29%3B%3C%2FscRipt%3E%3Cp%3E
Evidence: </p><scrIpt>alert(1);</scRipt><p>
```
