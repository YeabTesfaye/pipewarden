#!/usr/bin/env bash
# Run one or more pipeline stages with Docker. GitHub Actions, Azure DevOps and
# local runs all call this file, so they behave the same.
#
#   scan.sh secrets|sast|sca|iac|container|dast|gate ...
#
# A scanner stage succeeds when the scanner ran and wrote its report, with or
# without findings. Only the "gate" stage judges the findings.
#
# Settings (environment variables):
#   TARGET_DIR    repository to scan            (default: current directory)
#   REPORT_DIR    where reports go              (default: $TARGET_DIR/reports)
#   APP_PATH      folder with the Dockerfile    (default: app)
#   IMAGE_NAME    name for the built image      (default: sample-app)
#   APP_PORT      port the app listens on       (default: 8000)
#   HEALTH_PATH   returns 200 when app is ready (default: /health)
#   OPENAPI_PATH  OpenAPI document              (default: /openapi.json)
#   POLICY_PATH   policy folder in the target   (default: policy)
#   STAGES        stages the gate must see      (default: all six)
#   GATE_MODE     block or report-only          (default: from thresholds.yml)
#   SEMGREP_CONFIGS  space-separated rulesets
set -euo pipefail

# Git Bash on Windows must not rewrite container paths.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

toolkit="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="$(cd "${TARGET_DIR:-.}" && pwd)"
report_dir="${REPORT_DIR:-$target/reports}"
app_path="${APP_PATH:-app}"
image="${IMAGE_NAME:-sample-app}:scan"
app_port="${APP_PORT:-8000}"
health_path="${HEALTH_PATH:-/health}"
openapi_path="${OPENAPI_PATH:-/openapi.json}"
policy_path="${POLICY_PATH:-policy}"
stages="${STAGES:-secrets,sast,sca,iac,container,dast}"
semgrep_configs="${SEMGREP_CONFIGS:-p/python p/owasp-top-ten p/secrets}"
trivy_cache="${TRIVY_CACHE:-pipewarden-trivy-cache}"

mkdir -p "$report_dir"
report_dir="$(cd "$report_dir" && pwd)"
# Some scanner images run as a non-root user and must be able to write here.
chmod 777 "$report_dir" 2>/dev/null || true

# Path in the form the Docker daemon understands (Windows form under Git Bash).
hostpath() { (cd "$1" && { pwd -W 2>/dev/null || pwd; }); }

scanner_image() {
  awk -v name="$1" '$1 == "FROM" && $4 == name { print $2 }' "$toolkit/scripts/scanners.Dockerfile"
}

log() { printf '\n=== %s ===\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

require_report() {
  [ -s "$report_dir/$1" ] || die "the scanner did not write $1"
}

stage_secrets() {
  log "Secrets: gitleaks on the git history"
  local shallow
  shallow="$(git -c safe.directory='*' -C "$(hostpath "$target")" rev-parse --is-shallow-repository)" ||
    die "not a git repository"
  [ "$shallow" = "false" ] ||
    die "shallow clone: fetch the full history (fetch-depth: 0) before scanning for secrets"
  local out="$report_dir/gitleaks.log"
  # Scan the history of the current commit only, not every branch in the clone.
  docker run --rm \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e 'GIT_CONFIG_VALUE_0=*' \
    -v "$(hostpath "$target"):/src:ro" -v "$(hostpath "$report_dir"):/reports" \
    "$(scanner_image gitleaks)" \
    git /src --log-opts="--full-history HEAD" --redact --ignore-gitleaks-allow \
    --report-format sarif --report-path /reports/gitleaks.sarif \
    --exit-code 0 --no-banner --no-color 2>&1 | tee "$out" >&2
  # Gitleaks can log a git error and still exit 0 with an empty report.
  if grep -qE ' (ERR|FTL) ' "$out"; then
    : >"$report_dir/gitleaks.sarif"
    die "gitleaks could not read the whole history"
  fi
  require_report gitleaks.sarif
}

stage_sast() {
  log "SAST: semgrep"
  local configs=() config
  for config in $semgrep_configs; do configs+=(--config "$config"); done
  # Our own rules fill gaps in the free registry rulesets.
  configs+=(--config /toolkit-rules)
  # --disable-nosem: inline "nosemgrep" comments do not hide findings. Accepted
  # risks belong in the allowlist, where they have an owner and an expiry date.
  docker run --rm \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e 'GIT_CONFIG_VALUE_0=*' \
    -v "$(hostpath "$target"):/src:ro" -v "$(hostpath "$report_dir"):/reports" \
    -v "$(hostpath "$toolkit/policy/semgrep"):/toolkit-rules:ro" -w /src \
    "$(scanner_image semgrep)" \
    semgrep scan "${configs[@]}" --metrics=off --disable-version-check --disable-nosem \
    --exclude reports --sarif --output /reports/semgrep.sarif .
  require_report semgrep.sarif
}

trivy() {
  docker run --rm -v "$trivy_cache:/cache" -v "$(hostpath "$target"):/src:ro" \
    -v "$(hostpath "$report_dir"):/reports" -w /src \
    "$(scanner_image trivy)" --cache-dir /cache "$@"
}

stage_sca() {
  log "SCA: trivy fs (vulnerable dependencies)"
  trivy fs --scanners vuln --skip-dirs reports --skip-dirs .venv \
    --format sarif --output /reports/trivy-fs.sarif .
  require_report trivy-fs.sarif
}

stage_iac() {
  log "IaC: trivy config (Dockerfile and Kubernetes manifests)"
  trivy config --skip-dirs reports --skip-dirs .venv --skip-dirs tests \
    --skip-files '**/scanners.Dockerfile' \
    --format sarif --output /reports/trivy-config.sarif .
  require_report trivy-config.sarif
}

build_image() {
  log "Building image $image from $app_path"
  [ -d "$target/$app_path" ] || die "app path not found: $app_path"
  docker build --pull -t "$image" "$(hostpath "$target/$app_path")"
}

stage_container() {
  build_image
  log "Container: trivy image and SBOM"
  # The image is scanned from a tar file, so the scanner never gets the Docker socket.
  docker save "$image" -o "$(hostpath "$report_dir")/image.tar"
  # UNKNOWN means "not rated yet". The gate shows those as warnings, so they must be in the report.
  trivy image --input /reports/image.tar --scanners vuln --severity UNKNOWN,MEDIUM,HIGH,CRITICAL \
    --format sarif --output /reports/trivy-image.sarif
  # Point code scanning alerts at the Dockerfile, the file a developer can change. Trivy
  # reports the tar file or a path inside the image, and neither exists in the repository.
  # The path must be written as "Dockerfile", not "./Dockerfile", or GitHub cannot link to it.
  local dockerfile="${app_path%/}/Dockerfile"
  dockerfile="${dockerfile#./}"
  sed -i.bak -E "s|^( *\"uri\": )\"[^\"]*\"|\1\"$dockerfile\"|" "$report_dir/trivy-image.sarif"
  rm -f "${report_dir:?}/trivy-image.sarif.bak"
  trivy image --input /reports/image.tar --format cyclonedx --output /reports/sbom.cdx.json
  [ "${KEEP_IMAGE_TAR:-false}" = "true" ] || rm -f "${report_dir:?}/image.tar"
  require_report trivy-image.sarif
  require_report sbom.cdx.json
}

dast_cleanup() {
  docker rm -f "$dast_name" >/dev/null 2>&1 || true
  docker network rm "$dast_name" >/dev/null 2>&1 || true
}

zap() {
  local rc=0
  docker run --rm --network "$dast_name" -v "$(hostpath "$report_dir"):/zap/wrk:rw" \
    "$(scanner_image zap)" "$@" || rc=$?
  # 1 and 2 mean "found something". The gate judges findings, not this exit code.
  [ "$rc" -le 2 ] || die "ZAP failed with exit code $rc"
}

stage_dast() {
  docker image inspect "$image" >/dev/null 2>&1 || build_image
  log "DAST: OWASP ZAP baseline and API scan"
  dast_name="pipewarden-dast-$$"
  trap dast_cleanup EXIT
  docker network create "$dast_name" >/dev/null
  docker run -d --name "$dast_name" --network "$dast_name" --network-alias target "$image" >/dev/null
  local base="http://target:$app_port"
  if ! docker run --rm --network "$dast_name" "$(scanner_image zap)" \
    curl --silent --fail --output /dev/null --retry 45 --retry-delay 2 \
    --retry-connrefused --retry-all-errors "$base$health_path"; then
    docker logs "$dast_name" >&2 || true
    die "the application did not become healthy at $health_path"
  fi
  : >"$report_dir/zap-baseline.json"
  : >"$report_dir/zap-api.json"
  chmod 666 "$report_dir"/zap-*.json 2>/dev/null || true
  zap zap-baseline.py -t "$base" -I -J zap-baseline.json -r zap-baseline.html
  # With a config file the API scan runs all active rules, not only the minimal set.
  local zap_conf="$toolkit/policy/zap-api.conf"
  [ -f "$target/$policy_path/zap-api.conf" ] && zap_conf="$target/$policy_path/zap-api.conf"
  cp "$zap_conf" "$report_dir/zap-api.conf"
  chmod 644 "$report_dir/zap-api.conf"
  zap zap-api-scan.py -t "$base$openapi_path" -f openapi -c zap-api.conf -I \
    -J zap-api.json -r zap-api.html
  require_report zap-baseline.json
  require_report zap-api.json
  dast_cleanup
  trap - EXIT
}

stage_gate() {
  log "Gate: applying the policy"
  # The target repository's policy wins. The template's files are the defaults.
  local thresholds="/toolkit/policy/thresholds.yml" allowlist="/toolkit/policy/allowlist.yml"
  [ -f "$target/$policy_path/thresholds.yml" ] && thresholds="/src/$policy_path/thresholds.yml"
  if [ -f "$target/$policy_path/allowlist.yml" ]; then
    allowlist="/src/$policy_path/allowlist.yml"
  elif [ "$target" != "$toolkit" ]; then
    allowlist="/dev/null" # never apply the template's accepted risks to another repository
  fi
  # What was scanned, shown at the top of the HTML report.
  local subject commit
  subject="${GITHUB_REPOSITORY:-${BUILD_REPOSITORY_NAME:-$(basename "$target")}}"
  if commit="$(git -c safe.directory='*' -C "$(hostpath "$target")" rev-parse --short HEAD 2>/dev/null)"; then
    subject="$subject at $commit"
  fi
  local mode=()
  [ -n "${GATE_MODE:-}" ] && mode=(--mode "$GATE_MODE")
  docker run --rm -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$(hostpath "$toolkit"):/toolkit:ro" -v "$(hostpath "$target"):/src:ro" \
    -v "$(hostpath "$report_dir"):/reports" \
    "$(scanner_image gate)" sh -c '
      pip install --quiet --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        --require-hashes -r /toolkit/scripts/requirements-gate.txt &&
      exec python /toolkit/scripts/gate.py "$@"' gate \
    --reports /reports --thresholds "$thresholds" --allowlist "$allowlist" \
    --stages "$stages" --summary /reports/summary.md --junit /reports/gate-junit.xml \
    --html /reports/security-report.html --subject "$subject" ${mode[@]+"${mode[@]}"}
}

[ "$#" -gt 0 ] || die "usage: scan.sh secrets|sast|sca|iac|container|dast|gate ..."
for stage in "$@"; do
  case "$stage" in
    secrets | sast | sca | iac | container | dast | gate) "stage_$stage" ;;
    *) die "unknown stage: $stage" ;;
  esac
done
