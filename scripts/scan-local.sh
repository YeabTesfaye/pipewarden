#!/usr/bin/env bash
# Run every scanner and the gate on the current branch, with Docker only.
# Reports are written to reports/.
#
#   scripts/scan-local.sh                  all stages
#   scripts/scan-local.sh secrets sast     only these stages
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export TARGET_DIR="${TARGET_DIR:-$(cd "$here/.." && pwd)}"
export REPORT_DIR="${REPORT_DIR:-$TARGET_DIR/reports}"

stages=("$@")
[ "${#stages[@]}" -gt 0 ] || stages=(secrets sast sca iac container dast)

# Old reports must never be mistaken for new ones.
reports="${REPORT_DIR:?}"
for name in gitleaks.sarif semgrep.sarif trivy-fs.sarif trivy-config.sarif trivy-image.sarif \
  zap-baseline.json zap-api.json zap-baseline.html zap-api.html sbom.cdx.json summary.md gate-junit.xml \
  security-report.html; do
  rm -f "${reports:?}/$name"
done

broken=()
for stage in "${stages[@]}"; do
  bash "$here/scan.sh" "$stage" || broken+=("$stage")
done

STAGES="$(IFS=,; echo "${stages[*]}")" bash "$here/scan.sh" gate
status=$?

if [ "${#broken[@]}" -gt 0 ]; then
  echo "These stages did not run correctly: ${broken[*]}" >&2
  status=1
fi
echo "Reports: $REPORT_DIR"
exit "$status"
