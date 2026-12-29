from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import gate

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent
TODAY = dt.date(2027, 1, 15)
ALL_STAGES = list(gate.STAGE_REPORTS)

THRESHOLDS = """
mode: block
scanners:
  gitleaks: {fail_on: any}
  semgrep: {fail_on: [critical, high], warn_on: [medium]}
  trivy-fs: {fail_on: [critical, high], warn_on: [medium]}
  trivy-config: {fail_on: [critical, high], warn_on: [medium]}
  trivy-image: {fail_on: [critical, high], warn_on: [medium], only_fixable: true}
  zap: {fail_on: [critical, high], warn_on: [medium]}
"""


@pytest.fixture
def reports(tmp_path: Path) -> Path:
    target = tmp_path / "reports"
    shutil.copytree(FIXTURES, target)
    return target


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def run(reports: Path, allowlist: str = "accepted_risks: []", thresholds: str = THRESHOLDS,
        stages: list[str] | None = None, mode: str | None = None,
        today: dt.date = TODAY) -> gate.GateResult:
    base = reports.parent
    return gate.run_gate(
        reports, write(base / "thresholds.yml", thresholds),
        write(base / "allowlist.yml", allowlist),
        ALL_STAGES if stages is None else stages, today, mode,
    )


def results_by_rule(result: gate.GateResult) -> dict[str, str]:
    return {v.finding.rule_id: v.result for v in result.verdicts}


def entry(rule: str = "DS-0002", target: str = "path: app/Dockerfile",
          expires: str = "2027-06-30") -> str:
    return (f"accepted_risks:\n  - rule: '{rule}'\n    {target}\n    reason: tracked\n"
            f"    owner: platform-team\n    expires: {expires}\n")


# --- parsing -----------------------------------------------------------------


def test_parse_gitleaks_is_always_high() -> None:
    [finding] = gate.parse_report(FIXTURES / "gitleaks.sarif")
    assert (finding.tool, finding.rule_id, finding.severity, finding.location, finding.line) == (
        "gitleaks", "aws-access-token", "high", "app/settings.ini", 3)


def test_parse_semgrep_levels_and_rule_prefix() -> None:
    findings = gate.parse_report(FIXTURES / "semgrep.sarif")
    assert [f.severity for f in findings] == ["high", "medium", "low"]
    assert findings[0].rule_id == "sql-built-from-string"
    assert findings[0].message == "SQL is built from a string"


def test_parse_trivy_fs_package_and_fix() -> None:
    [finding] = gate.parse_report(FIXTURES / "trivy-fs.sarif")
    assert finding.package == "example-lib"
    assert finding.fixable is True
    assert finding.severity == "high"
    assert "fixed in 1.1" in finding.message


def test_parse_trivy_image_location_and_unfixed() -> None:
    fixed, unfixed = gate.parse_report(FIXTURES / "trivy-image.sarif")
    assert (fixed.severity, fixed.fixable, fixed.location) == ("critical", True, "image (libfixed)")
    assert unfixed.fixable is False


def test_parse_trivy_config_message() -> None:
    [finding] = gate.parse_report(FIXTURES / "trivy-config.sarif")
    assert (finding.message, finding.package, finding.line) == ("Add a USER line", None, 1)


def test_parse_zap_deduplicates_urls_and_skips_false_positives() -> None:
    findings = gate.parse_report(FIXTURES / "zap-api.json")
    assert [(f.rule_id, f.severity, f.location) for f in findings] == [
        ("40012", "high", "http://target:8000/greet"),
        ("10038", "medium", "http://target:8000/greet"),
    ]


def test_parse_zap_baseline() -> None:
    [finding] = gate.parse_report(FIXTURES / "zap-baseline.json")
    assert (finding.tool, finding.severity) == ("zap-baseline", "low")


@pytest.mark.parametrize(("name", "content"), [
    ("semgrep.sarif", ""),
    ("semgrep.sarif", "{}"),
    ("semgrep.sarif", '{"runs": []}'),
    ("semgrep.sarif", '{"runs": [{"invocations": [{"executionSuccessful": false}]}]}'),
    ("semgrep.sarif", '{"runs": ["oops"]}'),
    ("zap-api.json", '{"site": []}'),
])
def test_unusable_report_fails_the_gate(reports: Path, name: str, content: str) -> None:
    write(reports / name, content)
    result = run(reports)
    assert result.exit_code == 1
    assert any(name in error for error in result.errors)


def test_missing_required_report_fails_even_without_findings(reports: Path) -> None:
    (reports / "zap-api.json").unlink()
    result = run(reports)
    assert any("Missing report zap-api.json" in e for e in result.errors)
    assert result.exit_code == 1


def test_disabled_stage_is_not_required(reports: Path) -> None:
    (reports / "zap-api.json").unlink()
    (reports / "zap-baseline.json").unlink()
    result = run(reports, stages=["secrets", "sast", "sca", "iac", "container"])
    assert result.errors == []


def test_no_reports_at_all_fails(tmp_path: Path) -> None:
    (tmp_path / "reports").mkdir()
    assert run(tmp_path / "reports", stages=[]).exit_code == 1


def test_unknown_stage_fails(reports: Path) -> None:
    assert run(reports, stages=["sats"]).exit_code == 1


# --- thresholds --------------------------------------------------------------


def test_default_thresholds(reports: Path) -> None:
    results = results_by_rule(run(reports))
    assert results == {
        "aws-access-token": "fail",
        "sql-built-from-string": "fail",
        "python.lang.medium-rule": "warn",
        "python.lang.low-rule": "ignore",
        "CVE-2099-0001": "fail",
        "CVE-2099-0002": "fail",
        "CVE-2099-0003": "warn",  # no fix available yet
        "DS-0002": "fail",
        "10021": "ignore",
        "40012": "fail",
        "10038": "warn",
    }


def test_unfixed_blocks_when_only_fixable_is_off(reports: Path) -> None:
    result = run(reports, thresholds=THRESHOLDS.replace(", only_fixable: true", ""))
    assert results_by_rule(result)["CVE-2099-0003"] == "fail"


def test_family_key_applies_to_both_zap_reports(reports: Path) -> None:
    result = run(reports, thresholds=THRESHOLDS.replace(
        "zap: {fail_on: [critical, high], warn_on: [medium]}",
        "zap: {fail_on: [high, medium, low]}"))
    results = results_by_rule(result)
    assert results["10021"] == "fail"
    assert results["10038"] == "fail"


@pytest.mark.parametrize("thresholds", [
    "mode: off",
    "scanners: {semgerp: {fail_on: [high]}}",
    "scanners: {semgrep: {fail_on: [hgih]}}",
    "scanners: {semgrep: {warn_on: [medium]}}",
    ": not yaml : [",
])
def test_bad_thresholds_fail_closed(reports: Path, thresholds: str) -> None:
    result = run(reports, thresholds=thresholds)
    assert result.exit_code == 1
    assert result.errors


def test_report_only_mode_passes_with_findings(reports: Path) -> None:
    result = run(reports, mode="report-only")
    assert result.count("fail") > 0
    assert result.exit_code == 0


def test_report_only_mode_still_fails_on_broken_pipeline(reports: Path) -> None:
    (reports / "gitleaks.sarif").unlink()
    assert run(reports, mode="report-only").exit_code == 1


# --- allowlist ---------------------------------------------------------------


@pytest.mark.parametrize(("rule", "target"), [
    ("DS-0002", "path: app/Dockerfile"),
    ("DS-0002", "path: 'app/*'"),
    ("40012", "path: /greet"),
    ("CVE-2099-0001", "package: example-lib"),
    ("*sql-built-from-string", "path: app/db.py"),
])
def test_allowlist_matches(reports: Path, rule: str, target: str) -> None:
    result = run(reports, entry(rule, target))
    assert results_by_rule(result)[rule.lstrip("*")] == "accepted"


@pytest.mark.parametrize(("rule", "target"), [
    ("DS-0002", "path: other/Dockerfile"),
    ("DS-9999", "path: app/Dockerfile"),
    ("CVE-2099-0001", "package: other-lib"),
    ("DS-0002", "path: app/Dockerfile\n    tool: zap"),
])
def test_allowlist_does_not_match(reports: Path, rule: str, target: str) -> None:
    result = run(reports, entry(rule, target))
    assert "accepted" not in results_by_rule(result).values()


def test_entry_is_valid_on_its_expiry_date(reports: Path) -> None:
    result = run(reports, entry(expires="2027-01-15"))
    assert results_by_rule(result)["DS-0002"] == "accepted"
    assert result.errors == []


def test_expired_entry_stops_matching_and_fails(reports: Path) -> None:
    result = run(reports, entry(expires="2027-01-14"))
    assert results_by_rule(result)["DS-0002"] == "fail"
    assert any("Expired accepted risk" in e and "platform-team" in e for e in result.errors)


def test_expired_entry_fails_even_if_nothing_matches(reports: Path) -> None:
    result = run(reports, entry("DS-9999", expires="2020-01-01"), mode="report-only")
    assert result.exit_code == 1


@pytest.mark.parametrize("allowlist", [
    "accepted_risks:\n  - rule: X\n    path: a\n    owner: o\n    expires: 2027-02-01\n",
    "accepted_risks:\n  - rule: X\n    reason: r\n    owner: o\n    expires: 2027-02-01\n",
    "accepted_risks:\n  - rule: X\n    path: a\n    reason: r\n    owner: o\n",
    entry(expires="soon"),
    entry(expires="2027-13-45"),
    entry(rule="*"),
    entry(target="path: a\n    expiry: 2027-01-01"),
    "accepted_risk: []",
    "accepted_risks: {}: ",
])
def test_bad_allowlist_fails(reports: Path, allowlist: str) -> None:
    result = run(reports, allowlist)
    assert result.exit_code == 1
    assert result.errors


def test_empty_allowlist_file_is_fine(reports: Path) -> None:
    assert run(reports, "").errors == []


# --- unrated findings --------------------------------------------------------


@pytest.mark.parametrize("name", ["trivy-fs.sarif", "trivy-config.sarif", "trivy-image.sarif"])
@pytest.mark.parametrize("fixed", ["", "1.1"])
def test_unrated_trivy_findings_are_warnings(reports: Path, name: str, fixed: str) -> None:
    rule = {"id": "CVE-NEW", "properties": {"tags": ["security", "UNKNOWN"],
                                            "security-severity": "0.0"}}
    text = f"Package: lib\nSeverity: UNKNOWN\nFixed Version: {fixed}\n"
    run_data = {"tool": {"driver": {"rules": [rule]}},
                "results": [{"ruleId": "CVE-NEW", "level": "note", "message": {"text": text}}]}
    write(reports / name, json.dumps({"runs": [run_data]}))
    assert results_by_rule(run(reports))["CVE-NEW"] == "warn"


def test_no_trivy_scan_leaves_out_unrated_findings() -> None:
    """A severity filter without UNKNOWN drops findings before the gate can see them."""
    scan = (ROOT / "scripts" / "scan.sh").read_text(encoding="utf-8")
    filters = re.findall(r"--severity[ =](\S+)", scan)
    assert filters, "expected at least the image scan to set a filter"
    assert all("UNKNOWN" in value.split(",") for value in filters)
    # GitHub, Azure and local runs must all use scan.sh, not their own Trivy options.
    for other in (".github/workflows/security.yml", "azure-pipelines/security-template.yml",
                  "scripts/scan-local.sh"):
        text = (ROOT / other).read_text(encoding="utf-8")
        assert "--severity" not in text and "TRIVY_SEVERITY" not in text
        assert "scan.sh" in text


# --- repeated image rows -----------------------------------------------------


def image_report(reports: Path, rows: list[tuple[str, str, str]]) -> None:
    """Write an image report with (CVE, package, fixed version) rows, all rated High."""
    rules = [{"id": cve, "shortDescription": {"text": "title"}, "properties": {"tags": ["HIGH"]}}
             for cve in sorted({row[0] for row in rows})]
    results = [{"ruleId": cve, "message": {"text": f"Package: {package}\nFixed Version: {fixed}\n"}}
               for cve, package, fixed in rows]
    run_data = {"tool": {"driver": {"rules": rules}}, "results": results}
    write(reports / "trivy-image.sarif", json.dumps({"runs": [run_data]}))


def image_verdicts(result: gate.GateResult) -> list[tuple[str, str, str]]:
    return [(v.finding.rule_id, v.result, v.finding.location) for v in result.verdicts
            if v.finding.tool == "trivy-image"]


def test_one_image_cve_counts_once_and_lists_every_package(reports: Path) -> None:
    image_report(reports, [("CVE-1", "mount", ""), ("CVE-1", "login", ""), ("CVE-2", "tar", "")])
    result = run(reports)
    assert image_verdicts(result) == [
        ("CVE-1", "warn", "image (login, mount)"), ("CVE-2", "warn", "image (tar)")]
    assert result.merged_rows == 1
    for text in (gate.render_text(result), gate.render_markdown(result), gate.render_html(result)):
        assert "image (login, mount)" in text
        assert "1 repeated rows were merged" in text


def test_different_fixed_versions_are_not_merged(reports: Path) -> None:
    image_report(reports, [("CVE-1", "a", "1.1"), ("CVE-1", "b", "2.4"), ("CVE-1", "c", "")])
    assert sorted(r for _, r, _ in image_verdicts(run(reports))) == ["fail", "fail", "warn"]


def test_accepting_one_package_does_not_accept_the_others(reports: Path) -> None:
    image_report(reports, [("CVE-1", "a", "1.1"), ("CVE-1", "b", "1.1"), ("CVE-1", "c", "1.1")])
    result = run(reports, entry("CVE-1", "package: a"))
    assert image_verdicts(result) == [
        ("CVE-1", "fail", "image (b, c)"), ("CVE-1", "accepted", "image (a)")]


def test_same_code_rule_in_two_files_is_not_merged(reports: Path) -> None:
    data = json.loads((reports / "semgrep.sarif").read_text(encoding="utf-8"))
    results = data["runs"][0]["results"]
    before = run(reports).count("fail")
    results.append(json.loads(json.dumps(results[0])))
    write(reports / "semgrep.sarif", json.dumps(data))
    assert run(reports).count("fail") == before + 1


# --- output and exit code ----------------------------------------------------


def test_markdown_escapes_report_text(reports: Path) -> None:
    data = json.loads((reports / "zap-api.json").read_text(encoding="utf-8"))
    data["site"][0]["alerts"][0]["alert"] = "<img src=x> | [link](http://evil) @team"
    write(reports / "zap-api.json", json.dumps(data))
    markdown = gate.render_markdown(run(reports))
    for raw in ("<img", "[link]", "@team", "x> |"):
        assert raw not in markdown


def test_main_exit_codes_and_summary(reports: Path, capsys: pytest.CaptureFixture[str]) -> None:
    summary = reports.parent / "summary.md"
    page = reports.parent / "report.html"
    args = ["--reports", str(reports), "--summary", str(summary), "--html", str(page),
            "--thresholds", str(write(reports.parent / "t.yml", THRESHOLDS)),
            "--allowlist", str(write(reports.parent / "a.yml", "")), "--today", "2027-01-15"]
    assert gate.main(args) == 1
    assert "Gate: FAIL" in capsys.readouterr().out
    assert "Blocking findings" in summary.read_text(encoding="utf-8")
    assert "2027-01-15" in page.read_text(encoding="utf-8")
    assert gate.main([*args, "--mode", "report-only"]) == 0


def test_junit_lists_blocking_findings(reports: Path) -> None:
    suite = ET.fromstring(gate.render_junit(run(reports)))
    assert suite.get("failures") == str(run(reports).count("fail"))
    report_only = ET.fromstring(gate.render_junit(run(reports, mode="report-only")))
    assert report_only.get("failures") == "0"


def test_html_escapes_report_text_and_loads_nothing(reports: Path) -> None:
    data = json.loads((reports / "zap-api.json").read_text(encoding="utf-8"))
    data["site"][0]["alerts"][0]["alert"] = "<script>alert(1)</script>"
    write(reports / "zap-api.json", json.dumps(data))
    page = gate.render_html(run(reports), subject='"><img src=x>')
    for raw in ("<script", "<img", "http-equiv=\"refresh", "src="):
        assert raw not in page.replace("&lt;img src=x&gt;", "")
    assert "&lt;script&gt;alert(1)" in page


@pytest.mark.parametrize(("mode", "headline"), [
    ("block", "Failed: do not merge"),
    ("report-only", "Passed in report-only mode"),
])
def test_html_verdict_matches_the_gate(reports: Path, mode: str, headline: str) -> None:
    assert f"<h1>{headline}</h1>" in gate.render_html(run(reports, mode=mode))


def test_html_never_says_safe_when_a_report_is_missing(tmp_path: Path) -> None:
    (tmp_path / "reports").mkdir()
    write(tmp_path / "reports" / "gitleaks.sarif", '{"runs": [{"results": []}]}')
    page = gate.render_html(run(tmp_path / "reports", stages=["secrets", "dast"]))
    assert "Failed: do not merge" in page
    assert "Missing report zap-api.json" in page


def test_html_lists_accepted_risks_with_owner_and_expiry(reports: Path) -> None:
    page = gate.render_html(run(reports, entry()))
    assert "platform-team" in page
    assert "2027-06-30" in page


def test_clean_reports_pass(tmp_path: Path) -> None:
    clean = tmp_path / "reports"
    clean.mkdir()
    write(clean / "gitleaks.sarif", '{"runs": [{"results": []}]}')
    result = run(clean, stages=["secrets"])
    assert (result.passed, result.exit_code) == (True, 0)


def test_shipped_policy_files_are_valid() -> None:
    gate.load_policy(ROOT / "policy" / "thresholds.yml")
    risks, errors = gate.load_allowlist(ROOT / "policy" / "allowlist.yml")
    assert errors == []
