#!/usr/bin/env python3
"""Security gate: read every scanner report, apply the policy, pass or fail the build.

Exit code 0 means pass. Exit code 1 means fail.
The gate fails closed: a missing or unreadable report is a failure, not a pass.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

SEVERITIES = ("critical", "high", "medium", "low", "info")
MODES = ("block", "report-only")

# Which report files each pipeline stage must produce, and the tool name for each file.
STAGE_REPORTS: dict[str, tuple[str, ...]] = {
    "secrets": ("gitleaks.sarif",),
    "sast": ("semgrep.sarif",),
    "sca": ("trivy-fs.sarif",),
    "iac": ("trivy-config.sarif",),
    "container": ("trivy-image.sarif",),
    "dast": ("zap-baseline.json", "zap-api.json"),
}
REPORT_TOOLS: dict[str, str] = {
    name: name.rsplit(".", 1)[0] for names in STAGE_REPORTS.values() for name in names
}


class GateError(Exception):
    """A report or a policy file cannot be used."""


@dataclass(frozen=True)
class Finding:
    tool: str
    rule_id: str
    severity: str
    location: str
    line: int | None
    message: str
    package: str | None = None
    fixable: bool | None = None


@dataclass(frozen=True)
class Threshold:
    fail_on: frozenset[str]
    warn_on: frozenset[str]
    only_fixable: bool = False


@dataclass(frozen=True)
class Policy:
    mode: str
    thresholds: dict[str, Threshold]

    def threshold_for(self, tool: str) -> Threshold:
        """Look up the exact tool name first, then the family (``zap-api`` -> ``zap``)."""
        for key in (tool, tool.split("-")[0]):
            if key in self.thresholds:
                return self.thresholds[key]
        return DEFAULT_THRESHOLD


DEFAULT_THRESHOLD = Threshold(frozenset({"critical", "high"}), frozenset({"medium"}))


@dataclass(frozen=True)
class AcceptedRisk:
    rule: str
    reason: str
    owner: str
    expires: dt.date
    path: str | None = None
    package: str | None = None
    tool: str | None = None

    def expired(self, today: dt.date) -> bool:
        return today > self.expires

    def matches(self, finding: Finding) -> bool:
        if not fnmatchcase(finding.rule_id, self.rule):
            return False
        if self.tool and finding.tool != self.tool and finding.tool.split("-")[0] != self.tool:
            return False
        if self.package and finding.package != self.package:
            return False
        if self.path:
            candidates = [finding.location]
            if "://" in finding.location:
                candidates.append(urlsplit(finding.location).path or "/")
            if not any(fnmatchcase(c, self.path) for c in candidates):
                return False
        return True

    def describe(self) -> str:
        target = self.path or self.package
        return f"{self.rule} on {target} (owner: {self.owner}, expires: {self.expires})"


@dataclass(frozen=True)
class Verdict:
    finding: Finding
    result: str  # "fail", "warn", "ignore" or "accepted"
    accepted: AcceptedRisk | None = None


@dataclass
class GateResult:
    mode: str
    verdicts: list[Verdict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    reports: list[str] = field(default_factory=list)

    def count(self, result: str) -> int:
        return sum(1 for v in self.verdicts if v.result == result)

    @property
    def passed(self) -> bool:
        if self.errors:
            return False
        return self.mode == "report-only" or self.count("fail") == 0

    @property
    def exit_code(self) -> int:
        return 0 if self.passed else 1


# --- Parsing -----------------------------------------------------------------


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise GateError(f"{path.name}: cannot read the report ({exc})") from exc
    if not isinstance(data, dict):
        raise GateError(f"{path.name}: the report is not a JSON object")
    return data


def _clean(text: object) -> str:
    """One line, no control characters. Report text can come from untrusted code."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", str(text)).split())


def severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "info"


def _sarif_severity(tool: str, rule: dict[str, Any], result: dict[str, Any]) -> str:
    if tool == "gitleaks":
        return "high"  # Gitleaks has no severity. A leaked secret is always serious.
    properties = rule.get("properties") or {}
    tags = {str(t).upper() for t in properties.get("tags") or []}
    if tool.startswith("trivy"):
        for name in SEVERITIES[:4]:
            if name.upper() in tags:
                return name
        if "UNKNOWN" in tags:
            return "medium"  # Not rated yet: show it as a warning, do not hide it.
    score = properties.get("security-severity")
    if score is not None:
        try:
            return severity_from_score(float(score))
        except ValueError:
            pass
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
    return {"error": "high", "warning": "medium", "note": "low", "none": "info"}.get(
        str(level), "medium"
    )


def _normalise_path(uri: str) -> str:
    uri = uri.removeprefix("file://")
    for prefix in ("/src/", "src://", "./"):
        uri = uri.removeprefix(prefix)
    return uri


def parse_sarif(path: Path, tool: str) -> list[Finding]:
    data = _load_json(path)
    runs = data.get("runs")
    if not isinstance(runs, list) or not runs:
        raise GateError(f"{path.name}: not a SARIF report (no runs)")
    findings: list[Finding] = []
    for run in runs:
        for invocation in run.get("invocations") or []:
            if invocation.get("executionSuccessful") is False:
                raise GateError(f"{path.name}: the scanner reports that its run failed")
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = {r.get("id"): r for r in driver.get("rules") or []}
        for result in run.get("results") or []:
            if result.get("suppressions"):
                continue
            raw_id = str(result.get("ruleId") or "unknown-rule")
            rule = rules.get(raw_id, {})
            rule_id = raw_id.removeprefix("toolkit-rules.")
            physical = ((result.get("locations") or [{}])[0]).get("physicalLocation") or {}
            uri = (physical.get("artifactLocation") or {}).get("uri") or "unknown"
            text = str((result.get("message") or {}).get("text") or "")
            package: str | None = None
            fixable: bool | None = None
            if tool.startswith("trivy"):
                found = re.search(r"^Package: (.+)$", text, re.MULTILINE)
                if found:
                    package = found.group(1).strip()
                    fixed = re.search(r"^Fixed Version:[ \t]*(.*)$", text, re.MULTILINE)
                    fixable = bool(fixed and fixed.group(1).strip())
                    short = (rule.get("shortDescription") or {}).get("text") or ""
                    version = fixed.group(1).strip() if fixed else ""
                    text = f"{package}: {short}" + (f" (fixed in {version})" if version else "")
                else:
                    found = re.search(r"^Message: (.+)$", text, re.MULTILINE)
                    if found:
                        text = found.group(1)
            location = _normalise_path(str(uri))
            line = (physical.get("region") or {}).get("startLine")
            if tool == "trivy-image" and package:
                location, line = f"image ({package})", None  # not a line in any source file
            findings.append(
                Finding(
                    tool=tool,
                    rule_id=rule_id,
                    severity=_sarif_severity(tool, rule, result),
                    location=location,
                    line=line,
                    message=_clean(text),
                    package=package,
                    fixable=fixable,
                )
            )
    return findings


def parse_zap(path: Path, tool: str) -> list[Finding]:
    data = _load_json(path)
    sites = data.get("site")
    if not isinstance(sites, list) or not sites:
        raise GateError(f"{path.name}: ZAP scanned no site. Is the application reachable?")
    findings: dict[tuple[str, str], Finding] = {}
    for site in sites:
        for alert in site.get("alerts") or []:
            if str(alert.get("confidence")) == "0":  # marked as false positive in ZAP
                continue
            rule_id = str(alert.get("alertRef") or alert.get("pluginid") or "unknown-rule")
            severity = {"3": "high", "2": "medium", "1": "low", "0": "info"}.get(
                str(alert.get("riskcode")), "medium"
            )
            message = _clean(alert.get("alert") or alert.get("name") or "")
            for instance in alert.get("instances") or [{"uri": site.get("@name", "unknown")}]:
                uri = _clean(instance.get("uri") or "unknown")
                url = urlsplit(uri)
                location = f"{url.scheme}://{url.netloc}{url.path}" if url.scheme else uri
                findings.setdefault(
                    (rule_id, location),
                    Finding(tool, rule_id, severity, location, None, message),
                )
    return list(findings.values())


def parse_report(path: Path) -> list[Finding]:
    tool = REPORT_TOOLS[path.name]
    parser = parse_zap if tool.startswith("zap") else parse_sarif
    try:
        return parser(path, tool)
    except (AttributeError, KeyError, TypeError, IndexError) as exc:
        raise GateError(f"{path.name}: unexpected report structure ({exc!r})") from exc


# --- Policy ------------------------------------------------------------------


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise GateError(f"{path.name}: cannot read the policy file ({exc})") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise GateError(f"{path.name}: the file must contain a mapping")
    return data


def _severity_set(value: object, where: str) -> frozenset[str]:
    if value == "any":
        return frozenset(SEVERITIES)
    if not isinstance(value, list) or not all(v in SEVERITIES for v in value):
        raise GateError(f"{where}: use 'any' or a list with values from {', '.join(SEVERITIES)}")
    return frozenset(value)


def load_policy(path: Path) -> Policy:
    data = _load_yaml(path)
    mode = data.get("mode", "block")
    if mode not in MODES:
        raise GateError(f"{path.name}: mode must be one of {', '.join(MODES)}")
    known = set(REPORT_TOOLS.values()) | {t.split("-")[0] for t in REPORT_TOOLS.values()}
    thresholds: dict[str, Threshold] = {}
    for name, raw in (data.get("scanners") or {}).items():
        if name not in known or not isinstance(raw, dict):
            raise GateError(f"{path.name}: unknown scanner or bad entry '{name}'")
        unknown = set(raw) - {"fail_on", "warn_on", "only_fixable"}
        if unknown or "fail_on" not in raw:
            raise GateError(f"{path.name}: '{name}' needs fail_on; unknown keys: {sorted(unknown)}")
        thresholds[name] = Threshold(
            fail_on=_severity_set(raw["fail_on"], f"{path.name}: {name}.fail_on"),
            warn_on=_severity_set(raw.get("warn_on", []), f"{path.name}: {name}.warn_on"),
            only_fixable=bool(raw.get("only_fixable", False)),
        )
    return Policy(mode=mode, thresholds=thresholds)


def _parse_date(value: object) -> dt.date | None:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        return None


def load_allowlist(path: Path) -> tuple[list[AcceptedRisk], list[str]]:
    """Return the usable entries and one error message for every bad entry."""
    data = _load_yaml(path)
    unknown_top = set(data) - {"accepted_risks"}
    if unknown_top:
        raise GateError(f"{path.name}: unknown keys {sorted(unknown_top)}")
    entries = data.get("accepted_risks") or []
    if not isinstance(entries, list):
        raise GateError(f"{path.name}: accepted_risks must be a list")
    risks: list[AcceptedRisk] = []
    errors: list[str] = []
    allowed = {"rule", "path", "package", "tool", "reason", "owner", "expires"}
    for number, raw in enumerate(entries, start=1):
        where = f"{path.name} entry {number}"
        if not isinstance(raw, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        missing = [k for k in ("rule", "reason", "owner", "expires") if not raw.get(k)]
        if not raw.get("path") and not raw.get("package"):
            missing.append("path or package")
        if missing:
            errors.append(f"{where}: missing {', '.join(missing)}")
            continue
        if set(raw) - allowed:
            errors.append(f"{where}: unknown keys {sorted(set(raw) - allowed)}")
            continue
        if str(raw["rule"]).strip("*?") == "":
            errors.append(f"{where}: rule must name a rule, not match everything")
            continue
        expires = _parse_date(raw["expires"])
        if expires is None:
            errors.append(f"{where}: expires must be a date like 2027-01-31")
            continue
        risks.append(
            AcceptedRisk(
                rule=str(raw["rule"]),
                reason=_clean(raw["reason"]),
                owner=_clean(raw["owner"]),
                expires=expires,
                path=str(raw["path"]) if raw.get("path") else None,
                package=str(raw["package"]) if raw.get("package") else None,
                tool=str(raw["tool"]) if raw.get("tool") else None,
            )
        )
    return risks, errors


# --- Evaluation --------------------------------------------------------------


def judge(finding: Finding, policy: Policy, risks: Sequence[AcceptedRisk],
          today: dt.date) -> Verdict:
    threshold = policy.threshold_for(finding.tool)
    if finding.severity in threshold.fail_on:
        result = "fail"
        if threshold.only_fixable and finding.fixable is False:
            result = "warn"  # No fixed version exists yet, so the team cannot act on it.
    elif finding.severity in threshold.warn_on:
        result = "warn"
    else:
        return Verdict(finding, "ignore")
    for risk in risks:
        if not risk.expired(today) and risk.matches(finding):
            return Verdict(finding, "accepted", risk)
    return Verdict(finding, result)


def run_gate(reports_dir: Path, thresholds_file: Path, allowlist_file: Path | None,
             stages: Sequence[str], today: dt.date, mode: str | None = None) -> GateResult:
    result = GateResult(mode=mode or "block")
    try:
        policy = load_policy(thresholds_file)
    except GateError as exc:
        result.errors.append(str(exc))
        return result
    result.mode = mode or policy.mode

    risks: list[AcceptedRisk] = []
    if allowlist_file is not None:
        try:
            risks, errors = load_allowlist(allowlist_file)
            result.errors.extend(errors)
        except GateError as exc:
            result.errors.append(str(exc))
    for risk in risks:
        if risk.expired(today):
            result.errors.append(
                f"Expired accepted risk: {risk.describe()}. Fix the finding, or review the "
                "risk again and set a new date."
            )

    required: list[str] = []
    for stage in stages:
        if stage not in STAGE_REPORTS:
            result.errors.append(f"Unknown stage '{stage}'")
            continue
        required.extend(STAGE_REPORTS[stage])
    for name in required:
        if not (reports_dir / name).is_file():
            result.errors.append(f"Missing report {name}: the scanner did not finish.")
    # Read every known report that exists, also from stages that were not listed.
    for name in REPORT_TOOLS:
        path = reports_dir / name
        if not path.is_file():
            continue
        try:
            findings = parse_report(path)
        except GateError as exc:
            result.errors.append(str(exc))
            continue
        result.reports.append(name)
        result.verdicts.extend(judge(f, policy, risks, today) for f in findings)
    if not result.reports:
        result.errors.append(f"No reports found in {reports_dir}.")

    order = {"fail": 0, "warn": 1, "accepted": 2, "ignore": 3}
    result.verdicts.sort(
        key=lambda v: (order[v.result], SEVERITIES.index(v.finding.severity),
                       v.finding.tool, v.finding.location, v.finding.line or 0)
    )
    return result


# --- Output ------------------------------------------------------------------


def _shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def _where(finding: Finding) -> str:
    return f"{finding.location}:{finding.line}" if finding.line else finding.location


def _tool_counts(result: GateResult) -> list[tuple[str, int, int, int, int]]:
    rows = []
    for name in result.reports:
        tool = REPORT_TOOLS[name]
        results = [v.result for v in result.verdicts if v.finding.tool == tool]
        rows.append((tool, results.count("fail"), results.count("warn"),
                     results.count("accepted"), results.count("ignore")))
    return rows


def _headline(result: GateResult) -> str:
    if not result.passed:
        return "FAIL"
    if result.mode == "report-only" and result.count("fail"):
        return "PASS (report-only: blocking findings are not enforced)"
    return "PASS"


def _grouped(verdicts: Sequence[Verdict]) -> list[tuple[Verdict, int]]:
    """One row per rule: the same CVE often appears in several packages of one image."""
    groups: dict[tuple[str, str], list[Verdict]] = {}
    for v in verdicts:
        groups.setdefault((v.finding.tool, v.finding.rule_id), []).append(v)
    return [(members[0], len(members)) for members in groups.values()]


def render_text(result: GateResult, max_warnings: int = 15) -> str:
    lines = [f"{'Scanner':<14}{'Fail':>6}{'Warn':>6}{'Accepted':>10}{'Ignored':>9}"]
    lines += [f"{t:<14}{f:>6}{w:>6}{a:>10}{i:>9}" for t, f, w, a, i in _tool_counts(result)]
    warnings = _grouped([v for v in result.verdicts if v.result == "warn"])
    rows = [(v, 1) for v in result.verdicts if v.result == "fail"]
    rows += warnings[:max_warnings]
    rows += [(v, 1) for v in result.verdicts if v.result == "accepted"]
    if rows:
        lines.append("")
        lines.append(f"{'Result':<9}{'Severity':<10}{'Scanner':<14}{'Rule':<44}Location")
        for v, count in rows:
            f = v.finding
            more = f"  (+{count - 1} more)" if count > 1 else ""
            lines.append(
                f"{v.result:<9}{f.severity:<10}{f.tool:<14}"
                f"{_shorten(f.rule_id.split('.')[-1], 42):<44}{_where(f)}{more}"
            )
    if len(warnings) > max_warnings:
        lines.append(f"... {len(warnings) - max_warnings} more warning rules: see the reports.")
    if result.errors:
        lines.append("")
        lines += [f"ERROR: {e}" for e in result.errors]
    lines.append("")
    lines.append(
        f"Gate: {_headline(result)} - {result.count('fail')} blocking, "
        f"{result.count('warn')} warnings, {result.count('accepted')} accepted, "
        f"{len(result.errors)} errors"
    )
    return "\n".join(lines) + "\n"


def _cell(text: str, width: int = 120) -> str:
    """Make report text safe inside a Markdown table."""
    text = _shorten(_clean(text), width)
    for char, safe in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ("|", "&#124;"),
                       ("`", "&#96;"), ("[", "&#91;"), ("]", "&#93;"), ("@", "&#64;")):
        # '&' is first, so later entities are not escaped twice.
        text = text.replace(char, safe)
    return text


def _finding_table(verdicts: Sequence[Verdict], limit: int = 100) -> list[str]:
    lines = ["| Severity | Scanner | Rule | Location | Message |", "|---|---|---|---|---|"]
    for v in verdicts[:limit]:
        f = v.finding
        lines.append(
            f"| {f.severity} | {f.tool} | {_cell(f.rule_id.split('.')[-1], 60)} "
            f"| {_cell(_where(f), 80)} | {_cell(f.message)} |"
        )
    if len(verdicts) > limit:
        lines.append(f"\n{len(verdicts) - limit} more rows are in the report artifacts.")
    return lines


def render_markdown(result: GateResult) -> str:
    icon = "✅" if result.passed else "❌"
    lines = [f"## {icon} Security gate: {_headline(result)}", ""]
    lines.append(
        f"**{result.count('fail')}** blocking · **{result.count('warn')}** warnings · "
        f"**{result.count('accepted')}** accepted · **{len(result.errors)}** errors · "
        f"mode: `{result.mode}`"
    )
    if result.errors:
        lines += ["", "### Errors", ""] + [f"- {_cell(e, 400)}" for e in result.errors]
    lines += ["", "| Scanner | Fail | Warn | Accepted | Ignored |", "|---|---:|---:|---:|---:|"]
    lines += [f"| {t} | {f} | {w} | {a} | {i} |" for t, f, w, a, i in _tool_counts(result)]
    failed = [v for v in result.verdicts if v.result == "fail"]
    warned = [v for v in result.verdicts if v.result == "warn"]
    accepted = [v for v in result.verdicts if v.result == "accepted"]
    if failed:
        lines += ["", "### Blocking findings", ""] + _finding_table(failed)
    if warned:
        lines += ["", f"<details><summary>Warnings ({len(warned)})</summary>", ""]
        lines += _finding_table(warned, 50) + ["", "</details>"]
    if accepted:
        lines += ["", "### Accepted risks", "", "| Rule | Location | Owner | Expires | Reason |",
                  "|---|---|---|---|---|"]
        for v in accepted:
            risk = v.accepted
            assert risk is not None
            lines.append(
                f"| {_cell(v.finding.rule_id.split('.')[-1], 60)} "
                f"| {_cell(_where(v.finding), 80)} | {_cell(risk.owner)} | {risk.expires} "
                f"| {_cell(risk.reason, 200)} |"
            )
    return "\n".join(lines) + "\n"


def render_junit(result: GateResult) -> str:
    """Blocking findings as failed tests, so CI systems can list them in a test view."""
    suite = ET.Element("testsuite", name="security-gate")

    def case(classname: str, name: str) -> ET.Element:
        return ET.SubElement(suite, "testcase", classname=classname, name=name)

    for tool, failed, *_ in _tool_counts(result):
        if not failed:
            case(tool, "no blocking findings")
    for v in result.verdicts:
        if v.result != "fail":
            continue
        f = v.finding
        label = f"{f.severity} {f.rule_id.split('.')[-1]} at {_where(f)}"
        element = case(f.tool, label)
        # In report-only mode the finding is visible, but the test does not fail.
        outcome = "skipped" if result.mode == "report-only" else "failure"
        ET.SubElement(element, outcome, message=f.message)
    for number, message in enumerate(result.errors, start=1):
        ET.SubElement(case("gate", f"error {number}"), "error", message=_clean(message))
    cases = suite.findall("testcase")
    suite.set("tests", str(len(cases)))
    for attribute, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
        suite.set(attribute, str(sum(1 for c in cases if c.find(tag) is not None)))
    return ET.tostring(suite, encoding="unicode") + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--reports", type=Path, default=Path("reports"))
    parser.add_argument("--thresholds", type=Path, default=Path("policy/thresholds.yml"))
    parser.add_argument("--allowlist", type=Path, default=Path("policy/allowlist.yml"))
    parser.add_argument("--stages", default=",".join(STAGE_REPORTS),
                        help="comma-separated stages whose reports must exist")
    parser.add_argument("--mode", choices=MODES, help="override the mode in the thresholds file")
    parser.add_argument("--summary", type=Path, help="write a Markdown summary to this file")
    parser.add_argument("--junit", type=Path, help="write blocking findings as JUnit XML")
    parser.add_argument("--today", type=dt.date.fromisoformat, help="for tests")
    args = parser.parse_args(argv)

    result = run_gate(
        reports_dir=args.reports,
        thresholds_file=args.thresholds,
        allowlist_file=args.allowlist,
        stages=[s.strip() for s in args.stages.split(",") if s.strip()],
        today=args.today or dt.datetime.now(dt.UTC).date(),
        mode=args.mode,
    )
    print(render_text(result), end="")
    if args.summary:
        args.summary.write_text(render_markdown(result), encoding="utf-8")
    if args.junit:
        args.junit.write_text(render_junit(result), encoding="utf-8")
    return result.exit_code


if __name__ == "__main__":
    sys.exit(main())
