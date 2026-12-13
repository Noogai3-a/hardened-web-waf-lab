#!/usr/bin/env python3
"""Trivy Vulnerability Triage CLI.

Parses one or more Trivy JSON reports, extracts CVSS v3 scores, deduplicates
findings across targets/packages/CVEs, assigns remediation SLA priorities
(P0-P3), and exports Markdown and CSV remediation trackers.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}

PRIORITY_ORDER: dict[str, int] = {
    "P0 (24-48h)": 0,
    "P1 (7 days)": 1,
    "P2 (Mitigate/Accept)": 2,
    "P3 (30 days)": 3,
}

CVSS_PROVIDER_PREFERENCE = ("nvd", "ghsa", "redhat", "ubuntu", "debian", "cna")


@dataclass(frozen=True)
class Finding:
    """Normalized vulnerability record extracted from a Trivy JSON report."""

    target: str
    target_type: str
    vuln_id: str
    pkg_name: str
    installed_version: str
    fixed_version: str
    severity: str
    cvss_score: float | None
    title: str
    primary_url: str
    priority: str
    sla_action: str


def extract_cvss_v3(cvss_dict: dict | None) -> float | None:
    """Return the highest available CVSS v3 score from Trivy's CVSS map."""
    if not isinstance(cvss_dict, dict) or not cvss_dict:
        return None

    scores: list[float] = []
    # Check preferred providers first, then any remaining providers
    seen_providers: set[str] = set()
    ordered_keys = [k for k in CVSS_PROVIDER_PREFERENCE if k in cvss_dict] + [
        k for k in cvss_dict if k not in CVSS_PROVIDER_PREFERENCE
    ]
    for provider in ordered_keys:
        if provider in seen_providers:
            continue
        seen_providers.add(provider)
        entry = cvss_dict.get(provider)
        if isinstance(entry, dict) and entry.get("V3Score") is not None:
            try:
                scores.append(float(entry["V3Score"]))
            except (TypeError, ValueError):
                continue

    return max(scores) if scores else None


def classify_priority(severity: str, fixed_version: str) -> tuple[str, str]:
    """Assign remediation priority bucket and SLA action based on severity and patch state."""
    sev = severity.upper()
    has_fix = bool(fixed_version.strip())

    if sev == "CRITICAL" and has_fix:
        return "P0 (24-48h)", f"Upgrade package to {fixed_version} immediately"
    if sev == "HIGH" and has_fix:
        return "P1 (7 days)", f"Patch package to {fixed_version} in next maintenance window"
    if sev in ("CRITICAL", "HIGH") and not has_fix:
        return (
            "P2 (Mitigate/Accept)",
            "No upstream fix; enforce WAF virtual patch / network isolation / monitor",
        )
    if has_fix:
        return "P3 (30 days)", f"Schedule upgrade to {fixed_version}"
    return "P3 (30 days)", "No upstream fix; monitor vendor advisory"


def parse_trivy_report(path: Path) -> list[Finding]:
    """Parse a single Trivy JSON report into Finding objects."""
    if not path.is_file():
        raise FileNotFoundError(f"Trivy report file not found: {path}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Unexpected JSON root type in {path}: expected object")

    findings: list[Finding] = []
    results = raw.get("Results") or []
    if not isinstance(results, list):
        raise ValueError(f"Unexpected 'Results' type in {path}: expected list")

    for result in results:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "unknown")
        target_type = str(result.get("Type") or "unknown")
        vulns = result.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            continue

        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "").strip()
            pkg_name = str(vuln.get("PkgName") or "").strip()
            if not vuln_id or not pkg_name:
                continue

            severity = str(vuln.get("Severity") or "UNKNOWN").upper()
            if severity not in SEVERITY_ORDER:
                severity = "UNKNOWN"

            fixed_version = str(vuln.get("FixedVersion") or "").strip()
            installed_version = str(vuln.get("InstalledVersion") or "").strip()
            title = str(vuln.get("Title") or vuln.get("Description") or "").strip()
            title = " ".join(title.split())
            primary_url = str(vuln.get("PrimaryURL") or "").strip()
            cvss_score = extract_cvss_v3(vuln.get("CVSS"))
            priority, sla_action = classify_priority(severity, fixed_version)

            findings.append(
                Finding(
                    target=target,
                    target_type=target_type,
                    vuln_id=vuln_id,
                    pkg_name=pkg_name,
                    installed_version=installed_version,
                    fixed_version=fixed_version,
                    severity=severity,
                    cvss_score=cvss_score,
                    title=title,
                    primary_url=primary_url,
                    priority=priority,
                    sla_action=sla_action,
                )
            )

    return findings


def deduplicate_and_filter(
    findings: Iterable[Finding],
    severities: Sequence[str],
    fixable_only: bool,
) -> list[Finding]:
    """Deduplicate by (target, pkg_name, vuln_id), filter, and sort by risk."""
    allowed_sevs = {s.upper() for s in severities}
    deduped: dict[tuple[str, str, str], Finding] = {}

    for item in findings:
        if item.severity not in allowed_sevs:
            continue
        if fixable_only and not item.fixed_version:
            continue

        key = (item.target, item.pkg_name, item.vuln_id)
        existing = deduped.get(key)
        if existing is None:
            deduped[key] = item
        else:
            # Prefer record with higher CVSS or non-empty fixed_version
            new_score = item.cvss_score if item.cvss_score is not None else -1.0
            old_score = existing.cvss_score if existing.cvss_score is not None else -1.0
            if (bool(item.fixed_version), new_score) > (bool(existing.fixed_version), old_score):
                deduped[key] = item

    return sorted(
        deduped.values(),
        key=lambda f: (
            PRIORITY_ORDER.get(f.priority, 99),
            -SEVERITY_ORDER.get(f.severity, 0),
            -(f.cvss_score if f.cvss_score is not None else -1.0),
            f.vuln_id,
            f.pkg_name,
        ),
    )


def _escape_md(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def render_markdown(findings: Sequence[Finding], sources: Sequence[Path]) -> str:
    """Render a Markdown vulnerability remediation report."""
    sev_counts = Counter(f.severity for f in findings)
    prio_counts = Counter(f.priority for f in findings)
    fixable_count = sum(1 for f in findings if f.fixed_version)
    unfixable_count = len(findings) - fixable_count

    lines = [
        "# Trivy Vulnerability Triage Report",
        "",
        f"**Input file(s):** {', '.join(f'`{p.name}`' for p in sources)}  ",
        f"**Total triaged findings:** {len(findings)} "
        f"(`{fixable_count}` fixable, `{unfixable_count}` unfixable)",
        "",
        "## Severity & SLA Summary",
        "",
        "| Bucket | Count |",
        "| :--- | ---: |",
    ]

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        if sev_counts.get(sev, 0) > 0:
            lines.append(f"| Severity: **{sev}** | {sev_counts[sev]} |")

    for prio in sorted(PRIORITY_ORDER, key=lambda k: PRIORITY_ORDER[k]):
        if prio_counts.get(prio, 0) > 0:
            lines.append(f"| Priority: **{prio}** | {prio_counts[prio]} |")

    lines.extend(["", "## Prioritized Remediation Queue", ""])

    if not findings:
        lines.append("No vulnerabilities matched the selected filter criteria.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Priority | Severity | CVSS v3 | CVE | Package | Installed | Fixed Version | Target | Recommended Action |",
            "| :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    for f in findings:
        cvss_str = f"{f.cvss_score:.1f}" if f.cvss_score is not None else "N/A"
        fixed_str = f"`{_escape_md(f.fixed_version)}`" if f.fixed_version else "*None*"
        cve_cell = (
            f"[{_escape_md(f.vuln_id)}]({f.primary_url})"
            if f.primary_url
            else _escape_md(f.vuln_id)
        )
        lines.append(
            f"| {_escape_md(f.priority)} | {f.severity} | {cvss_str} | {cve_cell} | "
            f"`{_escape_md(f.pkg_name)}` | `{_escape_md(f.installed_version)}` | "
            f"{fixed_str} | `{_escape_md(f.target)}` | {_escape_md(f.sla_action)} |"
        )

    return "\n".join(lines) + "\n"


def write_csv(findings: Sequence[Finding], out_path: Path) -> None:
    """Write triaged findings to a CSV file."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "priority",
        "severity",
        "cvss_score",
        "vuln_id",
        "pkg_name",
        "installed_version",
        "fixed_version",
        "target",
        "target_type",
        "sla_action",
        "title",
        "primary_url",
    ]
    with out_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for f in findings:
            writer.writerow(
                {
                    "priority": f.priority,
                    "severity": f.severity,
                    "cvss_score": f"{f.cvss_score:.1f}" if f.cvss_score is not None else "",
                    "vuln_id": f.vuln_id,
                    "pkg_name": f.pkg_name,
                    "installed_version": f.installed_version,
                    "fixed_version": f.fixed_version,
                    "target": f.target,
                    "target_type": f.target_type,
                    "sla_action": f.sla_action,
                    "title": f.title,
                    "primary_url": f.primary_url,
                }
            )


def should_fail(findings: Sequence[Finding], fail_on: str | None) -> bool:
    """Return True if any finding meets or exceeds the fail_on severity threshold."""
    if not fail_on:
        return False
    threshold = SEVERITY_ORDER[fail_on.upper()]
    return any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Filter, prioritize, and export Trivy JSON vulnerability reports."
    )
    parser.add_argument(
        "--input",
        nargs="+",
        required=True,
        type=Path,
        help="One or more Trivy JSON report file paths.",
    )
    parser.add_argument(
        "--severities",
        nargs="+",
        default=["CRITICAL", "HIGH"],
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
        help="Severities to include (default: CRITICAL HIGH).",
    )
    parser.add_argument(
        "--fixable-only",
        action="store_true",
        help="Only include vulnerabilities with a non-empty FixedVersion.",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Optional output path for the Markdown remediation report.",
    )
    parser.add_argument(
        "--csv-out",
        type=Path,
        default=None,
        help="Optional output path for the CSV remediation tracker.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default=None,
        help="Exit with code 2 if any triaged finding meets or exceeds this severity.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    all_findings: list[Finding] = []
    try:
        for path in args.input:
            all_findings.extend(parse_trivy_report(path))
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    triaged = deduplicate_and_filter(
        all_findings,
        severities=args.severities,
        fixable_only=args.fixable_only,
    )

    markdown = render_markdown(triaged, args.input)

    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(markdown, encoding="utf-8")
        print(f"[OK] Markdown triage report written to: {args.md_out}")
    else:
        print(markdown)

    if args.csv_out is not None:
        write_csv(triaged, args.csv_out)
        print(f"[OK] CSV triage tracker written to: {args.csv_out}")

    if should_fail(triaged, args.fail_on):
        print(
            f"[GATE FAILED] Found vulnerabilities at or above severity '{args.fail_on}'.",
            file=sys.stderr,
        )
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
