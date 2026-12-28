"""Report and machine-readable export generators for grc-agent."""

from __future__ import annotations

import uuid
from typing import Any


def priority_score(ctrl: dict[str, Any]) -> float:
    effort = max(1, int(ctrl.get("effort", 2)))
    likelihood = int(ctrl.get("likelihood", 3))
    impact = int(ctrl.get("impact", 3))
    return round((likelihood * impact) / effort, 2)


def priority_tier(score: float) -> str:
    if score >= 12.0:
        return "Critical"
    if score >= 8.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def _fmt_frameworks(mappings: dict[str, str]) -> str:
    labels = {
        "nist_csf": "NIST CSF",
        "soc2": "SOC 2",
        "iso27001": "ISO 27001",
        "dpdp": "DPDP",
        "nist_ai_rmf": "NIST AI RMF",
    }
    return ", ".join(f"{labels.get(k, k)} {v}" for k, v in mappings.items())


def _fmt_cites(citations: list[dict[str, Any]], include_line: bool = True, limit: int = 2) -> str:
    if not citations:
        return "—"
    parts = []
    for c in citations[:limit]:
        sha = str(c.get("sha256", ""))[:12]
        loc = f"{c['file']}:{c['line']}" if include_line else str(c["file"])
        parts.append(f"`{loc}` (`{sha}`)" if sha else f"`{loc}`")
    if len(citations) > limit:
        parts.append(f"+{len(citations) - limit} more")
    return "<br>".join(parts)


def _md_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def render_audit_markdown(
    evidence: dict[str, Any],
    validated: dict[str, Any] | None = None,
) -> str:
    scope = evidence.get("scope", {})
    git = scope.get("git", {})
    counts = evidence.get("summary", {})
    controls = evidence.get("controls", [])

    ex_dirs = scope.get("excluded_dirs", [])
    ex_text = ", ".join(f"`{d}`" for d in ex_dirs) if ex_dirs else "`none`"
    lines: list[str] = [
        f"# Pre-Audit Readiness Report — {scope.get('repo_name', 'repository')}",
        "",
        "> **Scope notice:** Read-only repository pre-audit snapshot generated offline by `grc-agent`. "
        "This report verifies technical repo evidence only and is **not** formal legal advice or certification.",
        "",
        f"- **Repository:** `{scope.get('repo_path', '')}`",
        f"- **Commit / Branch:** `{git.get('commit', 'non-git')}` (`{git.get('branch', 'unknown')}`)",
        f"- **Generated (UTC):** `{evidence.get('generated_at', '')}`",
        f"- **Scan time:** `{evidence.get('elapsed_ms', 0)} ms` across `{scope.get('total_files_scanned', 0)}` file(s)",
        f"- **Unscanned >1.5MB:** `{len(scope.get('skipped_large_files', []))}` | **Excluded dirs:** {ex_text}",
        f"- **Catalog version:** `{evidence.get('catalog_version', '')}`",
        "",
        "## Summary",
        "",
        "| PASS | PARTIAL | FAIL | UNKNOWN | Total |",
        "| ---: | ---: | ---: | ---: | ---: |",
        f"| {counts.get('PASS', 0)} | {counts.get('PARTIAL', 0)} | {counts.get('FAIL', 0)} | {counts.get('UNKNOWN', 0)} | {len(controls)} |",
        "",
    ]

    # Top 5 Fix-Before-Audit (FAIL/PARTIAL ranked by likelihood*impact/effort)
    actionable = [c for c in controls if c.get("status") in {"FAIL", "PARTIAL"}]
    actionable.sort(
        key=lambda c: (
            0 if c.get("status") == "FAIL" else 1,
            -priority_score(c),
            -int(c.get("impact", 3)),
            c.get("control_id", ""),
        )
    )
    lines.extend(["## Top 5 Fix-Before-Audit", ""])
    if actionable:
        lines.extend([
            "| # | Control | Status | Priority | Evidence | Next Action |",
            "| ---: | :--- | :--- | ---: | :--- | :--- |",
        ])
        for idx, c in enumerate(actionable[:5], start=1):
            ps = priority_score(c)
            lines.append(
                f"| {idx} | `{c['control_id']}` {_md_cell(c['title'])} | `{c['status']}` | "
                f"{ps} ({priority_tier(ps)}) | {_fmt_cites(c.get('citations', []), limit=1)} | "
                f"{_md_cell(c.get('remediation', ''))} |"
            )
    else:
        lines.append("No `FAIL` or `PARTIAL` findings detected in scope.")
    lines.append("")

    # Full Control Matrix
    lines.extend([
        "## Control Matrix",
        "",
        "| Control | Domain | Status | Score | Framework Crosswalk | Evidence (SHA-256 prefix) | Summary |",
        "| :--- | :--- | :--- | ---: | :--- | :--- | :--- |",
    ])
    for c in controls:
        ps = priority_score(c)
        lines.append(
            f"| `{c['control_id']}` {_md_cell(c['title'])} | {_md_cell(c['domain'])} | `{c['status']}` | "
            f"{ps} | {_md_cell(_fmt_frameworks(c.get('mappings', {})))} | "
            f"{_fmt_cites(c.get('citations', []))} | {_md_cell(c.get('summary', ''))} |"
        )
    lines.append("")

    # AI Surfaces Inventory
    surfaces = scope.get("surfaces", {})
    lines.extend([
        "## AI & Automation Surfaces",
        "",
        f"- **Languages detected:** {', '.join(scope.get('languages', [])) or 'none'}",
        f"- **AI SDK markers:** {', '.join(scope.get('ai_sdks_detected', [])) or 'none'}",
        f"- **AI source files:** {len(surfaces.get('ai_files', []))}",
        f"- **MCP / tool configs:** {len(surfaces.get('mcp_configs', []))}",
        f"- **Model artifacts:** {len(surfaces.get('model_artifacts', []))}",
        f"- **CI workflows:** {len(surfaces.get('ci_workflows', []))}",
        f"- **Containers:** {len(surfaces.get('containers', []))}",
        "",
    ])

    # Explicit Off-Repo / Human-Required Controls
    unknowns = [c for c in controls if c.get("status") == "UNKNOWN"]
    lines.extend(["## Off-Repo / Human-Required (`UNKNOWN`)", ""])
    if unknowns:
        for c in unknowns:
            lines.append(f"- **`{c['control_id']}` ({c['title']}):** {c['summary']}")
    else:
        lines.append("None.")
    lines.append("")

    # Optional validated AI findings section
    if validated is not None:
        lines.extend([
            "## Validated AI Findings (Anti-Hallucination Gate)",
            "",
            f"- **Reviewed:** {validated.get('total_reviewed', 0)}",
            f"- **Downgraded to `UNKNOWN`:** {validated.get('downgraded_to_unknown', 0)}",
            f"- **Rejected unknown control IDs:** {validated.get('rejected_unknown_controls', 0)}",
            "",
            "| Control | Claimed | Verified | Verdict | Reason |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in validated.get("findings", []):
            lines.append(
                f"| `{_md_cell(f.get('control_id', ''))}` | `{f.get('claimed_status', '')}` | "
                f"`{f.get('verified_status', '')}` | `{f.get('verdict', '')}` | "
                f"{_md_cell(f.get('reason', ''))} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_trust_brief(evidence: dict[str, Any]) -> str:
    """Buyer-facing redacted 1-page technical readiness snapshot."""
    scope = evidence.get("scope", {})
    git = scope.get("git", {})
    counts = evidence.get("summary", {})
    controls = evidence.get("controls", [])

    passed = [c for c in controls if c.get("status") == "PASS"]
    gaps = [c for c in controls if c.get("status") == "FAIL"]
    partials = [c for c in controls if c.get("status") == "PARTIAL"]
    unknowns = [c for c in controls if c.get("status") == "UNKNOWN"]

    gap_domains: dict[str, int] = {}
    for c in gaps:
        gap_domains[c["domain"]] = gap_domains.get(c["domain"], 0) + 1

    lines: list[str] = [
        f"# Security & AI Pre-Audit Trust Brief — {scope.get('repo_name', 'repository')}",
        "",
        "This redacted brief summarizes deterministic, offline repository checks for pre-audit "
        "readiness. It intentionally omits raw line excerpts and secret values, and it does **not** "
        "substitute for an independent SOC 2, ISO/IEC 27001, or legal compliance certification.",
        "",
        f"- **Snapshot commit:** `{git.get('commit', 'non-git')}` (`{git.get('branch', 'unknown')}`)",
        f"- **Generated (UTC):** `{evidence.get('generated_at', '')}`",
        f"- **Files scanned:** `{scope.get('total_files_scanned', 0)}` in `{evidence.get('elapsed_ms', 0)} ms`",
        f"- **Control posture:** `{counts.get('PASS', 0)}` PASS · `{counts.get('PARTIAL', 0)}` PARTIAL · "
        f"`{counts.get('FAIL', 0)}` FAIL · `{counts.get('UNKNOWN', 0)}` UNKNOWN",
        "",
        "## Verified Repository Controls (`PASS`)",
        "",
    ]
    if passed:
        lines.extend([
            "| Control | Domain | Evidence File & SHA-256 Prefix |",
            "| :--- | :--- | :--- |",
        ])
        for c in passed:
            lines.append(
                f"| `{c['control_id']}` {_md_cell(c['title'])} | {_md_cell(c['domain'])} | "
                f"{_fmt_cites(c.get('citations', []), include_line=False, limit=1)} |"
            )
    else:
        lines.append("No controls currently verified as `PASS`.")

    lines.extend(["", "## High-Level Open Gap Summary", ""])
    if gap_domains:
        for dom, cnt in sorted(gap_domains.items()):
            lines.append(f"- **{dom}:** {cnt} open `FAIL` control(s) tracked for remediation")
    else:
        lines.append("No `FAIL` gaps recorded in this repository snapshot.")

    if partials:
        lines.append(f"- **Partial / manual follow-up:** {len(partials)} control(s) require runtime or policy confirmation")

    lines.extend([
        "",
        "## Honest Scope Limits (`UNKNOWN` — Not Verifiable from Git)",
        "",
        "The following controls are intentionally **not** auto-passed by repository inspection and "
        "require live cloud/console exports, signed policies, or external assessor review:",
        "",
    ])
    for c in unknowns:
        lines.append(f"- `{c['control_id']}` — {c['title']}")
    if not unknowns:
        lines.append("- None.")

    lines.extend([
        "",
        "---",
        "Generated with `grc-agent` (offline, zero-dependency, read-only).",
        "",
    ])
    return "\n".join(lines)


def build_oscal_assessment(evidence: dict[str, Any]) -> dict[str, Any]:
    """Export an OSCAL 1.1.2-aligned assessment-results JSON document."""
    scope = evidence.get("scope", {})
    git = scope.get("git", {})
    ts = evidence.get("generated_at", "")
    repo_name = scope.get("repo_name", "repository")
    commit = git.get("commit", "non-git")

    state_map = {
        "PASS": "satisfied",
        "FAIL": "not-satisfied",
        "PARTIAL": "other",
        "UNKNOWN": "other",
    }

    findings: list[dict[str, Any]] = []
    for c in evidence.get("controls", []):
        cid = c["control_id"]
        status = c["status"]
        det_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"grc-agent:{repo_name}:{commit}:{cid}"))
        props = [
            {"name": "grc-status", "value": status},
            {"name": "source", "value": c.get("source", "deterministic_collector")},
            {"name": "domain", "value": c.get("domain", "")},
            {"name": "priority-score", "value": str(priority_score(c))},
            {"name": "likelihood", "value": str(c.get("likelihood", 3))},
            {"name": "impact", "value": str(c.get("impact", 3))},
            {"name": "effort", "value": str(c.get("effort", 2))},
        ]
        for fw, ref in c.get("mappings", {}).items():
            props.append({"name": f"mapping-{fw}", "value": str(ref)})
        for cite in c.get("citations", [])[:10]:
            props.append({
                "name": "evidence-citation",
                "value": f"{cite['file']}:{cite['line']}#sha256={cite['sha256']}",
            })

        findings.append({
            "uuid": det_uuid,
            "title": c["title"],
            "description": c["summary"],
            "target": {
                "type": "statement-id",
                "target-id": cid,
                "status": {
                    "state": state_map.get(status, "other"),
                    "reason": c.get("summary", ""),
                },
            },
            "props": props,
            "remarks": c.get("remediation", ""),
        })

    doc_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"grc-agent:{repo_name}:{commit}:{ts}"))
    res_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"grc-agent-result:{repo_name}:{commit}:{ts}"))
    return {
        "assessment-results": {
            "uuid": doc_uuid,
            "metadata": {
                "title": f"grc-agent Pre-Audit Assessment — {repo_name}",
                "last-modified": ts,
                "version": evidence.get("catalog_version", "0.1.0"),
                "oscal-version": "1.1.2",
                "remarks": "OSCAL-aligned technical pre-audit output; not a formal certification.",
            },
            "results": [
                {
                    "uuid": res_uuid,
                    "title": f"Repository scan ({commit[:12]})",
                    "description": f"Automated read-only scan of {scope.get('total_files_scanned', 0)} files.",
                    "start": ts,
                    "end": ts,
                    "props": [
                        {"name": "repo-path", "value": scope.get("repo_path", "")},
                        {"name": "git-commit", "value": commit},
                        {"name": "elapsed-ms", "value": str(evidence.get("elapsed_ms", 0))},
                    ],
                    "findings": findings,
                }
            ],
        }
    }


def build_sarif(
    evidence: dict[str, Any] | None = None,
    crosscheck: dict[str, Any] | None = None,
    version: str = "0.1.0",
) -> dict[str, Any]:
    """Export findings from evidence and/or crosscheck as SARIF 2.1.0 for GitHub Code Scanning."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _add_rule(rule_id: str, short_desc: str, full_desc: str) -> None:
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": short_desc},
                "fullDescription": {"text": full_desc or short_desc},
            }

    if evidence:
        for c in evidence.get("controls", []):
            status = c.get("status")
            if status not in {"FAIL", "PARTIAL"}:
                continue
            cid = str(c["control_id"])
            level = "error" if status == "FAIL" else "warning"
            _add_rule(cid, str(c.get("title", cid)), str(c.get("remediation", "")))
            item: dict[str, Any] = {
                "ruleId": cid,
                "level": level,
                "message": {"text": f"[{status}] {c.get('summary', '')}"},
            }
            cites = c.get("citations") or []
            if cites:
                ci = cites[0]
                item["locations"] = [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(ci["file"])},
                        "region": {"startLine": max(1, int(ci.get("line", 1)))},
                    }
                }]
                if ci.get("sha256"):
                    item["fingerprints"] = {"sha256/v1": str(ci["sha256"])}
            results.append(item)

    if crosscheck:
        for r in crosscheck.get("results", []):
            verdict = r.get("verdict")
            reportable = {"NEGATED_CONTRADICTION", "NEEDS_REVIEW", "UNDISCLOSED_RUNTIME", "NO_POLICY_DOC", "UNDISCLOSED_NON_RUNTIME"}
            if crosscheck.get("require_named"):
                reportable.add("DISCLOSED_BY_CATEGORY")  # blocking in this mode, so it must be visible
            if verdict not in reportable:
                continue
            rule_id = f"CROSSCHECK-{verdict}"
            level = "warning" if verdict == "UNDISCLOSED_NON_RUNTIME" else "error"
            _add_rule(
                rule_id,
                f"Policy/code disclosure check: {verdict}",
                "Flags possible disclosure gaps under SOC 2 CC9.2/CC2.3, ISO 27001 A.5.19-A.5.22, GDPR Art.13(1)(e), DPDP Sec.8/16.",
            )
            item = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{r.get('vendor')}: {r.get('note', '')}"},
            }
            cites = r.get("code_citations") or []
            if cites:
                ci = cites[0]
                item["locations"] = [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(ci["file"])},
                        "region": {"startLine": max(1, int(ci.get("line", 1)))},
                    }
                }]
                if ci.get("sha256"):
                    item["fingerprints"] = {"sha256/v1": str(ci["sha256"])}
            results.append(item)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "grc-agent",
                        "version": version,
                        "informationUri": "https://github.com/Sandeep332005/grc-agent",
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": results,
            }
        ],
    }
