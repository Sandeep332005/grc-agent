"""Claim-Lock: bind external policy/questionnaire promises to controls and file hashes."""

from __future__ import annotations

import datetime as dt
from typing import Any

STATUS_RANK = {"FAIL": 0, "UNKNOWN": 1, "PARTIAL": 2, "PASS": 3}


def init_claims(evidence: dict[str, Any], source: str = "snapshot") -> dict[str, Any]:
    """Generate a starter claims.json locking every currently PASS/PARTIAL control."""
    claims: list[dict[str, Any]] = []
    for c in evidence.get("controls", []):
        if c["status"] not in {"PASS", "PARTIAL"}:
            continue
        pinned = {ci["file"]: ci["sha256"] for ci in c.get("citations", []) if ci.get("file") and ci.get("sha256")}
        claims.append({
            "id": f"CLAIM-{c['control_id']}",
            "statement": f"{c['title']}: {c['summary']}",
            "source": source,
            "control_id": c["control_id"],
            "required_status": c["status"],
            "pinned_sha256": pinned,
        })
    return {
        "schema": "grc-agent.claims/v1",
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "repo_name": evidence.get("scope", {}).get("repo_name", ""),
        "baseline_commit": evidence.get("scope", {}).get("git", {}).get("commit", "non-git"),
        "claims": claims,
    }


def check_claims(claims_doc: dict[str, Any], evidence: dict[str, Any]) -> dict[str, Any]:
    """Verify live evidence still honors every locked claim (detects broken promises & drift)."""
    ev_by_id = {c["control_id"]: c for c in evidence.get("controls", [])}
    results: list[dict[str, Any]] = []
    counts = {
        "VERIFIED_CLAIM": 0,
        "EVIDENCE_DRIFT": 0,
        "BROKEN_CLAIM": 0,
        "UNKNOWN_CONTROL": 0,
    }

    for cl in claims_doc.get("claims", []):
        cl_id = str(cl.get("id", ""))
        cid = str(cl.get("control_id", ""))
        req = str(cl.get("required_status", "PASS")).upper()
        stmt = str(cl.get("statement", ""))
        pinned: dict[str, str] = cl.get("pinned_sha256") or {}

        ev_c = ev_by_id.get(cid)
        if ev_c is None:
            verdict = "UNKNOWN_CONTROL"
            reason = f"Control '{cid}' missing from current evidence."
            actual_status = "MISSING"
        else:
            actual_status = ev_c["status"]
            live_hashes = {ci["file"]: ci["sha256"] for ci in ev_c.get("citations", []) if ci.get("file") and ci.get("sha256")}
            if STATUS_RANK.get(actual_status, 0) < STATUS_RANK.get(req, 3):
                verdict = "BROKEN_CLAIM"
                reason = f"Status dropped from required `{req}` to `{actual_status}`."
            else:
                drifted = [
                    f for f, old_h in pinned.items()
                    if f not in live_hashes or live_hashes[f] != old_h
                ]
                if drifted:
                    verdict = "EVIDENCE_DRIFT"
                    reason = f"Status still `{actual_status}`, but pinned file hash changed/moved: {', '.join(drifted[:3])}."
                else:
                    verdict = "VERIFIED_CLAIM"
                    reason = f"Control remains `{actual_status}` with matching pinned evidence."

        counts[verdict] += 1
        results.append({
            "id": cl_id,
            "control_id": cid,
            "source": cl.get("source", ""),
            "statement": stmt,
            "required_status": req,
            "actual_status": actual_status,
            "verdict": verdict,
            "reason": reason,
        })

    return {
        "schema": "grc-agent.claims-report/v1",
        "repo_name": evidence.get("scope", {}).get("repo_name", ""),
        "git_commit": evidence.get("scope", {}).get("git", {}).get("commit", "non-git"),
        "summary": counts,
        "has_broken_claims": counts["BROKEN_CLAIM"] > 0,
        "has_drift": counts["EVIDENCE_DRIFT"] > 0,
        "results": results,
    }


def render_claims_markdown(report: dict[str, Any]) -> str:
    s = report.get("summary", {})
    lines = [
        f"# Claim-Lock Verification Report — {report.get('repo_name', 'repository')}",
        "",
        f"- **Commit:** `{report.get('git_commit', 'non-git')}`",
        f"- **Has broken claims:** `{report.get('has_broken_claims', False)}` · **Has drift:** `{report.get('has_drift', False)}`",
        f"- **Summary:** Verified `{s.get('VERIFIED_CLAIM', 0)}` · Drift `{s.get('EVIDENCE_DRIFT', 0)}` · "
        f"Broken `{s.get('BROKEN_CLAIM', 0)}` · Unknown `{s.get('UNKNOWN_CONTROL', 0)}`",
        "",
        "| Claim | Control | Required | Actual | Verdict | Reason |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in report.get("results", []):
        reason_cell = str(r["reason"]).replace("|", "\\|")
        lines.append(
            f"| `{r['id']}` | `{r['control_id']}` | `{r['required_status']}` | "
            f"`{r['actual_status']}` | `{r['verdict']}` | {reason_cell} |"
        )
    if not report.get("results"):
        lines.append("| — | — | — | — | — | No claims locked yet. |")
    lines.append("")
    return "\n".join(lines)
