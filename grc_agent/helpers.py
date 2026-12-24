"""Human-accelerator GRC helpers: questionnaire drafter, risk register CSV, drift diff."""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any

from .collect import load_catalog
from .report import priority_score, priority_tier

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does",
    "for", "from", "have", "how", "in", "is", "it", "of", "on", "or",
    "our", "the", "this", "to", "use", "with", "you", "your",
}

TOKEN_RE = re.compile(r"[a-z0-9_.\-/]+")


def _tokens(text: str) -> set[str]:
    return {t for t in TOKEN_RE.findall(text.lower()) if len(t) > 1 and t not in STOPWORDS}


def _csv_safe(value: Any) -> str:
    s = str(value)
    if s and s[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + s
    return s


def draft_questionnaire_answers(
    questions: list[str],
    evidence: dict[str, Any],
    catalog: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Match buyer/vendor security questions to repo evidence conservatively.

    Safety rule: Never fabricate an unconditional "Yes". Unmatched, UNKNOWN, and
    ORG-01 questions always emit "Needs Human Verification".
    """
    cat = catalog or load_catalog()
    cat_by_id = {c["id"]: c for c in cat.get("controls", [])}
    ev_by_id = {c["control_id"]: c for c in evidence.get("controls", [])}

    items: list[dict[str, Any]] = []
    counts = {
        "SUPPORTED": 0,
        "PARTIAL": 0,
        "GAP": 0,
        "NEEDS_HUMAN_VERIFICATION": 0,
    }

    for idx, raw_q in enumerate(questions, start=1):
        q = raw_q.strip()
        if not q:
            continue
        q_lower = q.lower()
        q_toks = _tokens(q)

        scored: list[tuple[int, str]] = []
        for cid, ctrl in cat_by_id.items():
            score = 0
            for kw in ctrl.get("keywords", []):
                kw_l = kw.lower()
                if " " in kw_l or "." in kw_l or ":" in kw_l:
                    if kw_l in q_lower:
                        score += 4
                elif kw_l in q_toks or re.search(rf"\b{re.escape(kw_l)}\b", q_lower):
                    score += 3
            score += 2 * len(q_toks & _tokens(ctrl.get("title", "")))
            score += 1 * len(q_toks & _tokens(ctrl.get("intent", "")))
            score += 1 * len(q_toks & _tokens(ctrl.get("domain", "")))
            if score > 0:
                scored.append((score, cid))

        scored.sort(key=lambda pair: (-pair[0], pair[1]))
        best_score, best_id = scored[0] if scored else (0, "")

        # Require a meaningful match (at least 3 points = keyword hit or strong title overlap)
        if not best_id or best_score < 3 or best_id not in ev_by_id:
            counts["NEEDS_HUMAN_VERIFICATION"] += 1
            items.append({
                "index": idx,
                "question": q,
                "matched_control": best_id if best_score >= 3 else None,
                "match_score": best_score,
                "repo_status": "UNKNOWN",
                "draft_label": "Needs Human Verification",
                "answer": "Needs Human Verification — no directly verified repository control matched this question.",
                "citations": [],
            })
            continue

        ev_c = ev_by_id[best_id]
        status = ev_c["status"]
        cites = ev_c.get("citations", [])
        cite_str = ", ".join(
            f"{c['file']}:{c['line']} (sha256:{str(c.get('sha256', ''))[:12]})"
            for c in cites[:2]
        )

        if best_id == "ORG-01" or status == "UNKNOWN":
            counts["NEEDS_HUMAN_VERIFICATION"] += 1
            label = "Needs Human Verification"
            ans = (
                f"Needs Human Verification — `{best_id}` ({ev_c['title']}) cannot be confirmed from "
                f"repository files alone. {ev_c.get('summary', '')}"
            )
        elif status == "FAIL":
            counts["GAP"] += 1
            label = "Gap Identified — Not Yet Met"
            ev_ref = f" Evidence: {cite_str}." if cite_str else ""
            ans = (
                f"No / Gap identified — `{best_id}` ({ev_c['title']}): {ev_c.get('summary', '')}{ev_ref} "
                f"Planned remediation: {ev_c.get('remediation', '')}"
            )
        elif status == "PARTIAL":
            counts["PARTIAL"] += 1
            label = "Partially Implemented — Human Confirmation Required"
            ev_ref = f" Evidence: {cite_str}." if cite_str else ""
            ans = (
                f"Partially implemented (confirm operationally before signing) — `{best_id}` "
                f"({ev_c['title']}): {ev_c.get('summary', '')}{ev_ref}"
            )
        else:  # PASS
            counts["SUPPORTED"] += 1
            label = "Supported by Repository Evidence"
            ev_ref = f" Evidence: {cite_str}." if cite_str else ""
            ans = (
                f"Supported by current repository snapshot (`{best_id}` — {ev_c['title']}): "
                f"{ev_c.get('summary', '')}{ev_ref} Scope note: verify runtime/org enforcement separately."
            )

        items.append({
            "index": idx,
            "question": q,
            "matched_control": best_id,
            "match_score": best_score,
            "repo_status": status,
            "draft_label": label,
            "answer": ans,
            "citations": cites[:3],
        })

    return {
        "schema": "grc-agent.questionnaire-draft/v1",
        "repo_name": evidence.get("scope", {}).get("repo_name", ""),
        "git_commit": evidence.get("scope", {}).get("git", {}).get("commit", "non-git"),
        "summary": counts,
        "items": items,
    }


def render_questionnaire_markdown(draft: dict[str, Any]) -> str:
    s = draft.get("summary", {})
    lines = [
        f"# Security Questionnaire Draft — {draft.get('repo_name', 'repository')}",
        "",
        "> **Human review required:** Conservative draft grounded only in repository snapshot "
        f"`{draft.get('git_commit', 'non-git')}`. Never send external questionnaires without human sign-off.",
        "",
        f"- **Supported:** {s.get('SUPPORTED', 0)} · **Partial:** {s.get('PARTIAL', 0)} · "
        f"**Gap:** {s.get('GAP', 0)} · **Needs Human Verification:** {s.get('NEEDS_HUMAN_VERIFICATION', 0)}",
        "",
        "| # | Question | Control | Status | Draft Response |",
        "| ---: | :--- | :--- | :--- | :--- |",
    ]
    for item in draft.get("items", []):
        q = str(item["question"]).replace("|", "\\|").replace("\n", " ")
        ans = str(item["answer"]).replace("|", "\\|").replace("\n", " ")
        ctrl = f"`{item['matched_control']}`" if item.get("matched_control") else "—"
        lines.append(f"| {item['index']} | {q} | {ctrl} | {item['draft_label']} | {ans} |")
    lines.append("")
    return "\n".join(lines)


def export_risk_register_csv(evidence: dict[str, Any], out_csv: Path | None = None) -> str:
    """Export controls as a spreadsheet/Jira-ready risk register CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "Control ID",
        "Domain",
        "Risk Title",
        "Status",
        "Likelihood",
        "Impact",
        "Inherent Score",
        "Priority Score",
        "Priority Tier",
        "Effort",
        "Framework Refs",
        "Owner",
        "Evidence SHA256",
        "Remediation",
    ])
    for c in evidence.get("controls", []):
        lh = int(c.get("likelihood", 3))
        imp = int(c.get("impact", 3))
        eff = int(c.get("effort", 2))
        inherent = lh * imp
        ps = priority_score(c)
        fw = "; ".join(f"{k}:{v}" for k, v in c.get("mappings", {}).items())
        cites = c.get("citations", [])
        sha_summary = "; ".join(
            f"{ci['file']}:{ci['line']}@{str(ci.get('sha256', ''))[:12]}"
            for ci in cites[:3]
        )
        owner = "GRC / Human Owner" if c["control_id"] == "ORG-01" else "Engineering"
        writer.writerow([
            _csv_safe(c["control_id"]),
            _csv_safe(c.get("domain", "")),
            _csv_safe(c.get("title", "")),
            _csv_safe(c.get("status", "")),
            lh,
            imp,
            inherent,
            ps,
            priority_tier(ps),
            eff,
            _csv_safe(fw),
            _csv_safe(owner),
            _csv_safe(sha_summary),
            _csv_safe(c.get("remediation", "")),
        ])
    content = buf.getvalue()
    if out_csv is not None:
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        out_csv.write_text(content, encoding="utf-8")
    return content


def _cite_fingerprint(ctrl: dict[str, Any]) -> set[tuple[str, str]]:
    return {(str(c.get("file", "")), str(c.get("sha256", ""))) for c in ctrl.get("citations", [])}


def diff_evidence(old_ev: dict[str, Any], new_ev: dict[str, Any]) -> dict[str, Any]:
    """Compare two evidence snapshots to detect compliance regressions and evidence drift."""
    old_map = {c["control_id"]: c for c in old_ev.get("controls", [])}
    new_map = {c["control_id"]: c for c in new_ev.get("controls", [])}
    all_ids = sorted(set(old_map) | set(new_map))

    entries: list[dict[str, Any]] = []
    counts = {
        "REGRESSED": 0,
        "NEW_GAP_DETECTED": 0,
        "IMPROVED": 0,
        "HASH_CHANGED": 0,
        "NEW_CONTROL": 0,
        "REMOVED_CONTROL": 0,
        "UNCHANGED": 0,
    }

    for cid in all_ids:
        o = old_map.get(cid)
        n = new_map.get(cid)
        if o is None and n is not None:
            change = "NEW_CONTROL"
            entries.append({"control_id": cid, "title": n.get("title", ""), "old_status": None, "new_status": n["status"], "change": change})
        elif n is None and o is not None:
            change = "REMOVED_CONTROL"
            entries.append({"control_id": cid, "title": o.get("title", ""), "old_status": o["status"], "new_status": None, "change": change})
        else:
            assert o is not None and n is not None
            os_, ns_ = o["status"], n["status"]
            if os_ == "PASS" and ns_ != "PASS":
                change = "REGRESSED"
            elif os_ == "PARTIAL" and ns_ == "FAIL":
                change = "REGRESSED"
            elif os_ == "UNKNOWN" and ns_ == "FAIL":
                change = "NEW_GAP_DETECTED"
            elif (os_ == "FAIL" and ns_ in {"PARTIAL", "PASS"}) or (os_ == "PARTIAL" and ns_ == "PASS") or (os_ == "UNKNOWN" and ns_ == "PASS"):
                change = "IMPROVED"
            elif os_ == ns_ and _cite_fingerprint(o) != _cite_fingerprint(n):
                change = "HASH_CHANGED"
            elif os_ == ns_:
                change = "UNCHANGED"
            else:
                change = "UNCHANGED"
            entries.append({
                "control_id": cid,
                "title": n.get("title", o.get("title", "")),
                "old_status": os_,
                "new_status": ns_,
                "change": change,
            })
        counts[change] += 1

    return {
        "schema": "grc-agent.diff/v1",
        "old_commit": old_ev.get("scope", {}).get("git", {}).get("commit", "unknown"),
        "new_commit": new_ev.get("scope", {}).get("git", {}).get("commit", "unknown"),
        "summary": counts,
        "has_regression": (counts["REGRESSED"] + counts["NEW_GAP_DETECTED"]) > 0,
        "changes": entries,
    }


def render_diff_markdown(diff: dict[str, Any]) -> str:
    s = diff.get("summary", {})
    lines = [
        "# Evidence Drift & Regression Diff",
        "",
        f"- **Baseline:** `{diff.get('old_commit', 'unknown')}` -> **Current:** `{diff.get('new_commit', 'unknown')}`",
        f"- **Has regression:** `{diff.get('has_regression', False)}`",
        f"- **Summary:** Regressed `{s.get('REGRESSED', 0)}` · New gaps `{s.get('NEW_GAP_DETECTED', 0)}` · "
        f"Improved `{s.get('IMPROVED', 0)}` · Hash changed `{s.get('HASH_CHANGED', 0)}` · "
        f"Unchanged `{s.get('UNCHANGED', 0)}`",
        "",
    ]
    non_static = [e for e in diff.get("changes", []) if e["change"] != "UNCHANGED"]
    if non_static:
        lines.extend([
            "| Control | Title | Old | New | Change |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for e in non_static:
            lines.append(
                f"| `{e['control_id']}` | {e['title']} | `{e['old_status'] or '—'}` | "
                f"`{e['new_status'] or '—'}` | `{e['change']}` |"
            )
    else:
        lines.append("No status or evidence-hash changes detected.")
    lines.append("")
    return "\n".join(lines)
