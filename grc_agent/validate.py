"""Anti-hallucination verification gate for AI-generated GRC findings.

Rule: No `PASS` or `FAIL` claim survives unless it references a real file inside the
target repository, a valid in-range integer `line` (1 <= line <= num_lines), the live
SHA-256 digest matches, AND (for verbatim excerpts) the excerpt actually appears on
that line. Unverified claims are downgraded to `UNKNOWN`.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .scope import sha256_file

VALID_STATUSES = {"PASS", "FAIL", "PARTIAL", "UNKNOWN"}


def _safe_resolve_under(repo: Path, rel: str) -> Path | None:
    if not rel or rel.startswith("/") or ".." in Path(rel).parts:
        return None
    full = (repo / rel).resolve()
    try:
        full.relative_to(repo.resolve())
    except ValueError:
        return None
    return full if full.is_file() else None


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def validate_findings(
    repo: Path,
    evidence: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    repo = repo.resolve()
    valid_controls = {c["control_id"]: c for c in evidence.get("controls", [])}
    verified_output: list[dict[str, Any]] = []
    downgraded = 0
    rejected_unknown_ids = 0

    for raw_item in findings:
        item = raw_item if isinstance(raw_item, dict) else {}
        cid = str(item.get("control_id", "")).strip()
        claimed = str(item.get("status", "UNKNOWN")).upper().strip()
        if claimed not in VALID_STATUSES:
            claimed = "UNKNOWN"
        rationale = str(item.get("rationale", "")).strip()
        citations = item.get("citations") or []
        if not isinstance(citations, list):
            citations = [citations]

        if cid not in valid_controls:
            rejected_unknown_ids += 1
            verified_output.append({
                "control_id": cid or "<missing>",
                "claimed_status": claimed,
                "verified_status": "UNKNOWN",
                "verdict": "REJECTED_UNKNOWN_CONTROL",
                "reason": f"Control ID '{cid}' does not exist in evidence catalog.",
                "citations": [],
                "rationale": rationale,
            })
            continue

        # ORG-01 (and similar human-only controls) can never be auto-passed from repo files alone
        if cid == "ORG-01" and claimed == "PASS":
            downgraded += 1
            verified_output.append({
                "control_id": cid,
                "claimed_status": claimed,
                "verified_status": "UNKNOWN",
                "verdict": "DOWNGRADED_HUMAN_ONLY",
                "reason": "Off-repo organizational controls cannot be marked PASS from git evidence alone.",
                "citations": [],
                "rationale": rationale,
            })
            continue

        if claimed in {"PASS", "FAIL"}:
            good_cites = []
            errors = []
            for c in citations:
                if not isinstance(c, dict):
                    errors.append("malformed_citation")
                    continue
                rel = str(c.get("file", ""))
                claimed_hash = str(c.get("sha256", "")).strip().lower()
                line = c.get("line")
                excerpt = str(c.get("excerpt", "")).strip()
                excerpt_kind = str(c.get("excerpt_kind", "verbatim")).lower()
                full = _safe_resolve_under(repo, rel)
                if full is None:
                    errors.append(f"missing_or_unsafe_path:{rel}")
                    continue
                if not isinstance(line, int) or isinstance(line, bool) or line < 1:
                    errors.append(f"invalid_line:{rel}:{line}")
                    continue
                live_hash = sha256_file(full)
                if not claimed_hash or live_hash != claimed_hash:
                    errors.append(f"sha256_mismatch:{rel}")
                    continue
                raw_lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
                total_lines = max(1, len(raw_lines))
                if line > total_lines:
                    errors.append(f"line_out_of_range:{rel}:{line}>{total_lines}")
                    continue
                if excerpt and excerpt_kind != "summary" and not excerpt.startswith("[REDACTED]"):
                    target_line = raw_lines[line - 1] if raw_lines else ""
                    if _norm_ws(excerpt) not in _norm_ws(target_line):
                        errors.append(f"excerpt_mismatch:{rel}:{line}")
                        continue
                good_cites.append({
                    "file": rel,
                    "line": line,
                    "sha256": live_hash,
                    "excerpt": excerpt[:180],
                })

            if not good_cites:
                downgraded += 1
                verified_output.append({
                    "control_id": cid,
                    "claimed_status": claimed,
                    "verified_status": "UNKNOWN",
                    "verdict": "DOWNGRADED_UNVERIFIED_EVIDENCE",
                    "reason": f"No valid SHA-256-verified file:line citation supplied ({'; '.join(errors) or 'empty citations'}).",
                    "citations": [],
                    "rationale": rationale,
                })
                continue

            verified_output.append({
                "control_id": cid,
                "claimed_status": claimed,
                "verified_status": claimed,
                "verdict": "VERIFIED",
                "reason": f"{len(good_cites)} citation(s) matched live file SHA-256, line bounds, and excerpt."
                + (f" Dropped {len(errors)} unverified: {'; '.join(errors)}." if errors else ""),
                "citations": good_cites,
                "rationale": rationale,
            })
        else:
            verified_output.append({
                "control_id": cid,
                "claimed_status": claimed,
                "verified_status": claimed,
                "verdict": "ACCEPTED_AS_NON_FINAL",
                "reason": "PARTIAL/UNKNOWN claims do not assert final PASS/FAIL.",
                "citations": citations,
                "rationale": rationale,
            })

    return {
        "schema": "grc-agent.validated-findings/v1",
        "total_reviewed": len(findings),
        "downgraded_to_unknown": downgraded,
        "rejected_unknown_controls": rejected_unknown_ids,
        "findings": verified_output,
    }
