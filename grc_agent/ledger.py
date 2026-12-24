"""Append-only, hash-chained compliance evidence ledger for observation windows."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any


def _canonical_sha256(obj: Any) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _parse_iso(ts: str) -> dt.datetime | None:
    try:
        parsed = dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except ValueError:
        return None


def _read_entries(ledger_path: Path) -> list[dict[str, Any]]:
    if not ledger_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for raw in ledger_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def append_ledger(evidence: dict[str, Any], ledger_path: Path) -> dict[str, Any]:
    """Append a tamper-evident hash-chained snapshot entry to `ledger_path` (JSONL)."""
    existing = _read_entries(ledger_path)
    if existing:
        prev_entry = existing[-1]
        seq = int(prev_entry["seq"]) + 1
        prev_hash = str(prev_entry["entry_sha256"])
    else:
        seq = 1
        prev_hash = "GENESIS"

    scope = evidence.get("scope", {})
    git = scope.get("git", {})
    body: dict[str, Any] = {
        "schema": "grc-agent.ledger-entry/v1",
        "seq": seq,
        "recorded_at": evidence.get("generated_at") or dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "repo_name": scope.get("repo_name", ""),
        "git_commit": git.get("commit", "non-git"),
        "git_branch": git.get("branch", "unknown"),
        "summary": evidence.get("summary", {}),
        "control_statuses": {c["control_id"]: c["status"] for c in evidence.get("controls", [])},
        "evidence_sha256": _canonical_sha256(evidence),
        "prev_entry_hash": prev_hash,
    }
    body["entry_sha256"] = _canonical_sha256(body)

    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with open(ledger_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(body, sort_keys=True) + "\n")
    return body


def verify_ledger(ledger_path: Path, window_days: int = 90) -> dict[str, Any]:
    """Verify hash-chain integrity and compute continuous pass-rate across `window_days`."""
    if not ledger_path.is_file():
        raise FileNotFoundError(f"Ledger file not found: {ledger_path}")

    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    prev_hash = "GENESIS"

    for line_no, raw in enumerate(ledger_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"line {line_no}: invalid JSON ({exc})")
            break

        expected_seq = len(entries) + 1
        if entry.get("seq") != expected_seq:
            errors.append(f"seq {entry.get('seq')}: expected {expected_seq}")
        if entry.get("prev_entry_hash") != prev_hash:
            errors.append(f"seq {entry.get('seq')}: broken prev_entry_hash chain")

        stored_hash = entry.get("entry_sha256", "")
        check_obj = {k: v for k, v in entry.items() if k != "entry_sha256"}
        recomputed = _canonical_sha256(check_obj)
        if stored_hash != recomputed:
            errors.append(f"seq {entry.get('seq')}: entry_sha256 mismatch (tampered)")

        prev_hash = stored_hash
        entries.append(entry)

    # Observation window stats anchored to latest entry timestamp (portable offline)
    parsed_times = [(_parse_iso(str(e.get("recorded_at", ""))), e) for e in entries]
    valid_times = [(t, e) for t, e in parsed_times if t is not None]
    if valid_times:
        latest_ts = max(t for t, _ in valid_times)
        cutoff = latest_ts - dt.timedelta(days=max(1, window_days))
        in_window = [e for t, e in valid_times if t >= cutoff]
        window_start = cutoff.isoformat(timespec="seconds")
        window_end = latest_ts.isoformat(timespec="seconds")
    else:
        in_window = entries
        window_start = ""
        window_end = ""

    control_stats: dict[str, dict[str, Any]] = {}
    if in_window:
        all_cids = sorted({cid for e in in_window for cid in e.get("control_statuses", {})})
        for cid in all_cids:
            statuses = [e.get("control_statuses", {}).get(cid, "UNKNOWN") for e in in_window]
            pass_cnt = sum(1 for s in statuses if s == "PASS")
            fail_cnt = sum(1 for s in statuses if s == "FAIL")
            control_stats[cid] = {
                "snapshots": len(statuses),
                "pass_count": pass_cnt,
                "fail_count": fail_cnt,
                "pass_rate": round(pass_cnt / len(statuses), 3),
                "latest_status": statuses[-1],
            }

    return {
        "schema": "grc-agent.ledger-verification/v1",
        "ledger_path": str(ledger_path),
        "valid": len(errors) == 0,
        "total_entries": len(entries),
        "window_days": window_days,
        "window_start": window_start,
        "window_end": window_end,
        "entries_in_window": len(in_window),
        "errors": errors,
        "control_stats": control_stats,
    }


def render_ledger_markdown(ver: dict[str, Any]) -> str:
    lines = [
        "# Compliance Ledger Verification",
        "",
        f"- **Ledger:** `{ver.get('ledger_path', '')}`",
        f"- **Chain valid:** `{ver.get('valid', False)}`",
        f"- **Total entries:** `{ver.get('total_entries', 0)}` (in `{ver.get('window_days', 90)}`-day window: `{ver.get('entries_in_window', 0)}`)",
        "",
    ]
    if ver.get("errors"):
        lines.extend(["## Integrity Errors", ""])
        for err in ver["errors"]:
            lines.append(f"- `{err}`")
        lines.append("")
    stats = ver.get("control_stats", {})
    if stats:
        lines.extend([
            "## Observation Window Continuity",
            "",
            "| Control | Snapshots | PASS | FAIL | Pass Rate | Latest |",
            "| :--- | ---: | ---: | ---: | ---: | :--- |",
        ])
        for cid, st in stats.items():
            lines.append(
                f"| `{cid}` | {st['snapshots']} | {st['pass_count']} | {st['fail_count']} | "
                f"{st['pass_rate'] * 100:.1f}% | `{st['latest_status']}` |"
            )
        lines.append("")
    return "\n".join(lines)
