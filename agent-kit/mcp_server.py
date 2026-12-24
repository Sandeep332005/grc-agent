#!/usr/bin/env python3
"""Zero-dependency stdio JSON-RPC 2.0 MCP server exposing read-only grc-agent tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

# Allow running directly as `python3 agent-kit/mcp_server.py` from any cwd
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from grc_agent import __version__
from grc_agent.abom import generate_abom
from grc_agent.claims import check_claims
from grc_agent.collect import collect_evidence, load_catalog
from grc_agent.crosscheck import run_crosscheck
from grc_agent.helpers import diff_evidence
from grc_agent.validate import validate_findings

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "list_controls",
        "description": "List all controls in the grc-agent pre-audit catalog with domain and framework mappings.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "run_audit",
        "description": "Run a read-only, deterministic Step 0 GRC pre-audit scan on a local repository path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string", "description": "Path to local repository directory."},
                "changed_only": {"type": "boolean", "default": False},
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_abom",
        "description": "Generate an Agent Bill of Materials (AI SDKs, models, MCP servers, inferred capabilities, prompt hashes).",
        "inputSchema": {
            "type": "object",
            "properties": {"repo_path": {"type": "string"}},
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "validate_findings",
        "description": "Verify candidate AI findings against live SHA-256 digests, line bounds, and excerpts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "evidence": {"type": "object"},
                "findings": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["repo_path", "evidence", "findings"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_claims",
        "description": "Verify locked policy/questionnaire claims against current evidence JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "claims": {"type": "object"},
                "evidence": {"type": "object"},
            },
            "required": ["claims", "evidence"],
            "additionalProperties": False,
        },
    },
    {
        "name": "diff_evidence",
        "description": "Compare two evidence JSON snapshots to detect compliance regressions and hash drift.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_evidence": {"type": "object"},
                "new_evidence": {"type": "object"},
            },
            "required": ["old_evidence", "new_evidence"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_crosscheck",
        "description": "Cross-check external AI/proxy/telemetry hosts and prose claims against repo or external privacy docs with negation & waiver guards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {"type": "string"},
                "project_type": {"type": "string", "enum": ["saas", "library", "self_hosted"]},
                "first_party_vendors": {"type": "array", "items": {"type": "string"}},
                "byok_providers": {"type": "array", "items": {"type": "string"}},
                "policy_files": {"type": "array", "items": {"type": "string"}},
                "waivers_path": {"type": "string"},
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
]


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "list_controls":
        cat = load_catalog()
        return {
            "catalog_version": cat["catalog_version"],
            "controls": [
                {"id": c["id"], "domain": c["domain"], "title": c["title"], "mappings": c["mappings"]}
                for c in cat["controls"]
            ],
        }
    if name == "run_audit":
        return collect_evidence(Path(args["repo_path"]), changed_only=bool(args.get("changed_only", False)))
    if name == "generate_abom":
        return generate_abom(Path(args["repo_path"]))
    if name == "validate_findings":
        return validate_findings(Path(args["repo_path"]), args["evidence"], args["findings"])
    if name == "check_claims":
        return check_claims(args["claims"], args["evidence"])
    if name == "diff_evidence":
        return diff_evidence(args["old_evidence"], args["new_evidence"])
    if name == "run_crosscheck":
        ev = collect_evidence(Path(args["repo_path"]))
        extras = [Path(p) for p in args.get("policy_files", [])]
        wp = Path(args["waivers_path"]) if args.get("waivers_path") else None
        return run_crosscheck(
            Path(args["repo_path"]),
            evidence=ev,
            extra_policies=extras,
            waivers_path=wp,
            project_type=args.get("project_type"),
            first_party_vendors=args.get("first_party_vendors"),
            byok_providers=args.get("byok_providers"),
        )
    raise ValueError(f"Unknown tool: {name}")


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    msg_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if msg_id is None:
        return None

    try:
        if method == "initialize":
            result: Any = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "grc-agent-mcp", "version": __version__},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = str(params.get("name", ""))
            tool_args = params.get("arguments") or {}
            payload = _call_tool(name, tool_args)
            result = {
                "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                "isError": False,
            }
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    except Exception as exc:  # noqa: BLE001
        if method == "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32603, "message": str(exc)}}


def main() -> int:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
