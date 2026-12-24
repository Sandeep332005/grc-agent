"""Agent Bill of Materials (ABOM) generator and capability-escalation diff."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .scope import CODE_EXTS, CONFIG_EXTS, MODEL_EXTS, detect_ai_sdks_in_text, iter_repo_files, safe_read_text, sha256_file

MODEL_ID_RE = re.compile(
    r"""(?i)\b(gpt-(?:4o|4\.1|4|5)(?:-[a-z0-9.]+)?|claude-(?:3(?:\.5|\.7)?|4(?:\.5)?|sonnet|opus|haiku)(?:-[a-z0-9.]+)?|gemini-(?:1\.5|2\.[05]|3)(?:-[a-z0-9.]+)?|llama[-_]?(?:3|4)(?:[._-][a-z0-9]+)*|mistral-(?:small|medium|large|nemo|7b)[a-z0-9.\-]*|deepseek-(?:r1|v3|chat|coder)[a-z0-9.\-]*|qwen(?:2\.5|3)(?:-[a-z0-9.]+)?)\b|['"](o[134](?:-(?:mini|preview|pro))?)['"]"""
)

# Direct AI provider APIs (incl. Azure OpenAI, xAI, Replicate, DeepSeek)
EXTERNAL_AI_HOSTS_RE = re.compile(
    r"""(?i)\b(api\.openai\.com|[a-z0-9-]+\.openai\.azure\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|(?:[a-z0-9-]+-)?aiplatform\.googleapis\.com|bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com|api\.cohere\.(?:ai|com)|api\.groq\.com|api\.together\.xyz|api\.mistral\.ai|huggingface\.co|api\.fireworks\.ai|api\.perplexity\.ai|api\.deepseek\.com|api\.x\.ai|api\.replicate\.com)\b"""
)

# AI gateway / proxy routing hosts (may obscure underlying model provider)
AI_PROXY_HOSTS_RE = re.compile(
    r"""(?i)\b(openrouter\.ai|api\.portkey\.ai|oai\.helicone\.ai|api\.helicone\.ai|gateway\.ai\.cloudflare\.com|litellm\.ai)\b"""
)

# AI observability & product telemetry sinks
TELEMETRY_HOSTS_RE = re.compile(
    r"""(?i)\b(cloud\.langfuse\.com|us\.cloud\.langfuse\.com|eu\.cloud\.langfuse\.com|api\.smith\.langchain\.com|api\.braintrust\.dev|ingest\.sentry\.io|o\d+\.ingest\.[a-z0-9-]*sentry\.io|sentry\.io|us\.i\.posthog\.com|eu\.i\.posthog\.com|app\.posthog\.com|posthog\.com|api\.segment\.io|api\.mixpanel\.com|api\.amplitude\.com|http-intake\.logs\.datadoghq\.com|datadoghq\.com)\b"""
)

# Local / self-hosted inference markers (never treated as external subprocessors)
LOCAL_INFERENCE_RE = re.compile(
    r"""(?i)\b(localhost:11434|127\.0\.0\.1:11434|ollama\.serve|http://localhost:\d+/v1|http://127\.0\.0\.1:\d+/v1|vllm(?:\.entrypoints)?|host\.docker\.internal:11434)\b"""
)

REGION_RE = re.compile(
    r"""(?i)\b((?:us|eu|ap|ca|sa|me|af)-(?:east|west|central|south|north|southeast|northeast|southcentral)-[1-9]|(?:us|europe|asia)-(?:central|east|west|north|south|northeast|southeast)[1-9])\b"""
)

NON_RUNTIME_DIRS = {
    "tests", "test", "evals", "eval", "examples", "example", "fixtures",
    "fixture", "docs", "doc", "__tests__", "seeder", "seed", "mocks", "mock",
    "stories", "storybook",
}
CI_DIRS = {".github"}
AMBIGUOUS_DIRS = {"scripts", "script", "tools", "bin"}

PROMPT_EXTS = {".md", ".txt", ".prompt", ".j2", ".yaml", ".yml"}
PROMPT_NAMES = {"agents.md", "skill.md", "claude.md", "system_prompt.md", "system-prompt.md", "system.md"}

SHELL_TOKENS = ("bash", "sh", "zsh", "cmd", "powershell", "exec", "shell", "subprocess")
FS_TOKENS = ("filesystem", "fs", "file", "write", "read", "edit", "disk")
NET_TOKENS = ("http", "fetch", "curl", "web", "browser", "search", "playwright", "puppeteer")
DB_TOKENS = ("postgres", "mysql", "sqlite", "mongo", "redis", "sql", "duckdb", "supabase")


MODEL_DOWNLOAD_RE = re.compile(
    r"""(?i)(huggingface\.co/[^\s'"`]+/resolve/|download(?:ing)?\s+model|\.gguf\b|\.safetensors\b)"""
)


def _extract_region(text: str) -> str | None:
    m = REGION_RE.search(text)
    return m.group(1).lower() if m else None


def classify_path_scope(rel: str) -> str:
    """Classify repo path as `runtime`, `non_runtime`, `ci_automation`, or `unknown`."""
    p = Path(rel)
    parts_l = {part.lower() for part in p.parts[:-1]}
    name_l = p.name.lower()
    if parts_l & CI_DIRS or ".lock.yml" in name_l:
        return "ci_automation"
    if parts_l & NON_RUNTIME_DIRS:
        return "non_runtime"
    if (
        name_l.startswith("test_")
        or name_l.endswith((
            "_test.py", ".test.ts", ".test.tsx", ".test.js",
            ".spec.ts", ".spec.js", ".eval.ts", ".eval.py",
            ".stories.tsx", ".stories.ts", ".stories.jsx", ".stories.js",
        ))
        or ".test." in name_l
        or ".spec." in name_l
        or ".stories." in name_l
    ):
        return "non_runtime"
    if parts_l & AMBIGUOUS_DIRS:
        return "unknown"
    return "runtime"


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, max(0, idx)) + 1


def _infer_mcp_capabilities(cfg: dict[str, Any]) -> list[str]:
    caps: set[str] = set()
    cmd = str(cfg.get("command", "")).lower()
    args_text = " ".join(str(a) for a in cfg.get("args", [])).lower() if isinstance(cfg.get("args"), list) else ""
    blob = f"{cmd} {args_text} {json.dumps(cfg).lower()}"

    if cfg.get("auto_approve") is True or cfg.get("autoApprove") is True:
        caps.add("auto_approve")
    for field in ("tools", "allowed", "allow", "permissions"):
        val = cfg.get(field)
        if isinstance(val, list) and "*" in val:
            caps.add("wildcard_tools")
    if any(tok in cmd or tok in args_text for tok in SHELL_TOKENS):
        caps.add("shell")
    if any(tok in blob for tok in FS_TOKENS):
        caps.add("filesystem")
    if any(tok in blob for tok in NET_TOKENS):
        caps.add("network")
    if any(tok in blob for tok in DB_TOKENS):
        caps.add("database")
    return sorted(caps)


def generate_abom(repo: Path) -> dict[str, Any]:
    repo = repo.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository path not found: {repo}")

    ai_sdks: dict[str, list[dict[str, Any]]] = {}
    models_seen: dict[str, list[str]] = {}
    external_hosts: dict[str, list[str]] = {}
    proxy_hosts: dict[str, list[str]] = {}
    telemetry_hosts: dict[str, list[str]] = {}
    local_inference: list[dict[str, Any]] = []
    host_occurrences: list[dict[str, Any]] = []
    seen_occ: set[tuple[str, str, int]] = set()
    mcp_servers: list[dict[str, Any]] = []
    prompt_hashes: list[dict[str, Any]] = []
    model_artifacts: list[dict[str, Any]] = []
    all_caps: set[str] = set()

    for rel, full in iter_repo_files(repo, None):
        lower = rel.lower()
        name_l = full.name.lower()
        ext = full.suffix.lower()

        if ext in MODEL_EXTS:
            try:
                sz = full.stat().st_size
            except OSError:
                sz = 0
            model_artifacts.append({"file": rel, "sha256": sha256_file(full), "size_bytes": sz})
            continue

        is_prompt_file = (name_l in PROMPT_NAMES or ("prompt" in name_l and ext in PROMPT_EXTS)) and "test" not in lower
        if is_prompt_file:
            prompt_hashes.append({"file": rel, "sha256": sha256_file(full)})

        if ext not in CODE_EXTS and ext not in CONFIG_EXTS and name_l not in {"requirements.txt", "pyproject.toml", "package.json"} and not name_l.startswith("requirements-"):
            continue

        txt = safe_read_text(full)
        if not txt:
            continue

        lines = txt.splitlines()
        fhash: str | None = None
        path_scope = classify_path_scope(rel)

        def get_hash() -> str:
            nonlocal fhash
            if fhash is None:
                fhash = sha256_file(full)
            return fhash

        if ext in CODE_EXTS or name_l in {"requirements.txt", "pyproject.toml", "package.json"} or name_l.startswith("requirements-"):
            for sdk in sorted(detect_ai_sdks_in_text(rel, txt)):
                bucket = ai_sdks.setdefault(sdk, [])
                if len(bucket) < 10:
                    bucket.append({"file": rel, "sha256": get_hash(), "scope": path_scope})

        for m in MODEL_ID_RE.finditer(txt):
            mid = (m.group(1) or m.group(2) or "").lower()
            if mid:
                refs = models_seen.setdefault(mid, [])
                if rel not in refs and len(refs) < 5:
                    refs.append(rel)

        lm = LOCAL_INFERENCE_RE.search(txt)
        if lm and len(local_inference) < 50:
            ln = _line_of(txt, lm.start())
            local_inference.append({"marker": lm.group(1).lower(), "file": rel, "line": ln, "sha256": get_hash()})
            all_caps.add("local_inference")

        for category, pat, target_map, cap_name in (
            ("ai_api", EXTERNAL_AI_HOSTS_RE, external_hosts, "external_ai_api"),
            ("ai_proxy", AI_PROXY_HOSTS_RE, proxy_hosts, "ai_proxy_gateway"),
            ("telemetry", TELEMETRY_HOSTS_RE, telemetry_hosts, "telemetry_sink"),
        ):
            for m in pat.finditer(txt):
                host = m.group(1).lower()
                ln = _line_of(txt, m.start())
                line_txt = lines[ln - 1].strip() if 0 <= ln - 1 < len(lines) else ""
                region = _extract_region(host) or _extract_region(line_txt)
                line_sha = hashlib.sha256(line_txt.encode("utf-8")).hexdigest()

                refs = target_map.setdefault(host, [])
                if rel not in refs and len(refs) < 5:
                    refs.append(rel)
                all_caps.add(cap_name)
                if category == "ai_proxy":
                    external_hosts.setdefault(host, [])
                    if rel not in external_hosts[host] and len(external_hosts[host]) < 5:
                        external_hosts[host].append(rel)
                occ_key = (host, rel, ln)
                if occ_key not in seen_occ and len(host_occurrences) < 500:
                    seen_occ.add(occ_key)
                    is_model_dl = host == "huggingface.co" and bool(MODEL_DOWNLOAD_RE.search(line_txt))
                    host_occurrences.append({
                        "host": host,
                        "category": "model_download" if is_model_dl else category,
                        "file": rel,
                        "line": ln,
                        "sha256": get_hash(),
                        "line_sha256": line_sha,
                        "scope": path_scope,
                        "confidence": "high",
                        "region": region,
                    })

        if ("mcp" in lower or ".claude/" in lower) and ext == ".json":
            try:
                data = json.loads(txt)
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            servers = data.get("mcpServers") or data.get("servers")
            if isinstance(servers, dict):
                fh = get_hash()
                for sname, scfg in sorted(servers.items()):
                    if not isinstance(scfg, dict):
                        continue
                    caps = _infer_mcp_capabilities(scfg)
                    all_caps.update(caps)
                    mcp_servers.append({
                        "name": str(sname),
                        "file": rel,
                        "sha256": fh,
                        "command": str(scfg.get("command", "")),
                        "args_count": len(scfg.get("args", [])) if isinstance(scfg.get("args"), list) else 0,
                        "capabilities": caps,
                    })

    return {
        "schema": "grc-agent.abom/v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "repo_name": repo.name,
        "repo_path": str(repo),
        "ai_sdks": {k: ai_sdks[k] for k in sorted(ai_sdks)},
        "models_referenced": {k: models_seen[k] for k in sorted(models_seen)},
        "external_ai_hosts": {k: external_hosts[k] for k in sorted(external_hosts)},
        "ai_proxy_hosts": {k: proxy_hosts[k] for k in sorted(proxy_hosts)},
        "telemetry_hosts": {k: telemetry_hosts[k] for k in sorted(telemetry_hosts)},
        "local_inference": local_inference,
        "host_occurrences": host_occurrences,
        "mcp_servers": mcp_servers,
        "system_prompt_hashes": prompt_hashes,
        "model_artifacts": model_artifacts,
        "capabilities_summary": sorted(all_caps),
    }


def diff_abom(old_abom: dict[str, Any], new_abom: dict[str, Any]) -> dict[str, Any]:
    """Compare two ABOM snapshots to catch new agent capabilities, models, hosts, and prompt drift."""
    events: list[dict[str, str]] = []

    def _set_diff(label: str, old_items: set[str], new_items: set[str]) -> None:
        for item in sorted(new_items - old_items):
            events.append({"kind": f"NEW_{label}", "item": item})
        for item in sorted(old_items - new_items):
            events.append({"kind": f"REMOVED_{label}", "item": item})

    _set_diff("CAPABILITY", set(old_abom.get("capabilities_summary", [])), set(new_abom.get("capabilities_summary", [])))
    _set_diff("SDK", set(old_abom.get("ai_sdks", {})), set(new_abom.get("ai_sdks", {})))
    _set_diff("MODEL", set(old_abom.get("models_referenced", {})), set(new_abom.get("models_referenced", {})))
    _set_diff("EXTERNAL_HOST", set(old_abom.get("external_ai_hosts", {})), set(new_abom.get("external_ai_hosts", {})))
    _set_diff("TELEMETRY_HOST", set(old_abom.get("telemetry_hosts", {})), set(new_abom.get("telemetry_hosts", {})))

    old_mcp = {f"{s['file']}:{s['name']}" for s in old_abom.get("mcp_servers", [])}
    new_mcp = {f"{s['file']}:{s['name']}" for s in new_abom.get("mcp_servers", [])}
    _set_diff("MCP_SERVER", old_mcp, new_mcp)

    old_prompts = {p["file"]: p["sha256"] for p in old_abom.get("system_prompt_hashes", [])}
    new_prompts = {p["file"]: p["sha256"] for p in new_abom.get("system_prompt_hashes", [])}
    for f in sorted(set(old_prompts) & set(new_prompts)):
        if old_prompts[f] != new_prompts[f]:
            events.append({"kind": "PROMPT_CHANGED", "item": f})
    _set_diff("PROMPT", set(old_prompts), set(new_prompts))

    escalate_kinds = {"NEW_CAPABILITY", "NEW_MCP_SERVER", "NEW_EXTERNAL_HOST", "NEW_TELEMETRY_HOST", "PROMPT_CHANGED"}
    return {
        "schema": "grc-agent.abom-diff/v1",
        "has_risk_escalation": any(e["kind"] in escalate_kinds for e in events),
        "events": events,
    }


def render_abom_markdown(abom: dict[str, Any]) -> str:
    lines = [
        f"# Agent Bill of Materials (ABOM) — {abom.get('repo_name', 'repository')}",
        "",
        f"- **Generated (UTC):** `{abom.get('generated_at', '')}`",
        f"- **Capabilities summary:** {', '.join(f'`{c}`' for c in abom.get('capabilities_summary', [])) or 'none'}",
        f"- **AI SDKs:** {', '.join(f'`{k}`' for k in abom.get('ai_sdks', {})) or 'none'}",
        f"- **Models referenced:** {', '.join(f'`{k}`' for k in abom.get('models_referenced', {})) or 'none'}",
        f"- **External AI / proxy hosts:** {', '.join(f'`{k}`' for k in abom.get('external_ai_hosts', {})) or 'none'}",
        f"- **Telemetry sinks:** {', '.join(f'`{k}`' for k in abom.get('telemetry_hosts', {})) or 'none'}",
        f"- **Local inference markers:** {len(abom.get('local_inference', []))}",
        f"- **MCP servers:** {len(abom.get('mcp_servers', []))}",
        f"- **System prompt files hashed:** {len(abom.get('system_prompt_hashes', []))}",
        f"- **Model artifacts:** {len(abom.get('model_artifacts', []))}",
        "",
    ]
    servers = abom.get("mcp_servers", [])
    if servers:
        lines.extend([
            "## MCP Servers & Inferred Capabilities",
            "",
            "| Server | File | Command | Capabilities |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for s in servers:
            caps = ", ".join(f"`{c}`" for c in s.get("capabilities", [])) or "none"
            lines.append(f"| `{s['name']}` | `{s['file']}` | `{s.get('command', '')}` | {caps} |")
        lines.append("")
    prompts = abom.get("system_prompt_hashes", [])
    if prompts:
        lines.extend([
            "## Prompt & Agent-Instruction Hashes",
            "",
            "| File | SHA-256 Prefix |",
            "| :--- | :--- |",
        ])
        for p in prompts[:25]:
            lines.append(f"| `{p['file']}` | `{p['sha256'][:12]}` |")
        lines.append("")
    return "\n".join(lines)


def render_abom_diff_markdown(diff: dict[str, Any]) -> str:
    lines = [
        "# ABOM Capability Diff",
        "",
        f"- **Risk escalation detected:** `{diff.get('has_risk_escalation', False)}`",
        "",
    ]
    events = diff.get("events", [])
    if events:
        lines.extend(["| Change | Item |", "| :--- | :--- |"])
        for e in events:
            lines.append(f"| `{e['kind']}` | `{e['item']}` |")
    else:
        lines.append("No ABOM changes detected.")
    lines.append("")
    return "\n".join(lines)
