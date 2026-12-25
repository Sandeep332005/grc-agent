"""Agent Bill of Materials (ABOM) generator and capability-escalation diff."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .scope import (
    CODE_EXTS,
    CONFIG_EXTS,
    MODEL_EXTS,
    detect_ai_sdks_in_text,
    format_excluded_dirs,
    is_docker_like_file,
    is_env_like_file,
    iter_repo_files,
    safe_read_text,
    sha256_file,
)

MODEL_ID_RE = re.compile(
    r"""(?i)\b(gpt-(?:4o|4\.1|4|5)(?:-[a-z0-9.]+)?|claude-(?:3(?:\.5|\.7)?|4(?:\.5)?|sonnet|opus|haiku)(?:-[a-z0-9.]+)?|gemini-(?:1\.5|2\.[05]|3)(?:-[a-z0-9.]+)?|llama[-_]?(?:3|4)(?:[._-][a-z0-9]+)*|mistral-(?:small|medium|large|nemo|7b)[a-z0-9.\-]*|deepseek-(?:r1|v3|chat|coder)[a-z0-9.\-]*|qwen(?:2\.5|3)(?:-[a-z0-9.]+)?)\b|['"](o[134](?:-(?:mini|preview|pro))?)['"]"""
)

# Unambiguous O(N) hostname extractor (supports single trailing FQDN dot e.g. api.openai.com.; never backtracks)
HOSTNAME_RE = re.compile(
    r"""(?i)(?<![a-z0-9.-])([a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+(?:\.)?)(?![a-z0-9.-])"""
)
VERTEX_HOST_RE = re.compile(r"^(?:[a-z0-9-]+-)?aiplatform(?:\.[a-z0-9-]+){0,2}\.googleapis\.com$")
BEDROCK_HOST_RE = re.compile(r"^bedrock-runtime\.[a-z0-9-]+\.amazonaws\.com$")
SENTRY_HOST_RE = re.compile(r"^(?:o\d+\.)?ingest\.(?:[a-z0-9-]+\.)*sentry\.io$")
ALPHA_TLD_RE = re.compile(r"^[a-z]{2,}$")
TEMPLATE_VAR_RE = re.compile(r"\$\{[A-Za-z0-9_.:-]{1,64}\}")

# Direct AI provider APIs, gateways/proxies, and observability/telemetry sinks (single source of truth)
EXACT_VENDOR_HOSTS: dict[str, tuple[str, str]] = {
    "api.openai.com": ("openai", "ai_api"),
    "models.inference.ai.azure.com": ("azure_ai_inference", "ai_api"),
    "api.anthropic.com": ("anthropic", "ai_api"),
    "generativelanguage.googleapis.com": ("google_ai", "ai_api"),
    "aiplatform.googleapis.com": ("google_ai", "ai_api"),
    "vertexai.googleapis.com": ("google_ai", "ai_api"),
    "api.cohere.ai": ("cohere", "ai_api"),
    "api.cohere.com": ("cohere", "ai_api"),
    "api.groq.com": ("groq", "ai_api"),
    "api.together.xyz": ("together", "ai_api"),
    "api.mistral.ai": ("mistral", "ai_api"),
    "huggingface.co": ("huggingface", "ai_api"),
    "api.fireworks.ai": ("fireworks", "ai_api"),
    "api.perplexity.ai": ("perplexity", "ai_api"),
    "api.deepseek.com": ("deepseek", "ai_api"),
    "api.x.ai": ("xai", "ai_api"),
    "api.replicate.com": ("replicate", "ai_api"),
    "api.deepgram.com": ("deepgram", "ai_api"),
    "api.elevenlabs.io": ("elevenlabs", "ai_api"),
    "api.assemblyai.com": ("assemblyai", "ai_api"),
    "api.voyageai.com": ("voyage", "ai_api"),
    "api.cerebras.ai": ("cerebras", "ai_api"),
    "integrate.api.nvidia.com": ("nvidia", "ai_api"),
    "build.nvidia.com": ("nvidia", "ai_api"),
    "openrouter.ai": ("openrouter", "ai_proxy"),
    "api.portkey.ai": ("portkey", "ai_proxy"),
    "oai.helicone.ai": ("helicone", "ai_proxy"),
    "api.helicone.ai": ("helicone", "ai_proxy"),
    "gateway.ai.cloudflare.com": ("cloudflare_ai_gw", "ai_proxy"),
    "litellm.ai": ("litellm", "ai_proxy"),
    "ai-gateway.vercel.sh": ("vercel_ai_gw", "ai_proxy"),
    "cloud.langfuse.com": ("langfuse", "telemetry"),
    "us.cloud.langfuse.com": ("langfuse", "telemetry"),
    "eu.cloud.langfuse.com": ("langfuse", "telemetry"),
    "api.smith.langchain.com": ("langsmith", "telemetry"),
    "api.braintrust.dev": ("braintrust", "telemetry"),
    "sentry.io": ("sentry", "telemetry"),
    "ingest.sentry.io": ("sentry", "telemetry"),
    "posthog.com": ("posthog", "telemetry"),
    "app.posthog.com": ("posthog", "telemetry"),
    "us.i.posthog.com": ("posthog", "telemetry"),
    "eu.i.posthog.com": ("posthog", "telemetry"),
    "api.segment.io": ("segment", "telemetry"),
    "mixpanel.com": ("mixpanel", "telemetry"),
    "api.mixpanel.com": ("mixpanel", "telemetry"),
    "api.amplitude.com": ("amplitude", "telemetry"),
    "datadoghq.com": ("datadog", "telemetry"),
    "http-intake.logs.datadoghq.com": ("datadog", "telemetry"),
}

_CAT_TO_META = {
    "ai_api": "external_ai_api",
    "ai_proxy": "ai_proxy_gateway",
    "telemetry": "telemetry_sink",
}


def _normalize_host_token(host: str) -> str:
    """Lowercase host and strip at most one valid DNS root trailing dot."""
    h = host.strip().lower()
    if len(h) >= 2 and h.endswith(".") and not h.endswith(".."):
        return h[:-1]
    return h


def _is_valid_hostname(h: str) -> bool:
    if not h or len(h) > 253 or h.endswith((".", "-")) or "-." in h or ".." in h:
        return False
    return all(1 <= len(lbl) <= 63 and not lbl.endswith("-") for lbl in h.split("."))


def classify_host(host: str) -> tuple[str, str] | None:
    """Return `(vendor_id, category)` for a known AI/proxy/telemetry host, else `None`."""
    h = _normalize_host_token(host)
    if not _is_valid_hostname(h) or h.startswith(("docs.", "developer.", "developers.", "schemas.")):
        return None
    direct = EXACT_VENDOR_HOSTS.get(h)
    if direct is not None:
        return direct
    if h.endswith(".api.openai.com") and len(h) > len(".api.openai.com"):
        return ("openai", "ai_api")
    if h.endswith(".openai.azure.com") and len(h) > len(".openai.azure.com"):
        return ("azure_openai", "ai_api")
    if h.endswith(".services.ai.azure.com") and len(h) > len(".services.ai.azure.com"):
        return ("azure_ai_inference", "ai_api")
    if VERTEX_HOST_RE.fullmatch(h):
        return ("google_ai", "ai_api")
    if BEDROCK_HOST_RE.fullmatch(h):
        return ("aws_bedrock", "ai_api")
    if SENTRY_HOST_RE.fullmatch(h):
        return ("sentry", "telemetry")
    if h.endswith(".posthog.com"):
        return ("posthog", "telemetry")
    if h.endswith(".mixpanel.com"):
        return ("mixpanel", "telemetry")
    if h.endswith(".datadoghq.com"):
        return ("datadog", "telemetry")
    if h.endswith(".cloud.langfuse.com"):
        return ("langfuse", "telemetry")
    return None


# Local / self-hosted inference markers (never treated as external subprocessors)
LOCAL_INFERENCE_RE = re.compile(
    r"""(?i)\b(localhost:11434|127\.0\.0\.1:11434|ollama\.serve|http://localhost:\d+/v1|http://127\.0\.0\.1:\d+/v1|vllm(?:\.entrypoints)?|host\.docker\.internal:11434)\b"""
)
IGNORED_GENERIC_HOSTS = {
    "github.com", "raw.githubusercontent.com", "gist.github.com", "npmjs.org", "registry.npmjs.org",
    "pypi.org", "files.pythonhosted.org", "docs.python.org", "json-schema.org", "json.schemastore.org",
    "w3.org", "www.w3.org", "example.com", "www.example.com", "example.org", "localhost",
    "127.0.0.1", "img.shields.io", "shields.io", "badgen.net", "opensource.org", "mit-license.org",
    "apache.org", "www.apache.org", "creativecommons.org", "developers.google.com",
    "docs.aws.amazon.com", "code.visualstudio.com", "commons.wikimedia.org", "wikipedia.org",
    "en.wikipedia.org", "schemas.microsoft.com",
}
IGNORED_HOST_TLDS = (".example", ".invalid", ".local", ".localhost", ".test")

REGION_RE = re.compile(
    r"""(?i)\b((?:us|eu|ap|ca|sa|me|af)-(?:east|west|central|south|north|southeast|northeast|southcentral)-[1-9]|(?:us|europe|asia)-(?:central|east|west|north|south|northeast|southeast)[1-9])\b"""
)

# Narrow non-runtime detection (avoids misclassifying `src/docs/api.ts`, `src/tools/llm.py`, `app/seed/x.ts` as non-runtime).
TOP_NON_RUNTIME_DIRS = {"tests", "test", "evals", "eval", "examples", "example", "fixtures", "fixture", "docs", "doc", "__tests__", "stories", "storybook"}
ANY_DEPTH_TEST_DIRS = {"__tests__", "fixtures", "test", "tests", "mocks", "mock"}
CI_DIRS = {".github"}
AMBIGUOUS_DIRS = {"scripts", "script", "bin"}

PROMPT_EXTS = {".md", ".txt", ".prompt", ".j2", ".yaml", ".yml"}
PROMPT_NAMES = {"agents.md", "skill.md", "claude.md", "system_prompt.md", "system-prompt.md", "system.md"}

SHELL_RE = re.compile(r"\b(bash|sh|zsh|cmd|powershell|exec|shell|subprocess)\b", re.I)
FS_RE = re.compile(r"\b(filesystem|fs|file_read|file_write|write_file|read_file|edit_file)\b", re.I)
NET_RE = re.compile(r"\b(http|https|fetch|curl|wget|browser|playwright|puppeteer|web_search)\b", re.I)
DB_RE = re.compile(r"\b(postgres|postgresql|mysql|sqlite|mongodb|redis|sql|duckdb|supabase)\b", re.I)

# Strictly Hugging Face weight artifact download URLs (never prose/comments like "# download model")
MODEL_DOWNLOAD_RE = re.compile(r"""(?i)https?://huggingface\.co/[^\s'"`]+/resolve/""")


def _extract_region(text: str) -> str | None:
    m = REGION_RE.search(text)
    return m.group(1).lower() if m else None


def classify_path_scope(rel: str) -> str:
    """Classify repo path cleanly: `runtime`, `non_runtime`, `ci_automation`, or `unknown`."""
    p = Path(rel)
    parts_l = [part.lower() for part in p.parts[:-1]]
    name_l = p.name.lower()

    if CI_DIRS & set(parts_l) or ".lock.yml" in name_l:
        return "ci_automation"
    if parts_l and parts_l[0] in TOP_NON_RUNTIME_DIRS:
        return "non_runtime"
    if set(parts_l) & ANY_DEPTH_TEST_DIRS:
        return "non_runtime"
    if (
        name_l.startswith("test_")
        or name_l in {"tests.rs", "tests.py", "tests.ts", "tests.js", "test.rs", "test.py"}
        or name_l.endswith((
            "_test.py", "_test.rs", ".test.ts", ".test.tsx", ".test.js",
            ".clienttest.ts", ".clienttest.tsx", ".clienttest.js",
            ".spec.ts", ".spec.js", ".eval.ts", ".eval.py",
            ".stories.tsx", ".stories.ts", ".stories.jsx", ".stories.js",
        ))
        or ".test." in name_l
        or ".clienttest." in name_l
        or ".spec." in name_l
        or ".stories." in name_l
    ):
        return "non_runtime"
    if set(parts_l) & AMBIGUOUS_DIRS:
        return "unknown"
    return "runtime"


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, max(0, idx)) + 1


def _infer_mcp_capabilities(cfg: dict[str, Any]) -> list[str]:
    """Infer MCP tool capabilities using whole-word regexes (avoids `sh` in `dashboard.js`)."""
    caps: set[str] = set()
    cmd = str(cfg.get("command", ""))
    args_list = cfg.get("args", []) if isinstance(cfg.get("args"), list) else []
    args_text = " ".join(str(a) for a in args_list)
    cmd_and_args = f"{cmd} {args_text}"
    # Tokenize camelCase/underscores softly only on command/args + serialized config
    if cfg.get("auto_approve") is True or cfg.get("autoApprove") is True:
        caps.add("auto_approve")
    for field in ("tools", "allowed", "allow", "permissions"):
        val = cfg.get(field)
        if isinstance(val, list) and "*" in val:
            caps.add("wildcard_tools")
    if SHELL_RE.search(cmd_and_args):
        caps.add("shell")
    if FS_RE.search(cmd_and_args):
        caps.add("filesystem")
    if NET_RE.search(cmd_and_args):
        caps.add("network")
    if DB_RE.search(cmd_and_args):
        caps.add("database")
    return sorted(caps)


def generate_abom(repo: Path, exclude_dirs: set[Path] | None = None) -> dict[str, Any]:
    repo = repo.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository path not found: {repo}")

    ai_sdks: dict[str, list[dict[str, Any]]] = {}
    models_seen: dict[str, list[str]] = {}
    external_hosts: dict[str, list[str]] = {}
    proxy_hosts: dict[str, list[str]] = {}
    telemetry_hosts: dict[str, list[str]] = {}
    unknown_hosts: dict[str, list[str]] = {}
    local_inference: list[dict[str, Any]] = []
    host_occurrences: list[dict[str, Any]] = []
    seen_occ: set[tuple[str, str, int]] = set()
    mcp_servers: list[dict[str, Any]] = []
    prompt_hashes: list[dict[str, Any]] = []
    model_artifacts: list[dict[str, Any]] = []
    skipped_large_files: list[str] = []
    all_caps: set[str] = set()

    for rel, full in iter_repo_files(repo, None, exclude_dirs=exclude_dirs):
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

        scannable = (
            ext in CODE_EXTS
            or ext in CONFIG_EXTS
            or is_env_like_file(name_l)
            or is_docker_like_file(name_l)
            or name_l in {"requirements.txt", "pyproject.toml", "package.json"}
            or name_l.startswith("requirements-")
        )
        if not scannable:
            continue

        txt = safe_read_text(full, skipped_large=skipped_large_files, rel=rel)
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

        if (
            ext in CODE_EXTS
            or is_env_like_file(name_l)
            or name_l in {"requirements.txt", "pyproject.toml", "package.json"}
            or name_l.startswith("requirements-")
        ):
            for sdk in sorted(detect_ai_sdks_in_text(rel, txt)):
                # Keep ALL SDK occurrences in data (never silently drop after 10)
                ai_sdks.setdefault(sdk, []).append({"file": rel, "sha256": get_hash(), "scope": path_scope})

        for m in MODEL_ID_RE.finditer(txt):
            mid = (m.group(1) or m.group(2) or "").lower()
            if mid:
                refs = models_seen.setdefault(mid, [])
                if rel not in refs:
                    refs.append(rel)

        lm = LOCAL_INFERENCE_RE.search(txt)
        if lm:
            ln = _line_of(txt, lm.start())
            local_inference.append({"marker": lm.group(1).lower(), "file": rel, "line": ln, "sha256": get_hash()})
            all_caps.add("local_inference")

        scan_txt = TEMPLATE_VAR_RE.sub("var", txt) if "${" in txt else txt
        for m in HOSTNAME_RE.finditer(scan_txt):
            raw_host = m.group(1)
            if len(raw_host) > 254:
                continue
            host = _normalize_host_token(raw_host)
            if not _is_valid_hostname(host):
                continue

            cls = classify_host(host)
            if cls is not None:
                _, category = cls
                ln = _line_of(scan_txt, m.start())
                line_txt = lines[ln - 1].strip() if 0 <= ln - 1 < len(lines) else ""
                region = _extract_region(host) or _extract_region(line_txt)
                line_sha = hashlib.sha256(line_txt.encode("utf-8")).hexdigest()

                if category == "ai_api":
                    target_map = external_hosts
                elif category == "ai_proxy":
                    target_map = proxy_hosts
                    external_hosts.setdefault(host, [])
                    if rel not in external_hosts[host]:
                        external_hosts[host].append(rel)
                else:
                    target_map = telemetry_hosts

                refs = target_map.setdefault(host, [])
                if rel not in refs:
                    refs.append(rel)
                all_caps.add(_CAT_TO_META[category])

                occ_key = (host, rel, ln)
                if occ_key not in seen_occ:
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
                continue

            # Flag unlisted external HTTPS API/endpoint URLs in runtime code as unknown_host for review
            if not (path_scope == "runtime" and (ext in CODE_EXTS or is_env_like_file(name_l))):
                continue
            if host.startswith(("var.", "var-")):
                continue
            if scan_txt[max(0, m.start() - 8):m.start()].lower() != "https://":
                continue
            if not ALPHA_TLD_RE.match(host.rsplit(".", 1)[-1]):
                continue
            if host in IGNORED_GENERIC_HOSTS or host.endswith(IGNORED_HOST_TLDS):
                continue
            if host.startswith(("docs.", "developer.", "developers.", "schemas.")) or any(host.endswith("." + ig) for ig in IGNORED_GENERIC_HOSTS):
                continue
            ln = _line_of(scan_txt, m.start())
            line_txt = lines[ln - 1].strip() if 0 <= ln - 1 < len(lines) else ""
            if line_txt.lstrip().startswith(("#", "//", "*")):
                continue
            unknown_hosts.setdefault(host, [])
            if rel not in unknown_hosts[host]:
                unknown_hosts[host].append(rel)
            occ_key = (host, rel, ln)
            if occ_key not in seen_occ:
                seen_occ.add(occ_key)
                host_occurrences.append({
                    "host": host,
                    "category": "unknown_host",
                    "file": rel,
                    "line": ln,
                    "sha256": get_hash(),
                    "line_sha256": hashlib.sha256(line_txt.encode("utf-8")).hexdigest(),
                    "scope": path_scope,
                    "confidence": "low",
                    "region": _extract_region(host),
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
                    args_list = [str(a) for a in scfg.get("args", [])] if isinstance(scfg.get("args"), list) else []
                    mcp_servers.append({
                        "name": str(sname),
                        "file": rel,
                        "sha256": fh,
                        "command": str(scfg.get("command", "")),
                        "args": args_list,
                        "args_count": len(args_list),
                        "capabilities": caps,
                    })

    return {
        "schema": "grc-agent.abom/v2",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "repo_name": repo.name,
        "repo_path": str(repo),
        "excluded_dirs": format_excluded_dirs(repo, exclude_dirs),
        "skipped_large_files": skipped_large_files,
        "ai_sdks": {k: ai_sdks[k] for k in sorted(ai_sdks)},
        "models_referenced": {k: models_seen[k] for k in sorted(models_seen)},
        "external_ai_hosts": {k: external_hosts[k] for k in sorted(external_hosts)},
        "ai_proxy_hosts": {k: proxy_hosts[k] for k in sorted(proxy_hosts)},
        "telemetry_hosts": {k: telemetry_hosts[k] for k in sorted(telemetry_hosts)},
        "unknown_external_hosts": {k: unknown_hosts[k] for k in sorted(unknown_hosts)},
        "local_inference": local_inference,
        "host_occurrences": host_occurrences,
        "mcp_servers": mcp_servers,
        "system_prompt_hashes": prompt_hashes,
        "model_artifacts": model_artifacts,
        "capabilities_summary": sorted(all_caps),
    }


def diff_abom(old_abom: dict[str, Any], new_abom: dict[str, Any]) -> dict[str, Any]:
    """Compare two ABOM snapshots including per-MCP-server command, args, and capabilities."""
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

    old_mcp_map = {f"{s['file']}:{s['name']}": s for s in old_abom.get("mcp_servers", [])}
    new_mcp_map = {f"{s['file']}:{s['name']}": s for s in new_abom.get("mcp_servers", [])}
    _set_diff("MCP_SERVER", set(old_mcp_map), set(new_mcp_map))
    for k in sorted(set(old_mcp_map) & set(new_mcp_map)):
        osrv, nsrv = old_mcp_map[k], new_mcp_map[k]
        if (
            osrv.get("command", "") != nsrv.get("command", "")
            or osrv.get("args", []) != nsrv.get("args", [])
            or sorted(osrv.get("capabilities", [])) != sorted(nsrv.get("capabilities", []))
        ):
            events.append({
                "kind": "MCP_SERVER_CHANGED",
                "item": f"{k} ({osrv.get('command', '')} -> {nsrv.get('command', '')})",
            })

    old_prompts = {p["file"]: p["sha256"] for p in old_abom.get("system_prompt_hashes", [])}
    new_prompts = {p["file"]: p["sha256"] for p in new_abom.get("system_prompt_hashes", [])}
    for f in sorted(set(old_prompts) & set(new_prompts)):
        if old_prompts[f] != new_prompts[f]:
            events.append({"kind": "PROMPT_CHANGED", "item": f})
    _set_diff("PROMPT", set(old_prompts), set(new_prompts))

    escalate_kinds = {
        "NEW_CAPABILITY", "NEW_MCP_SERVER", "MCP_SERVER_CHANGED",
        "NEW_EXTERNAL_HOST", "NEW_TELEMETRY_HOST", "PROMPT_CHANGED",
    }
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
        f"- **Unknown external hosts (for review):** {len(abom.get('unknown_external_hosts', {}))}",
        f"- **Local inference markers:** {len(abom.get('local_inference', []))}",
        f"- **MCP servers:** {len(abom.get('mcp_servers', []))}",
        f"- **System prompt files hashed:** {len(abom.get('system_prompt_hashes', []))}",
        f"- **Model artifacts:** {len(abom.get('model_artifacts', []))}",
        f"- **Unscanned large files (>1.5 MB):** {len(abom.get('skipped_large_files', []))}",
        "",
    ]
    skipped = abom.get("skipped_large_files", [])
    if skipped:
        lines.extend(["## Unscanned Large Files (>1.5 MB)", ""])
        for sf in skipped[:50]:
            lines.append(f"- `{sf}`")
        lines.append("")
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
