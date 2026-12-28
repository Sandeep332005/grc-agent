"""Fast repository surface discovery (Step 0 auto-scoping)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "bundle",
    "coverage",
    ".coverage",
    ".next",
    "target",
    ".mypy_cache",
}

MAX_FILE_BYTES = 1_500_000  # 1.5 MB cap; oversized files are tracked explicitly rather than silently ignored

CODE_EXTS = {
    ".py", ".ipynb", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
    ".tsx", ".jsx", ".vue", ".svelte", ".go", ".rs", ".java",
    ".kt", ".kts", ".cs", ".rb", ".php", ".sh", ".tf", ".tfvars", ".hcl",
}
DOC_EXTS = {".md", ".rst", ".txt"}
CONFIG_EXTS = {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".env"}
MODEL_EXTS = {".pt", ".pth", ".bin", ".safetensors", ".onnx", ".gguf", ".pkl", ".pickle"}

# Directories where markdown/text files are internal skills, fixtures, or tests rather than public policies.
INTERNAL_DOC_DIRS = {".agents", ".claude", "skills", "tests", "test", "examples", "fixtures", "__tests__", "scripts"}

CANONICAL_SECURITY_NAMES = {"security.md", "security.rst", "security.txt"}
CANONICAL_PRIVACY_NAMES = {
    "privacy.md", "privacy.rst", "privacy.txt",
    "privacy-policy.md", "privacy_policy.md",
    "data-privacy.md", "data_privacy.md",
    "tos-privacy.md", "dpdp.md",
}
CANONICAL_MODEL_CARD_NAMES = {
    "model_card.md", "model-card.md", "modelcard.md",
    "ai-inventory.md", "ai_inventory.md", "abom.json",
}

AI_PKG_NAMES = (
    "openai",
    "anthropic",
    "google.genai",
    "google-genai",
    "vertexai",
    "google-cloud-aiplatform",
    "google.cloud.aiplatform",
    "google.generativeai",
    "google-generativeai",
    "langchain_openai",
    "langchain-openai",
    "langchain_anthropic",
    "langchain-anthropic",
    "langchain_google_vertexai",
    "langchain-google-vertexai",
    "langchain_google_genai",
    "langchain-google-genai",
    "langchain_groq",
    "langchain-groq",
    "langchain_mistralai",
    "langchain-mistralai",
    "langchain_cohere",
    "langchain-cohere",
    "langchain_together",
    "langchain-together",
    "langchain_fireworks",
    "langchain-fireworks",
    "langsmith",
    "langchain_aws",
    "langchain-aws",
    "langchain",
    "langgraph",
    "llamaindex",
    "llama_index",
    "llama-index",
    "transformers",
    "torch",
    "onnxruntime",
    "chromadb",
    "faiss",
    "qdrant",
    "pinecone",
    "groq",
    "cohere",
    "mistralai",
    "together",
    "fireworks",
    "deepseek",
    "huggingface_hub",
    "huggingface-hub",
    "replicate",
    "litellm",
    "portkey_ai",
    "portkey-ai",
    "helicone",
    "openrouter",
    "xai",
    "deepgram",
    "elevenlabs",
    "assemblyai",
    "voyageai",
    "cerebras",
    "nvidia",
    "azure.ai.inference",
    "azure-ai-inference",
    "sentry_sdk",
    "sentry-sdk",
    "posthog",
    "langfuse",
    "boto3",
    "mcp",
)

_ALT = "|".join(re.escape(p) for p in sorted(AI_PKG_NAMES, key=len, reverse=True))
_SCOPED_JS_ALTS = (
    r"@anthropic-ai/sdk|@modelcontextprotocol/sdk|@google/genai|@google/generative-ai|"
    r"@google-cloud/vertexai|@langchain/[a-z0-9_-]+|@ai-sdk/[a-z0-9_-]+|"
    r"@openrouter/ai-sdk-provider|@azure-rest/ai-inference|@vercel/ai|"
    r"@aws-sdk/client-bedrock(?:-agent)?(?:-runtime)?|langsmith|"
    r"@sentry/[a-z0-9_-]+|@mistralai/mistralai|@deepgram/sdk|@cerebras/cerebras_cloud_sdk|"
    r"@helicone/[a-z0-9_-]+|helicone|"
    r"cohere-ai|groq-sdk|together-ai|portkey-ai|posthog-node|posthog-js|langfuse|"
    r"voyageai|elevenlabs|assemblyai|replicate|llamaindex|openai|anthropic|langchain|langgraph|"
    r"onnxruntime|chromadb|pinecone|litellm"
)

# Python: supports `import a, openai`, `from X import ...`, `from google import genai` (single-line safe)
PY_FROM_RE = re.compile(rf"^[ \t]*from[ \t]+({_ALT})(?:[.\s]|$)", re.M)
PY_FROM_GOOGLE_GENAI_RE = re.compile(r"^[ \t]*from[ \t]+google[ \t]+import[ \t]+(?:[^#\n]*\bgenai\b)", re.M)
PY_IMPORT_LINE_RE = re.compile(r"^[ \t]*import[ \t]+([^\n#]+)", re.M)
PY_PKG_TOK_RE = re.compile(rf"\b({_ALT})(?:\.|\s|,|$)")

# JS/TS: supports multi-line `import {\n...\n} from "pkg"`, `await import("pkg")`, `require("pkg")`
JS_FROM_RE = re.compile(
    rf"""\bfrom\s+['"]({_SCOPED_JS_ALTS})(?:/[^'"]*)?['"]""",
    re.S,
)
JS_DYN_IMPORT_RE = re.compile(
    rf"""\b(?:import|require)\s*\(\s*['"]({_SCOPED_JS_ALTS})(?:/[^'"]*)?['"]\s*\)""",
    re.S,
)
# Kotlin / C# / Go / Rust imports
MULTI_LANG_IMPORT_RE = re.compile(
    rf"""(?im)^[ \t]*(?:use|using|import)[ \t]+(?:[a-z0-9_]+\.)*?({_ALT})(?:[:./"'\s;]|$)|^[ \t]*"[^"\n]*?({_ALT})(?:[:./"'\s;]|$)""",
)
MANIFEST_DEP_RE = re.compile(
    rf"""(?im)(?:^[ \t]*|['"])({_ALT}|{_SCOPED_JS_ALTS})(?:\s*(?:[<>=!~:;,'"]|$)|\[)"""
)
BEDROCK_HINT_RE = re.compile(r"(?i)\bbedrock(?:-runtime|-agent(?:-runtime)?)?\b")
BEDROCK_CLIENT_CALL_RE = re.compile(
    r"""(?i)\bclient\s*\(\s*(?:service_name\s*=\s*)?['"]bedrock(?:-runtime|-agent(?:-runtime)?)?['"]"""
)
HF_INFERENCE_RE = re.compile(r"\b(?:Async)?InferenceClient\b")


def is_env_like_file(name_l: str) -> bool:
    return name_l == ".env" or name_l.startswith(".env.")


def is_docker_like_file(name_l: str) -> bool:
    return (
        name_l == "dockerfile"
        or name_l.startswith("dockerfile.")
        or name_l.endswith(".dockerfile")
        or name_l in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
    )


def _normalize_ai_name(raw: str) -> str:
    r = raw.lower().replace("-", "_")
    if r.startswith("@anthropic_ai/"):
        return "anthropic"
    if r.startswith("@modelcontextprotocol/"):
        return "mcp"
    if r.startswith("@google/genai"):
        return "google.genai"
    if r.startswith("@google/generative_ai"):
        return "google.generativeai"
    if r.startswith("@google_cloud/vertexai") or r in {"google_cloud_aiplatform", "google.cloud.aiplatform", "vertexai"}:
        return "vertexai"
    if r.startswith("@ai_sdk/"):
        sub = r.split("/", 1)[1]
        if sub == "amazon_bedrock":
            return "aws_bedrock"
        if sub in {"google", "google_vertex"}:
            return "google_ai"
        # Provider package names that differ from the catalog's SDK keys.
        return {"mistral": "mistralai", "azure": "azure_openai", "togetherai": "together"}.get(sub, sub)
    if r.startswith("@aws_sdk/client_bedrock"):
        return "aws_bedrock"
    if r.startswith("@openrouter/"):
        return "openrouter"
    if r.startswith("@helicone/") or r == "helicone":
        return "helicone"
    if r.startswith("@azure_rest/ai_inference") or r == "azure.ai.inference":
        return "azure_ai_inference"
    if r.startswith("@sentry/") or r in {"sentry_sdk", "sentry.sdk"}:
        return "sentry_sdk"
    if r in {"posthog_node", "posthog_js", "posthog"}:
        return "posthog"
    if r.startswith("@langchain/") or r.startswith("langchain_"):
        return r if r.startswith("langchain_") else f"langchain_{r.split('/', 1)[1]}"
    if r.startswith("@mistralai/") or r == "mistralai":
        return "mistralai"
    if r.startswith("@deepgram/") or r == "deepgram":
        return "deepgram"
    if r.startswith("@cerebras/") or r == "cerebras":
        return "cerebras"
    if r in {"cohere_ai", "cohere"}:
        return "cohere"
    if r in {"groq_sdk", "groq"}:
        return "groq"
    if r in {"together_ai", "together"}:
        return "together"
    if r == "portkey_ai":
        return "portkey_ai"
    if r == "google_genai":
        return "google.genai"
    if r == "google_generativeai":
        return "google.generativeai"
    if r == "huggingface_hub":
        return "huggingface_hub"
    return r


def _line_of_offset(txt: str, offset: int) -> int:
    return txt.count("\n", 0, max(0, offset)) + 1


def _record_sdk_hit(hits: dict[str, int], sdk: str, line_no: int) -> None:
    if sdk not in hits or line_no < hits[sdk]:
        hits[sdk] = max(1, line_no)


def _find_token_line(raw_lines: list[str], pkg: str) -> int:
    pats = {pkg.lower(), pkg.lower().replace("_", "-")}
    for idx, line in enumerate(raw_lines, start=1):
        low = line.lower()
        if any(p in low for p in pats):
            return idx
    return 1


def detect_ai_sdk_hits(rel: str, txt: str) -> dict[str, int]:
    """Detect real AI SDK imports or manifest dependencies with 1-based line numbers (ignores comments/prose strings)."""
    name_l = Path(rel).name.lower()
    ext = Path(rel).suffix.lower()
    hits: dict[str, int] = {}

    if name_l in {"requirements.txt", "pyproject.toml", "package.json"} or name_l.startswith("requirements-"):
        for m in MANIFEST_DEP_RE.finditer(txt):
            line_start = txt.rfind("\n", 0, m.start()) + 1
            nl_after = txt.find("\n", m.start())
            line = txt[line_start:(nl_after if nl_after != -1 else len(txt))]
            if name_l == "package.json" and ":" not in line:
                continue
            if name_l == "package.json" and any(k in line.lower() for k in ('"description"', '"keywords"', '"name"', '"homepage"')):
                continue
            if line.lstrip().startswith("#"):
                continue
            norm = _normalize_ai_name(m.group(1))
            if norm == "boto3":
                # boto3 alone in requirements.txt/pyproject.toml is generic AWS (e.g. S3); detect Bedrock in code
                continue
            _record_sdk_hit(hits, norm, _line_of_offset(txt, m.start()))
        return hits

    if ext in {".py", ".ipynb"}:
        py_txt = txt
        if ext == ".ipynb":
            try:
                nb = json.loads(txt)
                if isinstance(nb, dict) and isinstance(nb.get("cells"), list):
                    cells = [
                        "".join(c.get("source", [])) if isinstance(c.get("source"), list) else str(c.get("source", ""))
                        for c in nb["cells"]
                        if isinstance(c, dict) and c.get("cell_type") == "code"
                    ]
                    if cells:
                        py_txt = "\n".join(cells)
            except (ValueError, TypeError):
                pass
        for m in PY_FROM_RE.finditer(py_txt):
            _record_sdk_hit(hits, _normalize_ai_name(m.group(1)), _line_of_offset(py_txt, m.start()))
        for m in PY_FROM_GOOGLE_GENAI_RE.finditer(py_txt):
            _record_sdk_hit(hits, "google.genai", _line_of_offset(py_txt, m.start()))
        for m in PY_IMPORT_LINE_RE.finditer(py_txt):
            line_no = _line_of_offset(py_txt, m.start())
            for tok in PY_PKG_TOK_RE.finditer(m.group(1)):
                _record_sdk_hit(hits, _normalize_ai_name(tok.group(1)), line_no)
        if "boto3" in hits and not BEDROCK_HINT_RE.search(py_txt):
            # Generic boto3 (S3/SQS/DynamoDB) without Bedrock reference is not an AI Bedrock client
            hits.pop("boto3", None)
        else:
            bm = BEDROCK_CLIENT_CALL_RE.search(py_txt)
            if bm:
                _record_sdk_hit(hits, "boto3", _line_of_offset(py_txt, bm.start()))
        if "huggingface_hub" in hits:
            hm = HF_INFERENCE_RE.search(py_txt)
            if hm:
                _record_sdk_hit(hits, "huggingface_inference", _line_of_offset(py_txt, hm.start()))
        if ext == ".ipynb" and hits:
            raw_lines = txt.splitlines()
            hits = {sdk: _find_token_line(raw_lines, sdk) for sdk in hits}
    elif ext in {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx", ".vue", ".svelte"}:
        for m in JS_FROM_RE.finditer(txt):
            _record_sdk_hit(hits, _normalize_ai_name(m.group(1)), _line_of_offset(txt, m.start()))
        for m in JS_DYN_IMPORT_RE.finditer(txt):
            _record_sdk_hit(hits, _normalize_ai_name(m.group(1)), _line_of_offset(txt, m.start()))
    elif ext in {".go", ".rs", ".java", ".kt", ".kts", ".cs"}:
        for m in MULTI_LANG_IMPORT_RE.finditer(txt):
            raw_pkg = m.group(1) or m.group(2)
            if raw_pkg:
                _record_sdk_hit(hits, _normalize_ai_name(raw_pkg), _line_of_offset(txt, m.start()))
    return hits


def detect_ai_sdks_in_text(rel: str, txt: str) -> set[str]:
    """Detect real AI SDK imports or manifest dependencies (ignores comments/prose strings)."""
    return set(detect_ai_sdk_hits(rel, txt))


def is_canonical_policy_doc(rel: str, kind: str) -> bool:
    """Return True only for canonical policy/inventory files outside internal skill/test trees."""
    p = Path(rel)
    parts_l = [part.lower() for part in p.parts[:-1]]
    name_l = p.name.lower()

    if any(seg in INTERNAL_DOC_DIRS for seg in parts_l):
        return False

    if kind == "security":
        return name_l in CANONICAL_SECURITY_NAMES and len(parts_l) <= 2
    if kind == "privacy":
        return name_l in CANONICAL_PRIVACY_NAMES and len(parts_l) <= 3
    if kind == "model_card":
        return name_l in CANONICAL_MODEL_CARD_NAMES and len(parts_l) <= 2
    return False


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _in_git_worktree(repo: Path) -> bool:
    """True for a repo root, or for a subdirectory (monorepo package) with files committed in the parent repo.

    An untracked directory inside someone else's checkout (e.g. `.venv/site-packages`) is not treated as git.
    """
    if (repo / ".git").exists():
        return True
    try:
        r = subprocess.run(["git", "-C", str(repo), "ls-tree", "HEAD"], capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0 and bool(r.stdout.strip())


def git_ignored_paths(repo: Path) -> tuple[str, ...]:
    """Untracked, git-ignored paths relative to `repo` (wholly ignored directories end with `/`)."""
    if not _in_git_worktree(repo):
        return ()
    cmd = ["git", "-C", str(repo), "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z"]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ()
    return tuple(os.fsdecode(p) for p in r.stdout.split(b"\0") if p) if r.returncode == 0 else ()


def git_info(repo: Path) -> dict[str, str]:
    info = {"commit": "non-git", "branch": "unknown"}
    if not _in_git_worktree(repo):
        return info
    for key, args in (("commit", ["rev-parse", "HEAD"]), ("branch", ["rev-parse", "--abbrev-ref", "HEAD"])):
        try:
            r = subprocess.run(["git", "-C", str(repo)] + args, capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                info[key] = r.stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            break
    return info


def git_changed_files(repo: Path) -> set[str] | None:
    """Return repo-relative paths changed vs HEAD (staged, unstaged, untracked), or None if unavailable."""
    if not _in_git_worktree(repo):
        return None
    changed: set[str] = set()
    cmds = [
        ["git", "-C", str(repo), "diff", "--name-only", "--relative", "HEAD"],
        ["git", "-C", str(repo), "ls-files", "--others", "--exclude-standard"],
    ]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                changed.update(line.strip() for line in r.stdout.splitlines() if line.strip())
        except (OSError, subprocess.TimeoutExpired):
            return None
    return changed


def _tracked_files(repo: Path) -> set[str]:
    if not _in_git_worktree(repo):
        return set()
    try:
        r = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {os.fsdecode(p) for p in r.stdout.split(b"\0") if p} if r.returncode == 0 else set()


def _is_under_excluded(rel: str, excluded_prefixes: tuple[str, ...]) -> bool:
    for pref in excluded_prefixes:
        if rel == pref or rel.startswith(pref + "/"):
            return True
    return False


def format_excluded_dirs(repo: Path, exclude_dirs: set[Path] | None) -> list[str]:
    """Validate and normalize excluded directory labels relative to repo (raises ValueError if repo itself is excluded)."""
    repo = repo.resolve()
    labels: list[str] = []
    for ex in exclude_dirs or set():
        ex_r = ex.resolve()
        if ex_r == repo or ex_r in repo.parents:
            raise ValueError(f"Excluded directory '{ex_r}' cannot be or contain repository '{repo}'.")
        try:
            rel_ex = ex_r.relative_to(repo).as_posix().rstrip("/")
            if rel_ex and rel_ex != ".":
                labels.append(rel_ex)
        except ValueError:
            labels.append(str(ex_r))
    return sorted(set(labels))


def iter_repo_files(
    repo: Path,
    only_rel: set[str] | None = None,
    exclude_dirs: set[Path] | None = None,
) -> Iterable[tuple[str, Path]]:
    """Iterate tracked files (even inside build/dist) + non-skipped untracked workspace files.

    Always excludes `grc-audit-out/`, any caller-specified `exclude_dirs`, and symlinks.
    """
    repo = repo.resolve()
    excluded_prefixes = tuple(
        lbl for lbl in format_excluded_dirs(repo, exclude_dirs) if not lbl.startswith("/")
    )

    seen = _tracked_files(repo)
    for root, dirs, files in os.walk(repo):
        cur_root = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            cand = (cur_root / d).resolve()
            try:
                rel_d = cand.relative_to(repo).as_posix()
            except ValueError:
                continue
            if rel_d == "grc-audit-out" or _is_under_excluded(rel_d, excluded_prefixes):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for name in files:
            full = cur_root / name
            rel = full.relative_to(repo).as_posix()
            seen.add(rel)

    for rel in sorted(seen):
        if _is_under_excluded(rel, excluded_prefixes):
            continue
        if only_rel is not None and rel not in only_rel:
            continue
        full = repo / rel
        if full.is_file() and not full.is_symlink():
            yield rel, full


def safe_read_text(path: Path, skipped_large: list[str] | None = None, rel: str | None = None) -> str | None:
    try:
        sz = path.stat().st_size
        if sz > MAX_FILE_BYTES:
            if skipped_large is not None:
                skipped_large.append(f"{rel or path.name} ({sz} bytes)")
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def discover_scope(
    repo: Path,
    changed_only: bool = False,
    exclude_dirs: set[Path] | None = None,
) -> dict:
    repo = repo.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository path not found: {repo}")

    only_rel = git_changed_files(repo) if changed_only else None
    surfaces: dict[str, list[str]] = {
        "ci_workflows": [],
        "containers": [],
        "lockfiles": [],
        "docs_policy": [],
        "secret_candidates": [],
        "ai_files": [],
        "mcp_configs": [],
        "model_artifacts": [],
        "eval_or_tests": [],
    }
    skipped_large_files: list[str] = []
    languages: set[str] = set()
    ai_sdks_found: set[str] = set()
    total_files = 0

    lock_names = {
        "uv.lock", "poetry.lock", "Pipfile.lock", "package-lock.json",
        "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "go.sum", "composer.lock",
    }

    for rel, full in iter_repo_files(repo, only_rel, exclude_dirs=exclude_dirs):
        total_files += 1
        lower = rel.lower()
        name_l = full.name.lower()
        ext = full.suffix.lower()

        if ext in CODE_EXTS:
            languages.add(ext.lstrip("."))
        if lower.startswith(".github/workflows/") and ext in {".yml", ".yaml"}:
            surfaces["ci_workflows"].append(rel)
        if is_docker_like_file(name_l):
            surfaces["containers"].append(rel)
        if full.name in lock_names:
            surfaces["lockfiles"].append(rel)
        if (
            is_canonical_policy_doc(rel, "security")
            or is_canonical_policy_doc(rel, "privacy")
            or is_canonical_policy_doc(rel, "model_card")
        ):
            surfaces["docs_policy"].append(rel)
        if (
            name_l == ".env"
            or (name_l.startswith(".env.") and not any(x in name_l for x in ("example", "sample", "template")))
            or ext in {".pem", ".key", ".p12"}
        ):
            surfaces["secret_candidates"].append(rel)
        if ("mcp" in lower or ".claude/" in lower) and ext in CONFIG_EXTS:
            surfaces["mcp_configs"].append(rel)
        if ext in MODEL_EXTS:
            surfaces["model_artifacts"].append(rel)
        if any(seg in lower for seg in ("test", "eval")):
            surfaces["eval_or_tests"].append(rel)

        if (
            ext in CODE_EXTS
            or is_env_like_file(name_l)
            or is_docker_like_file(name_l)
            or name_l in {"requirements.txt", "pyproject.toml", "package.json"}
            or name_l.startswith("requirements-")
        ):
            txt = safe_read_text(full, skipped_large=skipped_large_files, rel=rel)
            if txt:
                matched = detect_ai_sdks_in_text(rel, txt)
                if matched:
                    surfaces["ai_files"].append(rel)
                    ai_sdks_found.update(matched)

    return {
        "repo_path": str(repo),
        "repo_name": repo.name,
        "git": git_info(repo),
        "changed_only": changed_only and only_rel is not None,
        "excluded_dirs": format_excluded_dirs(repo, exclude_dirs),
        "total_files_scanned": total_files,
        "skipped_large_files": skipped_large_files,
        "languages": sorted(languages),
        "ai_sdks_detected": sorted(ai_sdks_found),
        "surfaces": surfaces,
    }
