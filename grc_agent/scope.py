"""Fast repository surface discovery (Step 0 auto-scoping)."""

from __future__ import annotations

import hashlib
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

MAX_FILE_BYTES = 1_500_000  # 1.5 MB cap keeps scans fast and avoids huge binary dumps

CODE_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".rb", ".php", ".sh"}
DOC_EXTS = {".md", ".rst", ".txt"}
CONFIG_EXTS = {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg"}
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
    "google.generativeai",
    "google-generativeai",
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
    "replicate",
    "litellm",
    "portkey_ai",
    "portkey-ai",
    "helicone",
    "xai",
    "mcp",
)

# Match actual imports / requires rather than arbitrary prose substrings or marker lists.
_ALT = "|".join(re.escape(p) for p in sorted(AI_PKG_NAMES, key=len, reverse=True))
_SCOPED_JS_ALTS = r"@anthropic-ai/sdk|@modelcontextprotocol/sdk|@google/genai|@google/generative-ai|@langchain/[a-z0-9_-]+|@mistralai/mistralai|cohere-ai|groq-sdk|together-ai|portkey-ai|replicate|llamaindex|openai|anthropic|langchain|langgraph|onnxruntime|chromadb|pinecone|litellm"
PY_IMPORT_RE = re.compile(rf"^\s*(?:from\s+({_ALT})(?:[.\s]|$)|import\s+({_ALT})(?:[.\s,]|$))", re.M)
JS_IMPORT_RE = re.compile(
    rf"""(?:^\s*import\b[^;\n]*?\bfrom\s*|require\s*\(\s*)['"](?:{_SCOPED_JS_ALTS})(?:/[^'"]*)?['"]""",
    re.M,
)
JS_PKG_EXTRACT_RE = re.compile(
    rf"""['"]({_SCOPED_JS_ALTS})(?:/[^'"]*)?['"]"""
)
GO_RUST_IMPORT_RE = re.compile(rf"""^\s*(?:use\s+|"[^"]*?)({_ALT})(?:[:/"'\s]|$)""", re.M)
MANIFEST_DEP_RE = re.compile(
    rf"""(?im)(?:^\s*|['"])({_ALT}|@anthropic-ai/sdk|@modelcontextprotocol/sdk|@google/genai|@google/generative-ai)(?:\s*(?:[<>=!~:;,'"]|$)|\[)"""
)


def _normalize_ai_name(raw: str) -> str:
    r = raw.lower()
    if r.startswith("@anthropic-ai/"):
        return "anthropic"
    if r.startswith("@modelcontextprotocol/"):
        return "mcp"
    if r.startswith("@google/genai"):
        return "google.genai"
    if r.startswith("@google/generative-ai"):
        return "google.generativeai"
    if r.startswith("@langchain/"):
        return "langchain"
    if r.startswith("@mistralai/") or r == "mistralai":
        return "mistralai"
    if r in {"cohere-ai", "cohere"}:
        return "cohere"
    if r in {"groq-sdk", "groq"}:
        return "groq"
    if r in {"together-ai", "together"}:
        return "together"
    if r in {"portkey-ai", "portkey_ai"}:
        return "portkey_ai"
    return (
        r.replace("google-genai", "google.genai")
        .replace("google-generativeai", "google.generativeai")
        .replace("llama-index", "llama_index")
    )


def detect_ai_sdks_in_text(rel: str, txt: str) -> set[str]:
    """Detect real AI SDK imports or manifest dependencies (ignores comments/prose strings)."""
    name_l = Path(rel).name.lower()
    ext = Path(rel).suffix.lower()
    found: set[str] = set()

    if name_l in {"requirements.txt", "pyproject.toml", "package.json"} or name_l.startswith("requirements-"):
        for m in MANIFEST_DEP_RE.finditer(txt):
            # Ignore pure prose lines in package.json descriptions/keywords/scripts by checking dependency-like lines
            line_start = txt.rfind("\n", 0, m.start()) + 1
            line = txt[line_start:txt.find("\n", m.start()) if "\n" in txt[m.start():] else len(txt)]
            if name_l == "package.json" and ":" not in line:
                continue
            if name_l == "package.json" and any(k in line.lower() for k in ('"description"', '"keywords"', '"name"', '"homepage"')):
                continue
            if line.lstrip().startswith("#"):
                continue
            found.add(_normalize_ai_name(m.group(1)))
        return found

    if ext == ".py":
        for m in PY_IMPORT_RE.finditer(txt):
            found.add(_normalize_ai_name(m.group(1) or m.group(2)))
    elif ext in {".js", ".ts", ".tsx", ".jsx"}:
        for m in JS_IMPORT_RE.finditer(txt):
            em = JS_PKG_EXTRACT_RE.search(m.group(0))
            if em:
                found.add(_normalize_ai_name(em.group(1)))
    elif ext in {".go", ".rs", ".java"}:
        for m in GO_RUST_IMPORT_RE.finditer(txt):
            found.add(_normalize_ai_name(m.group(1)))
    return found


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


def git_info(repo: Path) -> dict[str, str]:
    info = {"commit": "non-git", "branch": "unknown"}
    if not (repo / ".git").exists():
        return info
    for key, args in (("commit", ["rev-parse", "HEAD"]), ("branch", ["rev-parse", "--abbrev-ref", "HEAD"])):
        try:
            r = subprocess.run(["git", "-C", str(repo)] + args, capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                info[key] = r.stdout.strip()
        except OSError:
            break
    return info


def git_changed_files(repo: Path) -> set[str] | None:
    """Return repo-relative paths changed vs HEAD (staged, unstaged, untracked), or None if unavailable."""
    if not (repo / ".git").exists():
        return None
    changed: set[str] = set()
    cmds = [
        ["git", "-C", str(repo), "diff", "--name-only", "HEAD"],
        ["git", "-C", str(repo), "ls-files", "--others", "--exclude-standard"],
    ]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                changed.update(line.strip() for line in r.stdout.splitlines() if line.strip())
        except OSError:
            return None
    return changed


def iter_repo_files(repo: Path, only_rel: set[str] | None = None) -> Iterable[tuple[str, Path]]:
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            full = Path(root) / name
            rel = full.relative_to(repo).as_posix()
            if only_rel is not None and rel not in only_rel:
                continue
            yield rel, full


def safe_read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    return raw.decode("utf-8", errors="replace")


def discover_scope(repo: Path, changed_only: bool = False) -> dict:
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
    languages: set[str] = set()
    ai_sdks_found: set[str] = set()
    total_files = 0

    lock_names = {
        "uv.lock", "poetry.lock", "Pipfile.lock", "package-lock.json",
        "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "go.sum", "composer.lock",
    }

    for rel, full in iter_repo_files(repo, only_rel):
        total_files += 1
        lower = rel.lower()
        name_l = full.name.lower()
        ext = full.suffix.lower()

        if ext in CODE_EXTS:
            languages.add(ext.lstrip("."))
        if lower.startswith(".github/workflows/") and ext in {".yml", ".yaml"}:
            surfaces["ci_workflows"].append(rel)
        if (
            name_l == "dockerfile"
            or name_l.startswith("dockerfile.")
            or name_l.endswith(".dockerfile")
            or name_l in {"docker-compose.yml", "docker-compose.yaml", "compose.yml"}
        ):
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

        if ext in CODE_EXTS or name_l in {"requirements.txt", "pyproject.toml", "package.json"} or name_l.startswith("requirements-"):
            txt = safe_read_text(full)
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
        "total_files_scanned": total_files,
        "languages": sorted(languages),
        "ai_sdks_detected": sorted(ai_sdks_found),
        "surfaces": surfaces,
    }
