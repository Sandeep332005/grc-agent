"""Deterministic, read-only, SHA-256-cited evidence collectors for Step 0 GRC audits."""

from __future__ import annotations

import datetime as dt
import json
import re
import time
from pathlib import Path
from typing import Any

from .scope import discover_scope, git_ignored_paths, is_canonical_policy_doc, iter_repo_files, safe_read_text, sha256_file

# Shipped inside the package so every install layout (venv, --user, --target, distro Python) finds it.
DEFAULT_CATALOG = Path(__file__).resolve().parent / "controls" / "catalog.json"

SECRET_VALUE_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret|password|token|private[_-]?key)\b\s*[:=]\s*['"]?([A-Za-z0-9/_\-+.]{16,})['"]?"""
)
PLACEHOLDER_MARKERS = ("example", "placeholder", "changeme", "your_", "dummy", "fake", "xxxx", "<")
SYNTHETIC_PATH_MARKERS = ("seed", "seeder", "fixture", "mock", "sample", "test", "spec")

UNSAFE_LOAD_PATTERNS = [
    ("pickle_load", re.compile(r"\bpickle\.(load|loads)\s*\(")),
    ("trust_remote_code", re.compile(r"trust_remote_code\s*=\s*True")),
    ("torch_load_unsafe_flag", re.compile(r"torch\.load\s*\([^)]*(?:weights_only\s*=\s*False|pickle_module\s*=)[^)]*\)")),
    ("torch_load_unchecked_version", re.compile(r"torch\.load\s*\((?![^)]*weights_only\s*=\s*True)[^)]*\)")),
    ("yaml_unsafe_load", re.compile(r"\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader|BaseLoader))[^)]*\)")),
    ("joblib_load", re.compile(r"\bjoblib\.load\s*\(")),
    ("numpy_allow_pickle", re.compile(r"\bnp\.load\s*\([^)]*allow_pickle\s*=\s*True")),
]

LOGGING_MARKERS = re.compile(r"\b(structlog|logging\.|getLogger|pino|winston|zerolog|zap|log/slog|opentelemetry|audit_log|auditLog)\b")
CI_SEC_MARKERS = re.compile(r"(?i)\b(gitleaks|trivy|codeql|bandit|semgrep|snyk|pip-audit|npm audit|osv-scanner|checkov|tfsec|grype)\b")
BYPASS_RE = re.compile(r"(?i)(continue-on-error\s*:\s*true|\|\|\s*true\b|;\s*exit\s+0\b)")
EVAL_MARKERS = re.compile(r"(?i)\b(eval|benchmark|guardrail|red.?team|refusal|assert|unittest|pytest)\b")
WILDCARD_MCP_RE = re.compile(
    r"""(?i)("auto_?approve"\s*:\s*true|auto_?approve\s*:\s*true|"tools"\s*:\s*\[\s*"\*"\s*\]|"allowed"\s*:\s*\[\s*"\*"\s*\]|"allow"\s*:\s*\[\s*"\*"\s*\]|"permissions"\s*:\s*\[\s*"\*"\s*\])"""
)
USES_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?uses:[ \t]*([^\s#]+)", re.M)
ARG_RE = re.compile(r"""^[ \t]*ARG[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*['"]?([^'"\s#]+)['"]?""", re.I | re.M)
FROM_RE = re.compile(r"^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+(\S+))?", re.I | re.M)
USER_RE = re.compile(r"^[ \t]*USER[ \t]+(\S+)", re.I | re.M)
HASHED_REQ_RE = re.compile(r"--hash=sha256:")
VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
DOC_PLACEHOLDER_RE = re.compile(
    r"""(?i)(\[(?:insert|your|company|email|date|org|organization|name)[^\]]*\]|\bTODO\b|\bTBD\b|your-email@example\.com|security@example\.com|privacy@example\.com|changeme@)"""
)


def load_catalog(path: Path | None = None) -> dict[str, Any]:
    p = path or DEFAULT_CATALOG
    return json.loads(p.read_text(encoding="utf-8"))


def _cite(
    repo: Path,
    rel: str,
    line: int,
    excerpt: str,
    file_hash: str | None = None,
    excerpt_kind: str = "summary",
) -> dict[str, Any]:
    h = file_hash or sha256_file(repo / rel)
    return {
        "file": rel,
        "line": max(1, line),
        "sha256": h,
        "excerpt": excerpt.strip()[:180],
        "excerpt_kind": excerpt_kind,
    }


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, max(0, idx)) + 1


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _doc_quality_issue(txt: str | None) -> str | None:
    if not txt or len(txt.strip()) < 150:
        return "stub document (<150 chars)"
    m = DOC_PLACEHOLDER_RE.search(txt)
    if m:
        return f"contains template placeholder '{m.group(1)}'"
    return None


def _analyze_ci_permissions(txt: str) -> tuple[str, int, str]:
    """Return ('missing'|'write_all'|'has_write'|'least_priv', line_no, detail)."""
    raw_lines = txt.splitlines()
    found_any = False
    write_scopes: list[str] = []
    first_line = 1

    i = 0
    while i < len(raw_lines):
        clean = _strip_yaml_comment(raw_lines[i])
        m = re.match(r"^(\s*)permissions\s*:\s*(.*)$", clean)
        if not m:
            i += 1
            continue
        found_any = True
        if first_line == 1:
            first_line = i + 1
        indent = len(m.group(1))
        rest = m.group(2).strip()
        if rest:
            low = rest.lower()
            if "write-all" in low:
                return ("write_all", i + 1, "Grants `permissions: write-all`")
            if low in {"read-all", "{}"}:
                i += 1
                continue
            # Inline flow map like { contents: write }
            for sm in re.finditer(r"([a-z-]+)\s*:\s*(write|read|none)", low):
                if sm.group(2) == "write":
                    write_scopes.append(sm.group(1))
            i += 1
            continue

        j = i + 1
        while j < len(raw_lines):
            sub_clean = _strip_yaml_comment(raw_lines[j])
            if not sub_clean.strip():
                j += 1
                continue
            sub_indent = len(sub_clean) - len(sub_clean.lstrip())
            if sub_indent <= indent:
                break
            sm = re.match(r"^\s*([a-z-]+)\s*:\s*([a-z-]+)", sub_clean, re.I)
            if sm and sm.group(2).lower() == "write":
                write_scopes.append(sm.group(1))
            j += 1
        i = j

    if not found_any:
        return ("missing", 1, "Missing explicit `permissions:` block")
    if write_scopes:
        uniq = sorted(set(write_scopes))
        return ("has_write", first_line, f"Explicit permissions include write scope(s): {', '.join(uniq)}")
    return ("least_priv", first_line, "Explicit read-only/minimal permissions declared")


def _resolve_docker_image(img: str, args_map: dict[str, str]) -> str:
    def _sub(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(3)
        fallback = m.group(2)
        if name in args_map:
            return args_map[name]
        if fallback is not None:
            return fallback
        return m.group(0)

    prev = img
    for _ in range(3):
        nxt = VAR_REF_RE.sub(_sub, prev)
        if nxt == prev:
            break
        prev = nxt
    return prev


def _result(ctrl: dict[str, Any], status: str, summary: str, citations: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "control_id": ctrl["id"],
        "domain": ctrl["domain"],
        "title": ctrl["title"],
        "status": status,  # PASS | FAIL | PARTIAL | UNKNOWN
        "source": "deterministic_collector",
        "summary": summary,
        "citations": citations,
        "mappings": ctrl.get("mappings", {}),
        "likelihood": ctrl.get("likelihood", 3),
        "impact": ctrl.get("impact", 3),
        "effort": ctrl.get("effort", 2),
        "remediation": ctrl.get("remediation", ""),
        "ai_review_prompt": ctrl.get("ai_review_prompt", ""),
    }


def collect_evidence(
    repo: Path,
    catalog_path: Path | None = None,
    changed_only: bool = False,
    exclude_dirs: set[Path] | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    repo = repo.resolve()
    catalog = load_catalog(catalog_path)
    scope = discover_scope(repo, changed_only=changed_only, exclude_dirs=exclude_dirs)
    surfaces = scope["surfaces"]

    hash_cache: dict[str, str] = {}
    text_cache: dict[str, str | None] = {}

    def get_hash(rel: str) -> str:
        if rel not in hash_cache:
            hash_cache[rel] = sha256_file(repo / rel)
        return hash_cache[rel]

    def get_text(rel: str) -> str | None:
        if rel not in text_cache:
            text_cache[rel] = safe_read_text(repo / rel)
        return text_cache[rel]

    secret_hits: list[dict[str, Any]] = []
    unsafe_loads: list[dict[str, Any]] = []
    log_hits: list[dict[str, Any]] = []
    mcp_bad: list[dict[str, Any]] = []
    eval_hits: list[dict[str, Any]] = []
    gitignore_text = get_text(".gitignore") if (repo / ".gitignore").is_file() else None
    all_files = list(iter_repo_files(repo, None, exclude_dirs=exclude_dirs))

    # IAM-03 is about committed credentials: a git-ignored local `.env` is the recommended setup, not a finding.
    ignored = git_ignored_paths(repo)

    def is_ignored(rel: str) -> bool:
        return any(rel == ig or (ig.endswith("/") and rel.startswith(ig)) for ig in ignored)

    for rel in surfaces["secret_candidates"]:
        if not is_ignored(rel):
            secret_hits.append(_cite(repo, rel, 1, f"Sensitive filename pattern present: {rel}", get_hash(rel)))

    for rel, full in all_files:
        lower = rel.lower()
        ext = full.suffix.lower()
        txt = get_text(rel)
        if not txt:
            continue

        # Secret-like assignments (redacted excerpt — never emit literal secret values, no silent cap!)
        if ext in {".py", ".js", ".ts", ".yml", ".yaml", ".json", ".toml", ".env", ".sh"} and not is_ignored(rel):
            is_synth = any(tok in lower for tok in SYNTHETIC_PATH_MARKERS)
            for m in SECRET_VALUE_RE.finditer(txt):
                val = m.group(2).lower()
                if any(pm in val for pm in PLACEHOLDER_MARKERS):
                    continue
                if re.fullmatch(r"[0-9a-f]{32,64}", val):
                    continue
                note = " (verify if synthetic test/seed)" if is_synth else ""
                secret_hits.append(
                    _cite(
                        repo,
                        rel,
                        _line_of(txt, m.start()),
                        f"[REDACTED] Potential hardcoded {m.group(1)} assignment{note}",
                        get_hash(rel),
                    )
                )

        if ext in {".py", ".ipynb"}:
            lines = txt.splitlines()
            seen_load_lines: set[tuple[str, int]] = set()
            for tag, pat in UNSAFE_LOAD_PATTERNS:
                for m in pat.finditer(txt):
                    line_no = _line_of(txt, m.start())
                    if (rel, line_no) in seen_load_lines:
                        continue
                    line_txt = lines[line_no - 1]
                    if line_txt.lstrip().startswith("#"):
                        continue
                    seen_load_lines.add((rel, line_no))
                    unsafe_loads.append(_cite(repo, rel, line_no, line_txt, get_hash(rel), excerpt_kind="verbatim"))

        if ext in {".py", ".js", ".ts", ".go", ".rs", ".java"}:
            m = LOGGING_MARKERS.search(txt)
            if m:
                log_hits.append(_cite(repo, rel, _line_of(txt, m.start()), f"Logging hook matched: {m.group(0)}", get_hash(rel)))

        if ("mcp" in lower or ".claude/" in lower) and ext in {".json", ".yml", ".yaml", ".toml"}:
            for m in WILDCARD_MCP_RE.finditer(txt):
                mcp_bad.append(_cite(repo, rel, _line_of(txt, m.start()), m.group(0), get_hash(rel), excerpt_kind="verbatim"))

        if any(seg in lower for seg in ("test", "eval")) and ext in {".py", ".js", ".ts"}:
            if EVAL_MARKERS.search(txt):
                eval_hits.append(_cite(repo, rel, 1, f"Test/eval file contains verification logic: {rel}", get_hash(rel)))

    controls_by_id = {c["id"]: c for c in catalog["controls"]}
    results: list[dict[str, Any]] = []

    def add(cid: str, status: str, summary: str, citations: list[dict[str, Any]]) -> None:
        results.append(_result(controls_by_id[cid], status, summary, citations))

    # IAM-01: CI permissions (anti-theater: rejects write-all & flags write scopes as PARTIAL)
    wfs = surfaces["ci_workflows"]
    if not wfs:
        add("IAM-01", "UNKNOWN", "No `.github/workflows/*.yml` files found in scope.", [])
    else:
        bad_perm, partial_perm, good_perm = [], [], []
        for rel in wfs:
            txt = get_text(rel) or ""
            state, ln, detail = _analyze_ci_permissions(txt)
            cite = _cite(repo, rel, ln, detail, get_hash(rel))
            if state in {"missing", "write_all"}:
                bad_perm.append(cite)
            elif state == "has_write":
                partial_perm.append(cite)
            else:
                good_perm.append(cite)
        if bad_perm:
            add("IAM-01", "FAIL", f"{len(bad_perm)}/{len(wfs)} workflow(s) omit `permissions:` or grant `write-all`.", (bad_perm + partial_perm + good_perm)[:10])
        elif partial_perm:
            add("IAM-01", "PARTIAL", f"{len(partial_perm)}/{len(wfs)} workflow(s) declare write permissions; confirm minimal job-level scoping.", (partial_perm + good_perm)[:10])
        else:
            add("IAM-01", "PASS", f"All {len(wfs)} workflow(s) declare explicit least-privilege `permissions:`.", good_perm[:10])

    # IAM-02: Non-root container execution
    dockerfiles = [r for r in surfaces["containers"] if "compose" not in r.lower()]
    if not dockerfiles:
        add("IAM-02", "UNKNOWN", "No Dockerfile present in repository.", [])
    else:
        bad_df, good_df = [], []
        for rel in dockerfiles:
            txt = get_text(rel) or ""
            users = USER_RE.findall(txt)
            if not users or users[-1].lower() in {"root", "0", "0:0"}:
                bad_df.append(_cite(repo, rel, 1, f"Container runs as root/unspecified USER ({users[-1] if users else 'missing'})", get_hash(rel)))
            else:
                ln = _line_of(txt, list(USER_RE.finditer(txt))[-1].start())
                good_df.append(_cite(repo, rel, ln, f"USER {users[-1]}", get_hash(rel)))
        if bad_df:
            add("IAM-02", "FAIL", f"{len(bad_df)}/{len(dockerfiles)} Dockerfile(s) lack non-root runtime USER.", (bad_df + good_df)[:10])
        else:
            add("IAM-02", "PASS", f"All {len(dockerfiles)} Dockerfile(s) specify non-root runtime USER.", good_df[:10])

    # IAM-03: No committed credential or .env files (counts all hits, displays top 10 redacted)
    if secret_hits:
        add("IAM-03", "FAIL", f"Detected {len(secret_hits)} credential/env exposure candidate(s) (values redacted).", secret_hits[:10])
    else:
        add("IAM-03", "PARTIAL", "No obvious tracked `.env`/key files or unmasked secret patterns found; run dedicated secret-history scanner before audit.", [])

    # IAM-04: .gitignore hygiene
    if gitignore_text is None:
        add("IAM-04", "FAIL", "No `.gitignore` file present at repository root.", [])
    else:
        h = get_hash(".gitignore")
        rules = [l.strip() for l in gitignore_text.splitlines() if l.strip() and not l.startswith("#")]
        has_env = any(r in {".env", ".env*", "*.env"} for r in rules)
        has_key = any(r in {"*.pem", "*.key"} for r in rules)
        if has_env and has_key:
            add("IAM-04", "PASS", "`.gitignore` excludes `.env` and key patterns.", [_cite(repo, ".gitignore", 1, "Contains .env and key ignore rules", h)])
        else:
            miss = [m for ok, m in ((has_env, ".env"), (has_key, "*.pem/*.key")) if not ok]
            add("IAM-04", "FAIL", f"`.gitignore` missing ignore rule(s): {', '.join(miss)}.", [_cite(repo, ".gitignore", 1, f"Missing {', '.join(miss)}", h)])

    # SOC-01: Canonical SECURITY.md + anti-theater quality check
    sec_docs = [r for r in surfaces["docs_policy"] if is_canonical_policy_doc(r, "security")]
    if sec_docs:
        issue = _doc_quality_issue(get_text(sec_docs[0]))
        if issue:
            add("SOC-01", "PARTIAL", f"Security disclosure file found ({sec_docs[0]}), but theater check flagged: {issue}.", [_cite(repo, sec_docs[0], 1, f"Quality warning: {issue}", get_hash(sec_docs[0]))])
        else:
            add("SOC-01", "PASS", f"Security disclosure policy present ({sec_docs[0]}).", [_cite(repo, sec_docs[0], 1, "Security policy file present", get_hash(sec_docs[0]))])
    else:
        add("SOC-01", "FAIL", "No canonical `SECURITY.md` disclosure policy found.", [])

    # SOC-02: Logging hooks
    if log_hits:
        add("SOC-02", "PARTIAL", f"Found {len(log_hits)} logging hook(s); live SIEM ingestion and alerting require human/runtime verification.", log_hits[:6])
    else:
        add("SOC-02", "FAIL", "No structured logging or audit-trail hooks detected in source files.", [])

    # SOC-03: CI security checks (anti-theater: strips comments + detects continue-on-error / || true)
    if not wfs:
        add("SOC-03", "UNKNOWN", "No CI workflows found to verify automated security scanning.", [])
    else:
        enforced_ci, bypassed_ci = [], []
        for rel in wfs:
            raw_lines = (get_text(rel) or "").splitlines()
            clean_lines = [_strip_yaml_comment(line) for line in raw_lines]
            for idx, clean in enumerate(clean_lines):
                m = CI_SEC_MARKERS.search(clean)
                if not m:
                    continue
                win_start = max(0, idx - 3)
                win_end = min(len(clean_lines), idx + 6)
                window = "\n".join(clean_lines[win_start:win_end])
                if BYPASS_RE.search(window):
                    bypassed_ci.append(_cite(repo, rel, idx + 1, f"Bypassed scanner ({m.group(0)}): continue-on-error / || true nearby", get_hash(rel)))
                else:
                    enforced_ci.append(_cite(repo, rel, idx + 1, f"Security check detected: {m.group(0)}", get_hash(rel)))
                break
        if enforced_ci:
            add("SOC-03", "PASS", f"Automated enforcing security scanning detected in {len(enforced_ci)} workflow(s).", (enforced_ci + bypassed_ci)[:8])
        elif bypassed_ci:
            add("SOC-03", "PARTIAL", f"Theater warning: {len(bypassed_ci)} workflow scanner(s) appear bypassed (`continue-on-error: true` or `|| true`).", bypassed_ci[:8])
        else:
            add("SOC-03", "FAIL", "CI workflows exist, but no active secret/dependency/SAST scanner markers found.", [_cite(repo, wfs[0], 1, f"No scanner marker in {wfs[0]}", get_hash(wfs[0]))])

    # SUP-01: Lockfile
    locks = surfaces["lockfiles"]
    hashed_req = False
    for rel, _ in all_files:
        if Path(rel).name == "requirements.txt" and HASHED_REQ_RE.search(get_text(rel) or ""):
            locks = locks + [rel]
            hashed_req = True
    if locks:
        add("SUP-01", "PASS", f"Pinned dependency lockfile present ({locks[0]}).", [_cite(repo, locks[0], 1, "Lockfile committed" + (" (hashed)" if hashed_req else ""), get_hash(locks[0]))])
    else:
        add("SUP-01", "FAIL", "No dependency lockfile or hashed requirements file committed.", [])

    # SUP-02: Pinned container base images (resolves ARG defaults & skips multi-stage aliases)
    if not dockerfiles:
        add("SUP-02", "UNKNOWN", "No Dockerfile present in repository.", [])
    else:
        unpinned, unresolved, pinned = [], [], []
        for rel in dockerfiles:
            txt = get_text(rel) or ""
            args_map = {k: v for k, v in ARG_RE.findall(txt)}
            stages: set[str] = set()
            for m in FROM_RE.finditer(txt):
                raw_img = m.group(1)
                alias = m.group(2)
                ln = _line_of(txt, m.start())
                resolved = _resolve_docker_image(raw_img, args_map)
                if resolved.lower() == "scratch" or resolved.lower() in stages:
                    if alias:
                        stages.add(alias.lower())
                    continue
                if alias:
                    stages.add(alias.lower())
                if "$" in resolved:
                    unresolved.append(_cite(repo, rel, ln, f"Unresolved ARG base image: FROM {raw_img}", get_hash(rel)))
                elif ":latest" in resolved or (":" not in resolved and "@sha256:" not in resolved):
                    unpinned.append(_cite(repo, rel, ln, f"Unpinned base image: FROM {resolved}", get_hash(rel)))
                else:
                    pinned.append(_cite(repo, rel, ln, f"Pinned base image: FROM {resolved}", get_hash(rel)))
        if unpinned:
            add("SUP-02", "FAIL", f"{len(unpinned)} unpinned Dockerfile base image(s) detected.", (unpinned + unresolved + pinned)[:8])
        elif unresolved:
            add("SUP-02", "PARTIAL", f"{len(unresolved)} Dockerfile base image(s) use unresolved ARG values; verify build-time pin.", (unresolved + pinned)[:8])
        else:
            add("SUP-02", "PASS", "All Dockerfile base images specify explicit version tags or digests.", pinned[:8])

    # SUP-03: Pinned third-party CI actions
    if not wfs:
        add("SUP-03", "UNKNOWN", "No CI workflows found.", [])
    else:
        unpinned_act, pinned_act = [], []
        for rel in wfs:
            txt = get_text(rel) or ""
            for m in USES_RE.finditer(txt):
                ref = m.group(1)
                if ref.startswith("./") or ref.startswith("docker://"):
                    continue
                ln = _line_of(txt, m.start())
                if re.search(r"@[0-9a-f]{40}$", ref):
                    pinned_act.append(_cite(repo, rel, ln, f"SHA-pinned action: {ref}", get_hash(rel)))
                else:
                    unpinned_act.append(_cite(repo, rel, ln, f"Mutable action ref: {ref}", get_hash(rel)))
        if unpinned_act:
            add("SUP-03", "FAIL", f"{len(unpinned_act)} third-party CI action(s) are not SHA-pinned.", unpinned_act[:8])
        elif pinned_act:
            add("SUP-03", "PASS", f"All {len(pinned_act)} third-party CI action(s) are SHA-pinned.", pinned_act[:8])
        else:
            add("SUP-03", "UNKNOWN", "No external `uses:` action references found.", [])

    # PRV-01: Canonical privacy notice + anti-theater quality check
    priv_docs = [r for r in surfaces["docs_policy"] if is_canonical_policy_doc(r, "privacy")]
    if priv_docs:
        issue = _doc_quality_issue(get_text(priv_docs[0]))
        if issue:
            add("PRV-01", "PARTIAL", f"Privacy notice found ({priv_docs[0]}), but theater check flagged: {issue}.", [_cite(repo, priv_docs[0], 1, f"Quality warning: {issue}", get_hash(priv_docs[0]))])
        else:
            add("PRV-01", "PASS", f"Privacy notice present ({priv_docs[0]}); verify alignment with actual data flows.", [_cite(repo, priv_docs[0], 1, "Privacy notice file present", get_hash(priv_docs[0]))])
    else:
        add("PRV-01", "FAIL", "No canonical `PRIVACY.md` / data-handling notice found.", [])

    # AI-01: Safe model serialization (with live citations on PASS)
    if unsafe_loads:
        add("AI-01", "FAIL", f"Detected {len(unsafe_loads)} unsafe or unverified model loading pattern(s) (note: PyTorch >=2.6 defaults torch.load to weights_only=True unless weights_only=False or pickle_module is set).", unsafe_loads[:10])
    elif scope["ai_sdks_detected"] or surfaces["model_artifacts"]:
        ev_cites = []
        if surfaces["ai_files"]:
            ev_cites.append(_cite(repo, surfaces["ai_files"][0], 1, f"Inspected AI file ({surfaces['ai_files'][0]}): no unsafe loader matched", get_hash(surfaces["ai_files"][0])))
        elif surfaces["model_artifacts"]:
            ev_cites.append(_cite(repo, surfaces["model_artifacts"][0], 1, f"Model artifact present ({surfaces['model_artifacts'][0]})", get_hash(surfaces["model_artifacts"][0])))
        add("AI-01", "PASS", "AI surfaces present with no unsafe pickle/weights_only/trust_remote_code/yaml.load/joblib/allow_pickle patterns detected.", ev_cites)
    else:
        add("AI-01", "UNKNOWN", "No AI/ML loader surfaces detected in repository.", [])

    # AI-02: Canonical model card / AI inventory + anti-theater check
    mc_docs = [r for r in surfaces["docs_policy"] if is_canonical_policy_doc(r, "model_card")]
    if mc_docs:
        issue = _doc_quality_issue(get_text(mc_docs[0]))
        if issue and not mc_docs[0].endswith(".json"):
            add("AI-02", "PARTIAL", f"Model/AI inventory found ({mc_docs[0]}), but theater check flagged: {issue}.", [_cite(repo, mc_docs[0], 1, f"Quality warning: {issue}", get_hash(mc_docs[0]))])
        else:
            add("AI-02", "PASS", f"Model/AI inventory documented ({mc_docs[0]}).", [_cite(repo, mc_docs[0], 1, "Model card/inventory present", get_hash(mc_docs[0]))])
    elif scope["ai_sdks_detected"] or surfaces["model_artifacts"]:
        add("AI-02", "FAIL", f"AI usage detected ({', '.join(scope['ai_sdks_detected'][:5]) or 'model artifact'}), but no `MODEL_CARD.md` / AI inventory exists.", [])
    else:
        add("AI-02", "UNKNOWN", "No AI SDKs or model artifacts detected.", [])

    # AI-03: Least-privilege MCP/tool configs
    if mcp_bad:
        add("AI-03", "FAIL", f"Detected {len(mcp_bad)} wildcard/auto-approve agent tool permission(s).", mcp_bad[:8])
    elif surfaces["mcp_configs"]:
        add("AI-03", "PARTIAL", f"MCP/agent config(s) present ({', '.join(surfaces['mcp_configs'][:3])}) with no wildcard allow-list matched; verify runtime sandboxing manually.", [_cite(repo, surfaces["mcp_configs"][0], 1, "MCP config inspected", get_hash(surfaces["mcp_configs"][0]))])
    else:
        add("AI-03", "UNKNOWN", "No MCP/tool config files detected.", [])

    # AI-04: AI eval/guardrail tests
    if eval_hits and (scope["ai_sdks_detected"] or surfaces["model_artifacts"]):
        add("AI-04", "PARTIAL", f"Found {len(eval_hits)} test/eval file(s); confirm AI guardrail/regression coverage manually.", eval_hits[:5])
    elif scope["ai_sdks_detected"] or surfaces["model_artifacts"]:
        add("AI-04", "FAIL", "AI usage detected with no automated eval/test files found.", [])
    else:
        add("AI-04", "UNKNOWN", "No AI SDKs or model artifacts detected.", [])

    # ORG-01: Always honest UNKNOWN from repo-only scan
    add("ORG-01", "UNKNOWN", "Off-repo controls (cloud MFA, live SIEM alerts, backups, HR, legal sign-off) cannot be proven from git files alone.", [])

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    counts = {s: sum(1 for r in results if r["status"] == s) for s in ("PASS", "PARTIAL", "FAIL", "UNKNOWN")}
    return {
        "schema": "grc-agent.evidence/v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "elapsed_ms": elapsed_ms,
        "catalog_version": catalog["catalog_version"],
        "scope": scope,
        "summary": counts,
        "controls": results,
    }
