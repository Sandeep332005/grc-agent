"""3-layer Policy <-> Code <-> Evidence cross-checker (strict allow-list v3).

Frames findings strictly as possible disclosure gaps under:
- GDPR Art. 28(2)/(4) (sub-processor notice/objection), Art. 13(1)(e) (recipients or categories), Ch. V
- SOC 2 CC9.2 / CC2.3 (privacy in scope: P6.1, P6.4, P1.1)
- ISO/IEC 27001 A.5.19-A.5.22 (supplier security)
- DPDP Sec. 8, Sec. 11(1)(b), Sec. 16 (main duties start May 2027; notice hook: Sec. 5)

Matching policy (fail-closed):
- `DISCLOSED` is returned ONLY for a vendor named in a markdown table row, a bullet/numbered
  list item, or an explicit negation-free affirmative statement ("we use X", "powered by X").
- Unqualified denials in the same sentence (even across wrapped lines or comma lists) produce
  `NEGATED_CONTRADICTION` (blocking unless waived via expiring `allow_negated_override: true`).
- Qualified or ambiguous mentions (e.g. "never send data to OpenAI for training" or bare prose)
  produce `NEEDS_REVIEW` (blocking unless reviewed/waived) — never falsely `DISCLOSED`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from .abom import classify_host, generate_abom
from .scope import format_excluded_dirs, git_info, iter_repo_files, safe_read_text, sha256_file

AUTO_ROOT_POLICY_NAMES = {"privacy.md", "privacy-policy.md", "subprocessors.md", "security.md"}
AUTO_ROOT_SECURITY_NAMES = {"security.md"}
MAX_POLICY_URL_BYTES = 2_000_000
MAX_WAIVER_DAYS = 365
VALID_PROJECT_TYPES = {"saas", "library", "self_hosted"}
VALID_WAIVER_KINDS = {"BYOK", "OPT_IN", "SELF_HOSTED", "EXCEPTION"}

# Context-qualified vendor aliases:
# - Never bare "google"/"amazon" (avoids Google Analytics / S3 false disclosures).
# - Never bare "replicate" ("replicate your data") or bare "cohere" ("cohere with").
# - Separates "azure_openai" from "openai".
VENDOR_ALIASES: dict[str, tuple[str, ...]] = {
    "openai": ("api.openai.com", "eu.api.openai.com", "us.api.openai.com", "openai", "chatgpt api"),
    "azure_openai": ("openai.azure.com", "azure openai"),
    "azure_ai_inference": ("services.ai.azure.com", "models.inference.ai.azure.com", "azure ai inference"),
    "anthropic": ("api.anthropic.com", "anthropic", "claude api", "claude"),
    "google_ai": (
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "vertexai.googleapis.com",
        "vertex ai",
        "vertexai",
        "gemini api",
        "google gemini",
        "google cloud ai",
        "google generative ai",
        "palm api",
    ),
    "aws_bedrock": ("bedrock-runtime", "amazon bedrock", "aws bedrock", "bedrock"),
    "cohere": ("api.cohere.ai", "api.cohere.com", "cohere.com", "cohere ai"),
    "groq": ("api.groq.com", "groq"),
    "together": ("api.together.xyz", "together ai", "together.ai"),
    "mistral": ("api.mistral.ai", "mistral ai", "mistral"),
    "huggingface": ("huggingface.co", "hugging face", "huggingface"),
    "fireworks": ("api.fireworks.ai", "fireworks ai", "fireworks.ai"),
    "perplexity": ("api.perplexity.ai", "perplexity ai", "perplexity"),
    "deepseek": ("api.deepseek.com", "deepseek"),
    "xai": ("api.x.ai", "xai", "grok api"),
    "replicate": ("api.replicate.com", "replicate.com", "replicate ai"),
    "deepgram": ("api.deepgram.com", "deepgram"),
    "elevenlabs": ("api.elevenlabs.io", "elevenlabs"),
    "assemblyai": ("api.assemblyai.com", "assemblyai"),
    "voyage": ("api.voyageai.com", "voyageai", "voyage ai"),
    "cerebras": ("api.cerebras.ai", "cerebras"),
    "nvidia": ("integrate.api.nvidia.com", "build.nvidia.com", "nvidia nim"),
    "openrouter": ("openrouter.ai", "openrouter"),
    "portkey": ("api.portkey.ai", "portkey"),
    "helicone": ("oai.helicone.ai", "api.helicone.ai", "helicone"),
    "litellm": ("litellm.ai", "litellm"),
    "cloudflare_ai_gw": ("gateway.ai.cloudflare.com", "cloudflare ai gateway"),
    "vercel_ai_gw": ("ai-gateway.vercel.sh", "vercel ai gateway"),
    "langfuse": ("cloud.langfuse.com", "us.cloud.langfuse.com", "eu.cloud.langfuse.com", "langfuse"),
    "langsmith": ("api.smith.langchain.com", "langsmith"),
    "braintrust": ("api.braintrust.dev", "braintrust"),
    "sentry": ("ingest.sentry.io", "sentry.io", "sentry"),
    "posthog": ("us.i.posthog.com", "eu.i.posthog.com", "app.posthog.com", "posthog.com", "posthog"),
    "segment": ("api.segment.io", "segment.io", "twilio segment"),
    "mixpanel": ("api.mixpanel.com", "mixpanel.com", "mixpanel"),
    "amplitude": ("api.amplitude.com", "amplitude"),
    "datadog": ("http-intake.logs.datadoghq.com", "datadoghq.com", "datadog"),
}

# Vendor ID -> (vendor_id, category) mapping for SDK fallbacks so telemetry SDKs NEVER fall back to "ai_api".
SDK_TO_VENDOR_INFO: dict[str, tuple[str, str]] = {
    "openai": ("openai", "ai_api"),
    "langchain_openai": ("openai", "ai_api"),
    "anthropic": ("anthropic", "ai_api"),
    "langchain_anthropic": ("anthropic", "ai_api"),
    "google.genai": ("google_ai", "ai_api"),
    "google.generativeai": ("google_ai", "ai_api"),
    "vertexai": ("google_ai", "ai_api"),
    "google_ai": ("google_ai", "ai_api"),
    "langchain_google_vertexai": ("google_ai", "ai_api"),
    "aws_bedrock": ("aws_bedrock", "ai_api"),
    "langchain_google_genai": ("google_ai", "ai_api"),
    "langchain_groq": ("groq", "ai_api"),
    "langchain_mistralai": ("mistral", "ai_api"),
    "langchain_cohere": ("cohere", "ai_api"),
    "langchain_together": ("together", "ai_api"),
    "langchain_fireworks": ("fireworks", "ai_api"),
    "azure_openai": ("azure_openai", "ai_api"),
    "perplexity": ("perplexity", "ai_api"),
    "langchain_aws": ("aws_bedrock", "ai_api"),
    "boto3": ("aws_bedrock", "ai_api"),
    "azure_ai_inference": ("azure_ai_inference", "ai_api"),
    "groq": ("groq", "ai_api"),
    "cohere": ("cohere", "ai_api"),
    "mistralai": ("mistral", "ai_api"),
    "together": ("together", "ai_api"),
    "fireworks": ("fireworks", "ai_api"),
    "deepseek": ("deepseek", "ai_api"),
    "huggingface_hub": ("huggingface", "model_download"),
    "huggingface_inference": ("huggingface", "ai_api"),
    "replicate": ("replicate", "ai_api"),
    "litellm": ("litellm", "ai_proxy"),
    "portkey_ai": ("portkey", "ai_proxy"),
    "helicone": ("helicone", "ai_proxy"),
    "openrouter": ("openrouter", "ai_proxy"),
    "xai": ("xai", "ai_api"),
    "deepgram": ("deepgram", "ai_api"),
    "elevenlabs": ("elevenlabs", "ai_api"),
    "assemblyai": ("assemblyai", "ai_api"),
    "voyageai": ("voyage", "ai_api"),
    "cerebras": ("cerebras", "ai_api"),
    "nvidia": ("nvidia", "ai_api"),
    "sentry_sdk": ("sentry", "telemetry"),
    "posthog": ("posthog", "telemetry"),
    "langfuse": ("langfuse", "telemetry"),
    "langsmith": ("langsmith", "telemetry"),
}
SDK_TO_VENDOR: dict[str, str] = {k: v[0] for k, v in SDK_TO_VENDOR_INFO.items()}

# Category-level disclosure patterns (excludes bare "subprocessors" so headings never pass arbitrary vendors).
CATEGORY_PATTERNS: dict[str, re.Pattern[str]] = {
    "ai_api": re.compile(r"(?i)\b(third[\s-]party\s+(?:ai|llm|model)\s+providers?|external\s+(?:ai|llm)\s+(?:providers?|services?)|ai\s+model\s+providers?|foundation\s+model\s+providers?|cloud\s+ai\s+providers?)\b"),
    "ai_proxy": re.compile(r"(?i)\b(ai\s+gateways?|llm\s+proxies|model\s+routing\s+providers?|third[\s-]party\s+ai\s+providers?)\b"),
    "telemetry": re.compile(r"(?i)\b(analytics\s+providers?|error\s+(?:monitoring|tracking)\s+(?:providers?|services?)|observability\s+providers?|telemetry\s+providers?)\b"),
}

REGULATORY_REFS = {
    "gdpr": "Art.13(1)(e) (recipients/categories), Art.28(2)/(4) (sub-processor notice/objection), Ch.V (cross-border)",
    "soc2": "CC9.2, CC2.3 (privacy in scope: P6.1, P6.4, P1.1)",
    "iso27001": "A.5.19-A.5.22 (supplier security)",
    "dpdp": "Sec.8, Sec.11(1)(b), Sec.16 (main duties start May 2027; notice hook: Sec.5)",
}

# Any negation cue anywhere in the same sentence prevents DISCLOSED.
SENTENCE_NEGATION_RE = re.compile(
    r"""(?i)\b(do\s+not|don't|does\s+not|doesn't|did\s+not|didn't|never|no\s+longer|stopped\s+using|ceased\s+using|removed|replaced|no|none|not|cannot|can't|won't|will\s+not|prohibited|forbidden|disabled|excluded|deprecated|without)\b"""
)
# Qualified negation markers downgrade from hard NEGATED_CONTRADICTION -> NEEDS_REVIEW (never DISCLOSED!).
QUALIFIED_NEGATION_RE = re.compile(
    r"""(?i)\b(for\s+(?:model\s+)?training|to\s+train|for\s+ads?|for\s+advertising|without\s+(?:your\s+)?(?:explicit\s+)?consent|unless\s+you\s+(?:opt[\s-]in|enable|consent|configure))\b"""
)
# Data-handling assurances inside an affirmative table row or list item (e.g. "| OpenAI | No training on your data |").
DATA_ASSURANCE_RE = re.compile(
    r"""(?i)\b(no\s+(?:model\s+)?training|do(?:es)?\s+not\s+train(?:\s+on)?|never\s+train|not\s+used?\s+(?:(?:your|customer)\s+data\s+)?(?:for|to)\s+(?:model\s+)?train(?:ing)?|zero(?:[\s-]+data)?\s+retention|no\s+(?:data\s+)?retention|not\s+retained|never\s+retained|opt[\s-]out\s+of\s+training)\b"""
)
# Explicit affirmative statement forms required for prose DISCLOSED (outside tables/lists).
AFFIRMATIVE_PRE_RE = re.compile(
    r"""(?i)\b(we\s+use|uses|using|powered\s+by|hosted\s+(?:by|on)|routes?\s+through|routed\s+through|processed\s+(?:by|via|through)|shared\s+with|sent\s+to|transmitted\s+to|integrated\s+with|sub[\s-]?processors?\s+include|providers?\s+include|such\s+as|including)\b"""
)
# Headings / list intros that deny every vendor listed beneath them ("We do not use:", "## Prohibited vendors").
NEGATED_CONTEXT_RE = re.compile(
    r"""(?i)\b((?:do\s+not|don't|does\s+not|doesn't|never|no\s+longer|cannot|will\s+not|won't)\s+(?:\w+\s+){0,2}(?:use|send|transmit|rely|work|engage|integrate)|(?:not|never|no\s+longer)\s+(?:used|approved|permitted|allowed)|unapproved|prohibited|forbidden|banned|stopped\s+using|ceased\s+using|removed|deprecated|former)\b"""
)
HTML_COMMENT_RE = re.compile(r"<!--.*?(?:-->|\Z)", re.S)
LIST_ITEM_RE = re.compile(r"^[ \t]*(?:[-*+]|\d+[.)])[ \t]+")
TABLE_ROW_RE = re.compile(r"^[ \t]*\|.+\|[ \t]*$")


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip_depth = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag.lower() in {"p", "div", "li", "br", "tr", "h1", "h2", "h3", "h4"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self.parts.append(data)


def _strip_html(raw: str) -> str:
    parser = _TextExtractor()
    parser.feed(raw)
    return "".join(parser.parts)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_policy_blocks(text: str) -> list[dict[str, Any]]:
    """Group lines into logical blocks, joining soft-wrapped prose lines while keeping exact line numbers."""
    raw_lines = text.splitlines()
    # Blank out HTML comments (invisible to policy readers) without shifting line numbers.
    visible = HTML_COMMENT_RE.sub(lambda m: re.sub(r"\S", " ", m.group(0)), text)
    blocks: list[dict[str, Any]] = []
    para_lines: list[tuple[int, str]] = []
    negated_level = 0  # depth of the enclosing negated heading (0 = none)
    negated_intro = False
    open_item: dict[str, Any] | None = None  # list item that a following non-blank line continues

    def _is_negated_context(s: str) -> bool:
        return bool(NEGATED_CONTEXT_RE.search(s)) and not QUALIFIED_NEGATION_RE.search(s)

    def _flush_para() -> None:
        nonlocal negated_intro
        if not para_lines:
            return
        start_ln = para_lines[0][0]
        joined = " ".join(ln_txt.strip() for _, ln_txt in para_lines if ln_txt.strip())
        # Split paragraph into sentences preserving whitespace after punctuation only (keeps domains intact).
        parts = re.split(r"(?<=[.!?;])\s+", joined)
        for part in parts:
            s = part.strip()
            if s:
                blocks.append({"kind": "prose", "line": start_ln, "text": s, "raw_line": raw_lines[start_ln - 1].strip()})
        last = parts[-1].strip()
        is_intro = (
            last.rstrip("*_ ").endswith(":")
            or bool(re.search(r"\s[-=]{3,}$", last))  # setext heading
            or bool(re.fullmatch(r"(\*\*|__).+\1", joined))  # bold line used as a heading
        )
        negated_intro = is_intro and _is_negated_context(last)
        para_lines.clear()

    for idx, line in enumerate(visible.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            _flush_para()
            open_item = None
            continue
        if TABLE_ROW_RE.match(line):
            _flush_para()
            open_item = None
            # Skip markdown separator rows like | :--- | :--- |
            if re.fullmatch(r"[\s|:\-]+", stripped):
                continue
            blocks.append({"kind": "table", "line": idx, "text": stripped, "raw_line": stripped, "negated_context": negated_intro or negated_level > 0})
            continue
        if LIST_ITEM_RE.match(line):
            _flush_para()
            open_item = {"kind": "list", "line": idx, "text": stripped, "raw_line": stripped, "negated_context": negated_intro or negated_level > 0}
            blocks.append(open_item)
            continue
        if stripped.startswith("#"):
            _flush_para()
            open_item = None
            negated_intro = False
            level = len(stripped) - len(stripped.lstrip("#"))
            if negated_level == 0 or level <= negated_level:
                negated_level = level if _is_negated_context(stripped) else 0
            blocks.append({"kind": "heading", "line": idx, "text": stripped, "raw_line": stripped})
            continue
        if open_item is not None:
            # Markdown continuation line: "- OpenAI\n  is not used by us" is one statement.
            open_item["text"] += " " + stripped
            continue
        para_lines.append((idx, stripped))
    _flush_para()
    return blocks


def host_to_vendor(host: str) -> str:
    h = host.lower().strip()
    if len(h) >= 2 and h.endswith(".") and not h.endswith(".."):
        h = h[:-1]
    cls = classify_host(h)
    if cls is not None:
        return cls[0]
    for vendor, aliases in VENDOR_ALIASES.items():
        if h in aliases or any(h == a.strip() for a in aliases):
            return vendor
    return h


def _has_block_negation(blk: dict[str, Any]) -> bool:
    """Return True if a block contains negation not solely expressing a table/list training or retention assurance."""
    text = blk["text"]
    if blk["kind"] in {"table", "list"} and not blk.get("negated_context"):
        text = DATA_ASSURANCE_RE.sub(" ", text)
    return bool(SENTENCE_NEGATION_RE.search(text))


def _classify_vendor_mentions(
    policy_text: str,
    vendor: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (disclosed_mentions, review_mentions, negated_mentions)."""
    aliases = VENDOR_ALIASES.get(vendor, (vendor,))
    blocks = _parse_policy_blocks(policy_text)
    disclosed: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    negated: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()

    for blk in blocks:
        low = blk["text"].lower()
        ln = blk["line"]
        line_sha = _sha256_text(blk["raw_line"])
        bkind = blk["kind"]

        for alias in aliases:
            a = alias.lower().strip()
            if not a:
                continue
            # Avoid matching "openai" inside "azure openai" (no "openai" token in replacement!)
            if vendor == "openai" and a == "openai" and "azure openai" in low:
                check_text = low.replace("azure openai", "azure-svc")
            else:
                check_text = low
            pat = re.compile(rf"(?<![a-z0-9]){re.escape(a)}(?![a-z0-9])")
            m = pat.search(check_text)
            if not m:
                continue

            has_neg = _has_block_negation(blk)
            has_qual = bool(QUALIFIED_NEGATION_RE.search(blk["text"]))
            before_match = blk["text"][:m.start()]
            has_aff = bool(AFFIRMATIVE_PRE_RE.search(before_match))

            if blk.get("negated_context"):
                bucket_name, target = "neg", negated
            elif has_neg:
                if has_qual:
                    bucket_name, target = "review", review
                else:
                    bucket_name, target = "neg", negated
            elif bkind in {"table", "list"}:
                bucket_name, target = "aff", disclosed
            elif bkind == "prose" and has_aff:
                bucket_name, target = "aff", disclosed
            else:
                # Headings or ambiguous bare mentions require human review, never auto-DISCLOSED.
                bucket_name, target = "review", review

            key = (bucket_name, ln)
            if key in seen:
                continue
            seen.add(key)
            target.append({"alias": a, "line": ln, "line_sha256": line_sha, "block_kind": bkind})
            break

    return disclosed, review, negated


def _find_category_disclosure(policy_sources: list[dict[str, Any]], categories: set[str]) -> dict[str, Any] | None:
    for ps in policy_sources:
        blocks = _parse_policy_blocks(ps["text"])
        for blk in blocks:
            if blk["kind"] == "heading":
                continue
            if blk.get("negated_context") or _has_block_negation(blk):
                continue
            for cat in sorted(categories):
                pat = CATEGORY_PATTERNS.get(cat)
                if not pat:
                    continue
                m = pat.search(blk["text"])
                if not m:
                    continue
                return {
                    "policy": ps["label"],
                    "policy_commit": ps.get("commit", "external"),
                    "line": blk["line"],
                    "sha256": ps["sha256"],
                    "line_sha256": _sha256_text(blk["raw_line"]),
                    "alias": f"category:{m.group(0).lower()}",
                }
    return None


def _load_config(repo: Path, config_path: Path | None) -> dict[str, Any]:
    cp = config_path or ((repo / ".crosscheck.json") if (repo / ".crosscheck.json").is_file() else None)
    if cp is None:
        return {}
    if not cp.is_file():
        raise FileNotFoundError(f"Config file not found: {cp}")
    return json.loads(cp.read_text(encoding="utf-8"))


def _load_policy_sources(
    repo: Path,
    repo_commit: str,
    extra_policies: list[Path] | None = None,
    policy_urls: list[str] | None = None,
    exclude_dirs: set[Path] | None = None,
    discover_repo_policies: bool = True,
) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []

    if discover_repo_policies:
        for rel, full in iter_repo_files(repo, None, exclude_dirs=exclude_dirs):
            p_rel = Path(rel)
            # Only auto-discover canonical root-level files covered by CODEOWNERS.
            # Subdirectory files (src/x/subprocessors.md) or extra names (dpa.md/vendors.md)
            # must be explicitly listed in base-branch .crosscheck.json policy_files or --policy.
            if len(p_rel.parts) != 1:
                continue
            name_l = full.name.lower()
            if name_l in AUTO_ROOT_POLICY_NAMES:
                txt = safe_read_text(full)
                if txt:
                    kind = "security" if name_l in AUTO_ROOT_SECURITY_NAMES else "privacy"
                    sources.append({
                        "label": rel,
                        "origin": "repo",
                        "commit": repo_commit,
                        "kind": kind,
                        "sha256": sha256_file(full),
                        "text": txt,
                    })

    for p in extra_policies or []:
        if not p.is_file():
            raise FileNotFoundError(f"Policy file not found: {p}")
        raw = p.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        decoded = raw.decode("utf-8", errors="replace")
        text = _strip_html(decoded) if p.suffix.lower() in {".html", ".htm"} else decoded
        try:
            lbl = p.resolve().relative_to(repo.resolve()).as_posix()
            origin, pol_commit = "repo", repo_commit
        except ValueError:
            lbl = str(p)
            origin, pol_commit = "external_file", "external"
        sources.append({
            "label": lbl,
            "origin": origin,
            "commit": pol_commit,
            "kind": "privacy",
            "sha256": sha,
            "text": text,
        })

    for url in policy_urls or []:
        if not url.startswith("https://"):
            raise ValueError(f"Only https:// policy URLs are allowed (got: {url})")
        req = urllib.request.Request(url, headers={"User-Agent": "grc-agent-crosscheck/0.3"})
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            raw = resp.read(MAX_POLICY_URL_BYTES)
        sha = hashlib.sha256(raw).hexdigest()
        decoded = raw.decode("utf-8", errors="replace")
        ctype = resp.headers.get("Content-Type", "").lower() if hasattr(resp, "headers") else ""
        text = _strip_html(decoded) if ("html" in ctype or "<html" in decoded[:500].lower()) else decoded
        sources.append({
            "label": url,
            "origin": "external_url",
            "commit": "external",
            "kind": "privacy",
            "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "sha256": sha,
            "text": text,
        })
    return sources


def _parse_iso_date(raw: str) -> dt.date | None:
    s = str(raw).strip()
    if not s:
        return None
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).date()
    except ValueError:
        try:
            return dt.date.fromisoformat(s[:10])
        except ValueError:
            return None


def _evaluate_waivers(
    waivers_doc: dict[str, Any] | None,
    today: dt.date,
    hmac_secret: str | None = None,
    require_sig: bool = False,
) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    if not waivers_doc:
        return grouped
    for w in waivers_doc.get("waivers", []):
        if not isinstance(w, dict):
            continue
        target = str(w.get("vendor") or w.get("host") or "").strip().lower()
        scope = str(w.get("scope", "all")).strip().lower()
        kind = str(w.get("kind", "")).strip().upper()
        justification = str(w.get("justification") or w.get("reason") or "").strip()
        approver = str(w.get("approver", "")).strip()
        exp_raw = str(w.get("expires_at", "")).strip()
        exp_date = _parse_iso_date(exp_raw)
        sig = str(w.get("hmac_sha256", "")).strip().lower()
        raw_override = w.get("allow_negated_override", False)
        allow_override = isinstance(raw_override, bool) and raw_override is True

        status = "VALID"
        reason = "Valid time-bound waiver."
        days_remaining: int | None = None

        if not target or kind not in VALID_WAIVER_KINDS or not justification or not approver or exp_date is None:
            status = "INVALID_WAIVER"
            reason = "Waiver missing required field (vendor/host, kind, justification/reason, approver, ISO expires_at)."
        elif exp_date < today:
            status = "EXPIRED_WAIVER"
            reason = f"Waiver expired on {exp_date.isoformat()}."
        elif (exp_date - today).days > MAX_WAIVER_DAYS:
            status = "INVALID_WAIVER"
            reason = f"Waiver expiry exceeds maximum {MAX_WAIVER_DAYS}-day window."
        else:
            days_remaining = (exp_date - today).days
            # Whenever GRC_WAIVER_SECRET is configured OR require_sig=True, a valid signature is mandatory.
            if require_sig or bool(hmac_secret):
                if not hmac_secret or not sig:
                    status = "INVALID_WAIVER_SIG"
                    reason = "Missing hmac_sha256 signature (required when GRC_WAIVER_SECRET or --require-waiver-sig is set)."
                else:
                    payload = json.dumps(
                        {k: v for k, v in w.items() if k != "hmac_sha256"},
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                    expected = hmac.new(hmac_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
                    if not hmac.compare_digest(expected, sig):
                        status = "INVALID_WAIVER_SIG"
                        reason = "Waiver hmac_sha256 signature verification failed."

        key = host_to_vendor(target) if "." in target else target
        grouped.setdefault(key, []).append({
            "target": target,
            "scope": scope,
            "kind": kind,
            "justification": justification,
            "approver": approver,
            "expires_at": exp_raw,
            "allow_negated_override": allow_override,
            "days_remaining": days_remaining,
            "status": status,
            "reason": reason,
        })
    return grouped


def _check_prose_contradictions(
    policy_sources: list[dict[str, Any]],
    evidence: dict[str, Any] | None,
    has_runtime_external_ai: bool,
) -> list[dict[str, Any]]:
    if not policy_sources:
        return []
    ev_by_id = {c["control_id"]: c for c in (evidence or {}).get("controls", [])}
    out: list[dict[str, Any]] = []

    checks = [
        (
            "automated_scanning",
            re.compile(r"(?i)\b(automated\s+security\s+scan(?:ning|s)?|continuous\s+sast|ci\s+security\s+checks?)\b"),
            lambda: ev_by_id.get("SOC-03", {}).get("status") in {"FAIL", "PARTIAL"},
            lambda: f"Possible prose-vs-CI gap: policy mentions automated scanning, while `SOC-03` is `{ev_by_id.get('SOC-03', {}).get('status')}`.",
        ),
        (
            "least_privilege",
            re.compile(r"(?i)\b(least[\s-]privilege(?:\s+access|\s+permissions)?)\b"),
            lambda: ev_by_id.get("IAM-01", {}).get("status") in {"FAIL", "PARTIAL"} or ev_by_id.get("AI-03", {}).get("status") == "FAIL",
            lambda: f"Possible prose-vs-CI gap: policy mentions least-privilege, while `IAM-01`=`{ev_by_id.get('IAM-01', {}).get('status')}` / `AI-03`=`{ev_by_id.get('AI-03', {}).get('status')}`.",
        ),
        (
            "no_third_party_ai",
            re.compile(r"(?i)\b(no\s+third[\s-]party\s+ai|do\s+not\s+use\s+third[\s-]party\s+ai|never\s+send\s+data\s+to\s+external\s+ai)\b"),
            lambda: has_runtime_external_ai,
            lambda: "Possible contradiction for human review: policy denies third-party/external AI, yet runtime code references external AI/proxy hosts.",
        ),
    ]

    for src in policy_sources:
        txt = src["text"]
        lines = txt.splitlines()
        for check_id, pat, triggered, msg_fn in checks:
            m = pat.search(txt)
            if not m or not triggered():
                continue
            ln = txt.count("\n", 0, m.start()) + 1
            line_txt = lines[ln - 1].strip() if 0 <= ln - 1 < len(lines) else ""
            out.append({
                "check_id": check_id,
                "status": "PARTIAL",
                "policy_file": src["label"],
                "policy_commit": src.get("commit", "external"),
                "policy_line": ln,
                "policy_sha256": src["sha256"],
                "policy_line_sha256": _sha256_text(line_txt),
                "matched_phrase": m.group(0),
                "message": msg_fn(),
            })
    return out


def run_crosscheck(
    repo: Path,
    evidence: dict[str, Any] | None = None,
    abom: dict[str, Any] | None = None,
    extra_policies: list[Path] | None = None,
    policy_urls: list[str] | None = None,
    waivers_path: Path | None = None,
    config_path: Path | None = None,
    project_type: str | None = None,
    first_party_vendors: list[str] | None = None,
    byok_providers: list[str] | None = None,
    baseline: dict[str, Any] | None = None,
    require_waiver_sig: bool = False,
    require_named: bool = False,
    strict_policy_paths: bool = False,
    allow_config_policy_urls: bool = False,
    exclude_dirs: set[Path] | None = None,
    hmac_secret: str | None = None,
    today: dt.date | None = None,
) -> dict[str, Any]:
    repo = repo.resolve()
    if not repo.is_dir():
        raise FileNotFoundError(f"Repository path not found: {repo}")

    cfg = _load_config(repo, config_path)
    proj_type = str(project_type or cfg.get("project_type") or "saas").strip().lower()
    if proj_type not in VALID_PROJECT_TYPES:
        raise ValueError(f"Invalid project_type '{proj_type}' (expected one of: {sorted(VALID_PROJECT_TYPES)})")

    first_party = {v.strip().lower() for v in (cfg.get("first_party_vendors", []) + (first_party_vendors or []))}
    byok = {v.strip().lower() for v in (cfg.get("byok_providers", []) + (byok_providers or []))}
    cfg_policies = [Path(p) if Path(p).is_absolute() else (repo / p) for p in cfg.get("policy_files", [])]
    all_extra_policies = cfg_policies + list(extra_policies or [])
    # Never auto-fetch network URLs from repo config unless explicitly opted in; CLI --policy-url always works.
    cfg_urls = list(cfg.get("policy_urls", [])) if allow_config_policy_urls else []
    all_policy_urls = cfg_urls + list(policy_urls or [])
    use_strict = strict_policy_paths or bool(cfg.get("strict_policy_paths")) or bool(cfg_policies)

    git = git_info(repo)
    tool_git = git_info(Path(__file__).resolve().parent.parent)
    now_utc = dt.datetime.now(dt.timezone.utc)
    ref_today = today or now_utc.date()

    wp = waivers_path
    if wp is None:
        cfg_w = cfg.get("waivers_file")
        if cfg_w:
            cand = Path(cfg_w) if Path(cfg_w).is_absolute() else (repo / cfg_w)
            wp = cand if cand.is_file() else None
        elif (repo / "grc-waivers.json").is_file():
            wp = repo / "grc-waivers.json"

    ignore_files: set[str] = set()
    for gp in (config_path, wp):
        if gp is not None:
            try:
                gpr = gp.resolve()
                if repo in gpr.parents:
                    ignore_files.add(gpr.relative_to(repo).as_posix())
            except OSError:
                continue

    abom_data = abom or generate_abom(repo, exclude_dirs=exclude_dirs, ignore_files=ignore_files)
    policy_sources = _load_policy_sources(
        repo,
        git["commit"],
        extra_policies=all_extra_policies,
        policy_urls=all_policy_urls,
        exclude_dirs=exclude_dirs,
        discover_repo_policies=not use_strict,
    )
    privacy_sources = [s for s in policy_sources if s["kind"] == "privacy"]

    waivers_doc = json.loads(wp.read_text(encoding="utf-8")) if wp is not None else None
    secret = hmac_secret if hmac_secret is not None else os.environ.get("GRC_WAIVER_SECRET")
    waiver_map = _evaluate_waivers(waivers_doc, ref_today, hmac_secret=secret, require_sig=require_waiver_sig)

    blocking_verdicts = {"UNDISCLOSED_RUNTIME", "NO_POLICY_DOC", "NEGATED_CONTRADICTION", "NEEDS_REVIEW"}
    # PREEXISTING_BASELINE counts too, so a baseline regenerated with --baseline keeps its accepted gaps.
    baseline_verdicts = {r["vendor"]: r.get("verdict") for r in (baseline or {}).get("results", [])}
    baseline_blocking = {
        v for v, verdict in baseline_verdicts.items() if verdict in blocking_verdicts | {"PREEXISTING_BASELINE"}
    }

    vendors_in_code: dict[str, dict[str, Any]] = {}
    for occ in abom_data.get("host_occurrences", []):
        vendor = host_to_vendor(occ["host"])
        entry = vendors_in_code.setdefault(
            vendor,
            {"hosts": set(), "categories": set(), "regions": set(), "confidence": "high", "runtime": [], "other": [], "non_runtime": []},
        )
        entry["hosts"].add(occ["host"])
        entry["categories"].add(occ["category"])
        if occ.get("region"):
            entry["regions"].add(occ["region"])
        if occ["scope"] in {"runtime", "unknown"}:
            entry["runtime"].append(occ)
        elif occ["scope"] == "ci_automation":
            entry["other"].append(occ)
        else:
            entry["non_runtime"].append(occ)

    # Medium-confidence fallback: check ALL SDK refs (preferring runtime/unknown) even if a test-only host exists.
    for sdk, refs in abom_data.get("ai_sdks", {}).items():
        sdk_info = SDK_TO_VENDOR_INFO.get(sdk)
        if not sdk_info or not refs:
            continue
        vendor, sdk_category = sdk_info
        existing = vendors_in_code.get(vendor)
        if existing and existing["runtime"] and (sdk_category == "model_download" or sdk_category in existing["categories"]):
            continue
        rt_ref = next((r for r in refs if r.get("scope", "runtime") in {"runtime", "unknown"}), None)
        chosen = rt_ref or refs[0]
        scope_tag = chosen.get("scope", "runtime")
        entry = vendors_in_code.setdefault(
            vendor,
            {"hosts": set(), "categories": set(), "regions": set(), "confidence": "medium", "runtime": [], "other": [], "non_runtime": []},
        )
        if existing and rt_ref is None:
            continue
        entry["categories"].add(sdk_category)
        if existing is None:
            entry["confidence"] = "medium"
        entry["hosts"].add(sdk_host := f"sdk:{sdk} (env/default endpoint)")
        occ = {
            "host": sdk_host,
            "category": sdk_category,
            "file": chosen["file"],
            "line": chosen.get("line", 1),
            "sha256": chosen.get("sha256", ""),
            "line_sha256": chosen.get("line_sha256", ""),
            "scope": scope_tag,
            "confidence": "medium",
            "region": None,
        }
        if scope_tag in {"runtime", "unknown"}:
            entry["runtime"].append(occ)
        elif scope_tag == "ci_automation":
            entry["other"].append(occ)
        else:
            entry["non_runtime"].append(occ)

    vendor_results: list[dict[str, Any]] = []
    counts = {
        "DISCLOSED": 0,
        "DISCLOSED_BY_CATEGORY": 0,
        "MODEL_DOWNLOAD": 0,
        "UNKNOWN_HOST": 0,
        "FIRST_PARTY": 0,
        "BYOK_USER_CHOICE": 0,
        "WAIVED": 0,
        "WAIVED_NEGATED": 0,
        "PREEXISTING_BASELINE": 0,
        "INFO_SELF_HOSTED_OR_LIB": 0,
        "NEEDS_REVIEW": 0,
        "NEGATED_CONTRADICTION": 0,
        "UNDISCLOSED_RUNTIME": 0,
        "UNDISCLOSED_NON_RUNTIME": 0,
        "NO_POLICY_DOC": 0,
        "STALE_OR_OFFREPO": 0,
    }

    has_runtime_external_ai = False
    for vendor in sorted(vendors_in_code):
        info = vendors_in_code[vendor]
        has_runtime = len(info["runtime"]) > 0
        is_fp_or_byok = vendor in first_party or vendor in byok
        if has_runtime and not is_fp_or_byok and ({"ai_api", "ai_proxy"} & info["categories"]):
            has_runtime_external_ai = True
        rt_cites = sorted(info["runtime"], key=lambda o: 1 if o.get("category") == "model_download" else 0)
        sample_cites = (rt_cites + info["other"] + info["non_runtime"])[:4]

        aff_hits: list[dict[str, Any]] = []
        rev_hits: list[dict[str, Any]] = []
        neg_hits: list[dict[str, Any]] = []
        for ps in privacy_sources:
            aff, rev, neg = _classify_vendor_mentions(ps["text"], vendor)
            for src_list, dst_list in ((aff, aff_hits), (rev, rev_hits), (neg, neg_hits)):
                for item in src_list:
                    dst_list.append({
                        "policy": ps["label"], "policy_commit": ps.get("commit", "external"),
                        "line": item["line"], "sha256": ps["sha256"],
                        "line_sha256": item["line_sha256"], "alias": item["alias"],
                    })

        cat_hit = _find_category_disclosure(privacy_sources, info["categories"]) if (privacy_sources and not aff_hits) else None
        waivers_for_v = waiver_map.get(vendor, [])
        valid_waiver = next(
            (w for w in waivers_for_v if w["status"] == "VALID" and (w["scope"] in {"all", "runtime" if has_runtime else "non_runtime"})),
            None,
        )
        bad_waiver = next((w for w in waivers_for_v if w["status"] != "VALID"), None)

        if vendor in first_party:
            verdict = "FIRST_PARTY"
            note = "Configured as first-party vendor (INFO; not a third-party subprocessor)."
        elif vendor in byok:
            verdict = "BYOK_USER_CHOICE"
            note = "Configured as BYOK user-selected provider (INFO; user controls key & vendor relationship)."
        elif info["categories"] == {"model_download"}:
            verdict = "MODEL_DOWNLOAD"
            note = "Model weights/artifact download URL (does not imply user data or prompts are uploaded; verify license & provenance)."
        elif info["categories"] == {"unknown_host"} and vendor not in VENDOR_ALIASES:
            if aff_hits:
                verdict = "DISCLOSED"
                note = "External host referenced in code appears in policy text."
            else:
                verdict = "UNKNOWN_HOST"
                note = "Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service)."
        elif neg_hits and aff_hits and has_runtime:
            neg_waiver = valid_waiver if (valid_waiver and valid_waiver.get("allow_negated_override")) else None
            if neg_waiver is not None:
                verdict = "WAIVED_NEGATED"
                note = f"Reviewed exception overriding conflicting disclosure/denial (approved by {neg_waiver['approver']}, expires {neg_waiver['expires_at']}): {neg_waiver['justification']}"
            else:
                verdict = "NEEDS_REVIEW"
                note = "Possible internal policy contradiction: vendor appears in an affirmative disclosure and also in a direct denial; clarify policy wording or waive with allow_negated_override."
        elif neg_hits and has_runtime and not aff_hits:
            neg_waiver = valid_waiver if (valid_waiver and valid_waiver.get("allow_negated_override")) else None
            if neg_waiver is not None:
                verdict = "WAIVED_NEGATED"
                note = f"Reviewed exception overriding negation match (approved by {neg_waiver['approver']}, expires {neg_waiver['expires_at']}): {neg_waiver['justification']}"
            else:
                verdict = "NEGATED_CONTRADICTION"
                note = "Possible contradiction: policy wording appears to negate this vendor, yet runtime code references it."
        elif aff_hits:
            verdict = "DISCLOSED"
            note = "Vendor listed in table/list or clear affirmative disclosure (verify legal scope, retention, and regional terms)."
        elif rev_hits and has_runtime:
            neg_waiver = valid_waiver if (valid_waiver and valid_waiver.get("allow_negated_override")) else None
            if neg_waiver is not None:
                verdict = "WAIVED_NEGATED"
                note = f"Reviewed exception for ambiguous/qualified mention (approved by {neg_waiver['approver']}, expires {neg_waiver['expires_at']}): {neg_waiver['justification']}"
            else:
                verdict = "NEEDS_REVIEW"
                note = "Mention is ambiguous or contains a qualified negation (e.g., training/consent clause); move vendor to a clear subprocessor table/list or waive with allow_negated_override."
        elif valid_waiver is not None and (require_named or cat_hit is None):
            verdict = "WAIVED"
            note = f"Time-bound {valid_waiver['kind']} waiver approved by {valid_waiver['approver']} (expires {valid_waiver['expires_at']})."
        elif cat_hit is not None:
            verdict = "DISCLOSED_BY_CATEGORY"
            note = "Category-level disclosure matched (may satisfy GDPR Art.13(1)(e) phrasing; does not satisfy named-list contracts — use --require-named if needed)."
        elif not has_runtime:
            if proj_type in {"library", "self_hosted"} and not privacy_sources:
                verdict = "INFO_SELF_HOSTED_OR_LIB"
                note = f"project_type={proj_type}: deployer controls data & subprocessor disclosures (INFO only)."
            else:
                verdict = "UNDISCLOSED_NON_RUNTIME"
                note = "Only non-runtime, CI, or ambiguous-scope files reference host; confirm whether shipped in production."
        elif proj_type in {"library", "self_hosted"} and not privacy_sources:
            verdict = "INFO_SELF_HOSTED_OR_LIB"
            note = f"project_type={proj_type}: deployer controls data & subprocessor disclosures (INFO only)."
        elif not privacy_sources:
            verdict = "NO_POLICY_DOC"
            note = "Possible disclosure gap under GDPR Art.28(2)/(4) & Art.13(1)(e), SOC 2 CC9.2/CC2.3 (privacy: P6.1/P6.4/P1.1), ISO 27001 A.5.19-A.5.22, DPDP Sec.8/11(1)(b)/16 (May 2027): no canonical privacy/subprocessor policy found."
        else:
            verdict = "UNDISCLOSED_RUNTIME"
            note = "Possible disclosure gap under GDPR Art.28(2)/(4) & Art.13(1)(e), SOC 2 CC9.2/CC2.3 (privacy: P6.1/P6.4/P1.1), ISO 27001 A.5.19-A.5.22, DPDP Sec.8/11(1)(b)/16 (May 2027): runtime reference not disclosed by name or category."

        in_baseline = (verdict in blocking_verdicts and vendor in baseline_blocking) or (
            require_named
            and verdict == "DISCLOSED_BY_CATEGORY"
            and (vendor in baseline_blocking or baseline_verdicts.get(vendor) == verdict)
        )
        if in_baseline:
            verdict = "PREEXISTING_BASELINE"
            note = f"Pre-existing in baseline snapshot (suppressed by --baseline): {note}"

        if bad_waiver is not None and verdict in (blocking_verdicts | {"UNDISCLOSED_NON_RUNTIME"}):
            note += f" [Waiver rejected: {bad_waiver['status']} — {bad_waiver['reason']}]"

        if info["regions"]:
            note += f" Detected endpoint region(s): {', '.join(sorted(info['regions']))} (review DPDP Sec.16 / GDPR Ch.V)."

        counts[verdict] += 1
        vendor_results.append({
            "vendor": vendor,
            "hosts": sorted(info["hosts"]),
            "categories": sorted(info["categories"]),
            "regions": sorted(info["regions"]),
            "confidence": info["confidence"],
            "runtime_hits": len(info["runtime"]),
            "other_hits": len(info["other"]),
            "non_runtime_hits": len(info["non_runtime"]),
            "verdict": verdict,
            "note": note,
            "code_citations": [
                {
                    "git_commit": git["commit"],
                    "file": c["file"],
                    "line": c["line"],
                    "sha256": c["sha256"],
                    "line_sha256": c.get("line_sha256", ""),
                    "scope": c["scope"],
                    "host": c["host"],
                    "confidence": c.get("confidence", info["confidence"]),
                    "region": c.get("region"),
                }
                for c in sample_cites
            ],
            "policy_citations": (
                [aff_hits[0], neg_hits[0], *aff_hits[1:2]]
                if (aff_hits and neg_hits)
                else (aff_hits or neg_hits or rev_hits or ([cat_hit] if cat_hit else []))
            )[:3],
            "waiver": valid_waiver or bad_waiver,
        })

    for vendor in sorted(VENDOR_ALIASES):
        if vendor in vendors_in_code:
            continue
        for ps in privacy_sources:
            aff, _, _ = _classify_vendor_mentions(ps["text"], vendor)
            if aff:
                counts["STALE_OR_OFFREPO"] += 1
                vendor_results.append({
                    "vendor": vendor,
                    "hosts": [],
                    "categories": ["policy_only"],
                    "regions": [],
                    "confidence": "high",
                    "runtime_hits": 0,
                    "other_hits": 0,
                    "non_runtime_hits": 0,
                    "verdict": "STALE_OR_OFFREPO",
                    "note": "Disclosed in policy but not detected in repo code (may be off-repo SaaS or stale).",
                    "code_citations": [],
                    "policy_citations": [{
                        "policy": ps["label"], "policy_commit": ps.get("commit", "external"),
                        "line": aff[0]["line"], "sha256": ps["sha256"],
                        "line_sha256": aff[0]["line_sha256"], "alias": aff[0]["alias"],
                    }],
                    "waiver": None,
                })
                break

    contradictions = _check_prose_contradictions(policy_sources, evidence, has_runtime_external_ai)
    has_blocking = (
        counts["NEGATED_CONTRADICTION"]
        + counts["NEEDS_REVIEW"]
        + counts["UNDISCLOSED_RUNTIME"]
        + counts["NO_POLICY_DOC"]
        + (counts["DISCLOSED_BY_CATEGORY"] if require_named else 0)
    ) > 0

    return {
        "schema": "grc-agent.crosscheck/v3",
        "generated_at": now_utc.isoformat(timespec="seconds"),
        "tool_commit": tool_git["commit"],
        "repo_name": repo.name,
        "project_type": proj_type,
        "git_commit": git["commit"],
        "git_branch": git["branch"],
        "require_named": require_named,
        "regulatory_refs": REGULATORY_REFS,
        "first_party_vendors": sorted(first_party),
        "byok_providers": sorted(byok),
        "local_inference_count": len(abom_data.get("local_inference", [])),
        "excluded_dirs": format_excluded_dirs(repo, exclude_dirs),
        "skipped_large_files": abom_data.get("skipped_large_files", []),
        "policies_loaded": [
            {k: s[k] for k in ("label", "origin", "commit", "kind", "sha256", "fetched_at") if k in s}
            for s in policy_sources
        ],
        "waivers_file": str(wp) if wp is not None else None,
        "baseline_applied": baseline is not None,
        "summary": counts,
        "prose_contradictions": contradictions,
        "has_blocking_gaps": has_blocking,
        "results": vendor_results,
    }


def _format_code_cite(c: dict[str, Any]) -> str:
    lsha = c.get("line_sha256", "")[:8]
    hashes = f"f:`{c['sha256'][:8]}` l:`{lsha}`" if lsha else f"f:`{c['sha256'][:8]}`"
    return f"`{c['file']}:{c['line']}` ({hashes})"


def render_crosscheck_markdown(report: dict[str, Any]) -> str:
    s = report.get("summary", {})
    ex_dirs = report.get("excluded_dirs", [])
    ex_text = ", ".join(f"`{d}`" for d in ex_dirs) if ex_dirs else "`none`"
    lines = [
        f"# Policy ↔ Code ↔ Evidence Cross-Check — {report.get('repo_name', 'repository')}",
        "",
        "> **Scope & Honest Boundary:** Flags **possible disclosure gaps** only — never formal legal compliance verdicts. "
        "Calling a host does **not** prove personal data is sent; regional endpoints matter for cross-border review "
        "(DPDP Sec.16 / GDPR Ch.V); zero-retention and no-training terms are contractual and cannot be proven from code.",
        "",
        f"- **Project type:** `{report.get('project_type', 'saas')}` | **Target commit:** `{report.get('git_commit', 'non-git')}` (`{report.get('git_branch', 'unknown')}`) | **Tool commit:** `{report.get('tool_commit', 'non-git')}`",
        f"- **Generated (UTC):** `{report.get('generated_at', '')}`",
        f"- **Blocking gaps present:** `{report.get('has_blocking_gaps', False)}` | **Require named:** `{report.get('require_named', False)}` | **Baseline active:** `{report.get('baseline_applied', False)}`",
        f"- **Policies loaded:** {len(report.get('policies_loaded', []))} | **Waivers:** `{report.get('waivers_file') or 'none'}` | **Local inference refs:** `{report.get('local_inference_count', 0)}` | **Unscanned >1.5MB:** `{len(report.get('skipped_large_files', []))}` | **Excluded dirs:** {ex_text}",
        f"- **Regulatory hooks:** GDPR `Art.13(1)(e), Art.28(2)/(4), Ch.V` · SOC 2 `CC9.2, CC2.3` (privacy: `P6.1, P6.4, P1.1`) · ISO 27001 `A.5.19-A.5.22` · DPDP `Sec.8, Sec.11(1)(b), Sec.16` (main duties May 2027; notice: `Sec.5`)",
        f"- **Summary:** Disclosed `{s.get('DISCLOSED', 0)}` · By-category `{s.get('DISCLOSED_BY_CATEGORY', 0)}` · Model-DL `{s.get('MODEL_DOWNLOAD', 0)}` · Unknown host `{s.get('UNKNOWN_HOST', 0)}` · "
        f"First-party `{s.get('FIRST_PARTY', 0)}` · BYOK `{s.get('BYOK_USER_CHOICE', 0)}` · Waived `{s.get('WAIVED', 0)}` · Waived-neg `{s.get('WAIVED_NEGATED', 0)}` · "
        f"Baseline `{s.get('PREEXISTING_BASELINE', 0)}` · Self-hosted/Lib `{s.get('INFO_SELF_HOSTED_OR_LIB', 0)}` · "
        f"Needs review `{s.get('NEEDS_REVIEW', 0)}` · Negated `{s.get('NEGATED_CONTRADICTION', 0)}` · Undisclosed RT `{s.get('UNDISCLOSED_RUNTIME', 0)}` · "
        f"Non-RT `{s.get('UNDISCLOSED_NON_RUNTIME', 0)}` · No policy `{s.get('NO_POLICY_DOC', 0)}` · Policy-only `{s.get('STALE_OR_OFFREPO', 0)}`",
        "",
        "## Vendor & Sink Disclosure Matrix",
        "",
        "| Vendor | Verdict | Conf | RT / Oth / Non-RT | Code Evidence (file:line, file/line hash) | Policy Evidence | Note |",
        "| :--- | :--- | :---: | :---: | :--- | :--- | :--- |",
    ]
    for r in report.get("results", []):
        cc = "<br>".join(_format_code_cite(c) for c in r.get("code_citations", [])[:2]) or "—"
        pc = "<br>".join(
            f"`{p['policy']}:{p['line']}` (`{p['sha256'][:8]}`)"
            for p in r.get("policy_citations", [])[:2]
        ) or "—"
        note_cell = str(r["note"]).replace("|", "\\|")
        lines.append(
            f"| `{r['vendor']}` | `{r['verdict']}` | `{r.get('confidence', 'high')}` | "
            f"{r['runtime_hits']}/{r.get('other_hits', 0)}/{r['non_runtime_hits']} | "
            f"{cc} | {pc} | {note_cell} |"
        )
    if not report.get("results"):
        lines.append("| — | — | — | 0/0/0 | — | — | No external AI/proxy/telemetry hosts matched. |")

    skipped = report.get("skipped_large_files", [])
    if skipped:
        lines.extend(["", "## Unscanned Large Files (>1.5 MB)", ""])
        for sf in skipped[:50]:
            lines.append(f"- `{sf}`")

    contras = report.get("prose_contradictions", [])
    if contras:
        lines.extend([
            "",
            "## Prose Claim Contradictions (Human Review)",
            "",
            "| Check | Policy Citation | Matched Phrase | Warning |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for c in contras:
            msg_cell = str(c["message"]).replace("|", "\\|")
            lines.append(
                f"| `{c['check_id']}` | `{c['policy_file']}:{c['policy_line']}` (`{c['policy_sha256'][:8]}`) | "
                f"`{c['matched_phrase']}` | {msg_cell} |"
            )
    lines.append("")
    return "\n".join(lines)
