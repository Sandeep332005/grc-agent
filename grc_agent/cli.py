"""Command-line interface for grc-agent (offline, read-only Step 0 GRC pre-audit tool)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .abom import diff_abom, generate_abom, render_abom_diff_markdown, render_abom_markdown
from .claims import check_claims, init_claims, render_claims_markdown
from .collect import collect_evidence, load_catalog
from .crosscheck import render_crosscheck_markdown, run_crosscheck
from .helpers import (
    diff_evidence,
    draft_questionnaire_answers,
    export_risk_register_csv,
    render_diff_markdown,
    render_questionnaire_markdown,
)
from .ledger import append_ledger, render_ledger_markdown, verify_ledger
from .report import build_oscal_assessment, build_sarif, render_audit_markdown, render_trust_brief
from .scope import discover_scope
from .validate import validate_findings


EXIT_POLICY_BLOCK = 10  # Distinct from argparse usage errors (exit code 2)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_text(path: Path | None, content: str) -> None:
    if path is None:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path: Path | None, obj: Any) -> None:
    _write_text(path, json.dumps(obj, indent=2) + "\n")


def _repo_rel_ignore_files(repo_r: Path, config_path: Path | None, waivers_path: Path | None) -> set[str]:
    """Return repo-relative posix paths of custom config/waiver governance files so ABOM never scans them as code."""
    paths: list[Path] = []
    for p in (config_path, waivers_path):
        if p is not None:
            paths.append(p)
    cfg_file = config_path if (config_path and config_path.is_file()) else ((repo_r / ".crosscheck.json") if (repo_r / ".crosscheck.json").is_file() else None)
    if cfg_file is not None:
        try:
            cfg = _read_json(cfg_file)
            if isinstance(cfg, dict) and cfg.get("waivers_file"):
                w = Path(str(cfg["waivers_file"]))
                paths.append(w if w.is_absolute() else (repo_r / w))
        except (ValueError, OSError):
            pass
    rel_set: set[str] = set()
    for p in paths:
        try:
            pr = p.resolve()
            if repo_r in pr.parents:
                rel_set.add(pr.relative_to(repo_r).as_posix())
        except OSError:
            continue
    return rel_set


def cmd_scope(args: argparse.Namespace) -> int:
    scope = discover_scope(Path(args.repo), changed_only=args.changed_only)
    if args.json:
        _write_json(Path(args.output) if args.output else None, scope)
    else:
        s = scope["surfaces"]
        lines = [
            f"Repo: {scope['repo_name']} ({scope['git']['commit'][:12]} / {scope['git']['branch']})",
            f"Files scanned: {scope['total_files_scanned']}",
            f"Languages: {', '.join(scope['languages']) or 'none'}",
            f"AI SDKs: {', '.join(scope['ai_sdks_detected']) or 'none'}",
            "Surfaces: " + ", ".join(f"{k}={len(v)}" for k, v in s.items()),
        ]
        _write_text(Path(args.output) if args.output else None, "\n".join(lines))
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    ev = collect_evidence(
        Path(args.repo),
        catalog_path=Path(args.catalog) if args.catalog else None,
        changed_only=args.changed_only,
    )
    _write_json(Path(args.output) if args.output else None, ev)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    evidence = _read_json(Path(args.evidence))
    findings_raw = _read_json(Path(args.findings))
    findings = findings_raw.get("findings", findings_raw) if isinstance(findings_raw, dict) else findings_raw
    if not isinstance(findings, list):
        sys.stderr.write("Error: findings JSON must be a list or an object with a 'findings' list.\n")
        return 1
    result = validate_findings(Path(args.repo), evidence, findings)
    _write_json(Path(args.output) if args.output else None, result)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    evidence = _read_json(Path(args.evidence))
    validated = _read_json(Path(args.validated)) if args.validated else None
    out = Path(args.output) if args.output else None
    if args.format == "md":
        _write_text(out, render_audit_markdown(evidence, validated=validated))
    elif args.format == "trust":
        _write_text(out, render_trust_brief(evidence))
    elif args.format == "oscal":
        _write_json(out, build_oscal_assessment(evidence))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    repo_r = repo.resolve()
    if not repo_r.is_dir():
        raise FileNotFoundError(f"Repository path not found: {repo}")
    out_dir = Path(args.out).resolve()
    if out_dir == repo_r or out_dir in repo_r.parents:
        raise ValueError(f"Output directory '{out_dir}' cannot be or contain repository '{repo_r}'.")
    out_dir.mkdir(parents=True, exist_ok=True)
    ex_dirs = {out_dir}
    ev = collect_evidence(
        repo,
        catalog_path=Path(args.catalog) if args.catalog else None,
        changed_only=args.changed_only,
        exclude_dirs=ex_dirs,
    )
    validated = _read_json(Path(args.validated)) if args.validated else None
    cfg_p = Path(args.config) if args.config else None
    w_p = Path(args.waivers) if args.waivers else None
    ig_files = _repo_rel_ignore_files(repo_r, cfg_p, w_p)
    abom = generate_abom(repo, exclude_dirs=ex_dirs, ignore_files=ig_files)
    xcheck = run_crosscheck(
        repo,
        evidence=ev,
        abom=abom,
        waivers_path=w_p,
        config_path=cfg_p,
        exclude_dirs=ex_dirs,
    )

    _write_json(out_dir / "evidence.json", ev)
    _write_text(out_dir / "audit-report.md", render_audit_markdown(ev, validated=validated))
    _write_text(out_dir / "trust-brief.md", render_trust_brief(ev))
    _write_json(out_dir / "assessment-results.json", build_oscal_assessment(ev))
    _write_json(out_dir / "abom.json", abom)
    _write_text(out_dir / "abom.md", render_abom_markdown(abom))
    _write_json(out_dir / "crosscheck.json", xcheck)
    _write_text(out_dir / "crosscheck.md", render_crosscheck_markdown(xcheck))
    _write_json(out_dir / "grc-agent.sarif", build_sarif(evidence=ev, crosscheck=xcheck, version=__version__))
    export_risk_register_csv(ev, out_dir / "risk-register.csv")

    c = ev["summary"]
    sys.stdout.write(
        f"grc-agent audit complete ({ev['elapsed_ms']} ms, {ev['scope']['total_files_scanned']} files): "
        f"PASS={c['PASS']} PARTIAL={c['PARTIAL']} FAIL={c['FAIL']} UNKNOWN={c['UNKNOWN']}\n"
        f"Outputs written to: {out_dir}\n"
    )
    if args.fail_on_fail and c["FAIL"] > 0:
        return EXIT_POLICY_BLOCK
    return 0


def cmd_questionnaire(args: argparse.Namespace) -> int:
    q_path = Path(args.questions)
    questions = [
        line.strip()
        for line in q_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    evidence = _read_json(Path(args.evidence))
    catalog = load_catalog(Path(args.catalog)) if args.catalog else None
    draft = draft_questionnaire_answers(questions, evidence, catalog=catalog)
    _write_text(Path(args.output) if args.output else None, render_questionnaire_markdown(draft))
    if args.json_out:
        _write_json(Path(args.json_out), draft)
    return 0


def cmd_risk_register(args: argparse.Namespace) -> int:
    evidence = _read_json(Path(args.evidence))
    out = Path(args.output) if args.output else None
    csv_text = export_risk_register_csv(evidence, out)
    if out is None:
        sys.stdout.write(csv_text)
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    old_ev = _read_json(Path(args.old_evidence))
    new_ev = _read_json(Path(args.new_evidence))
    result = diff_evidence(old_ev, new_ev)
    _write_text(Path(args.output) if args.output else None, render_diff_markdown(result))
    if args.json_out:
        _write_json(Path(args.json_out), result)
    if args.fail_on_regression and result["has_regression"]:
        return EXIT_POLICY_BLOCK
    return 0


def cmd_abom(args: argparse.Namespace) -> int:
    abom = generate_abom(Path(args.repo))
    if args.diff:
        old_abom = _read_json(Path(args.diff))
        d = diff_abom(old_abom, abom)
        if args.output:
            _write_json(Path(args.output), d)
        _write_text(Path(args.md_out) if args.md_out else None, render_abom_diff_markdown(d))
        if args.fail_on_escalation and d["has_risk_escalation"]:
            return EXIT_POLICY_BLOCK
        return 0
    _write_json(Path(args.output) if args.output else None, abom)
    if args.md_out:
        _write_text(Path(args.md_out), render_abom_markdown(abom))
    return 0


def cmd_claims_init(args: argparse.Namespace) -> int:
    evidence = _read_json(Path(args.evidence))
    doc = init_claims(evidence, source=args.source)
    _write_json(Path(args.output) if args.output else None, doc)
    return 0


def cmd_claims_check(args: argparse.Namespace) -> int:
    claims_doc = _read_json(Path(args.claims))
    evidence = _read_json(Path(args.evidence))
    result = check_claims(claims_doc, evidence)
    _write_text(Path(args.output) if args.output else None, render_claims_markdown(result))
    if args.json_out:
        _write_json(Path(args.json_out), result)
    if args.fail_on_broken and result["has_broken_claims"]:
        return EXIT_POLICY_BLOCK
    return 0


def cmd_ledger_append(args: argparse.Namespace) -> int:
    evidence = _read_json(Path(args.evidence))
    entry = append_ledger(evidence, Path(args.ledger))
    _write_json(None, entry)
    return 0


def cmd_crosscheck(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    repo_r = repo.resolve()
    ex_dirs = {Path(d).resolve() for d in (args.exclude_dir or [])}
    # This run's own baseline/output files may name vendors; excluding them stops self-reporting.
    for own in (args.baseline, args.output):
        own_p = Path(own).resolve() if own else None
        if own_p and repo_r in own_p.parents and not (ex_dirs & set(own_p.parents)):
            ex_dirs.add(own_p)
    cfg_p = Path(args.config) if args.config else None
    w_p = Path(args.waivers) if args.waivers else None
    ig_files = _repo_rel_ignore_files(repo_r, cfg_p, w_p)
    ev = _read_json(Path(args.evidence)) if args.evidence else collect_evidence(repo, exclude_dirs=ex_dirs)
    abom = _read_json(Path(args.abom)) if args.abom else generate_abom(repo, exclude_dirs=ex_dirs, ignore_files=ig_files)
    extra_p = [Path(p) for p in (args.policy or [])]
    baseline = _read_json(Path(args.baseline)) if args.baseline else None
    rep = run_crosscheck(
        repo,
        evidence=ev,
        abom=abom,
        extra_policies=extra_p,
        policy_urls=args.policy_url or [],
        waivers_path=w_p,
        config_path=cfg_p,
        project_type=args.project_type,
        first_party_vendors=args.first_party or [],
        byok_providers=args.byok or [],
        baseline=baseline,
        require_waiver_sig=args.require_waiver_sig,
        require_named=args.require_named,
        strict_policy_paths=args.strict_policy_paths,
        allow_config_policy_urls=args.allow_config_policy_urls,
        exclude_dirs=ex_dirs,
    )
    if args.output:
        _write_json(Path(args.output), rep)
    if args.sarif_out:
        _write_json(Path(args.sarif_out), build_sarif(evidence=ev, crosscheck=rep, version=__version__))
    _write_text(Path(args.md_out) if args.md_out else None, render_crosscheck_markdown(rep))
    if args.fail_on_undisclosed and rep["has_blocking_gaps"]:
        return EXIT_POLICY_BLOCK
    return 0


def cmd_ledger_verify(args: argparse.Namespace) -> int:
    ver = verify_ledger(Path(args.ledger), window_days=args.window_days)
    if args.json:
        _write_json(None, ver)
    else:
        _write_text(None, render_ledger_markdown(ver))
    return 0 if ver["valid"] else EXIT_POLICY_BLOCK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="grc-agent",
        description="Zero-dependency, offline, read-only Step 0 GRC pre-audit & human-accelerator toolkit.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("scope", help="Discover repo surfaces and AI SDKs.")
    sp.add_argument("repo")
    sp.add_argument("--changed-only", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("-o", "--output")
    sp.set_defaults(func=cmd_scope)

    cp = sub.add_parser("collect", help="Collect SHA-256-cited deterministic evidence JSON.")
    cp.add_argument("repo")
    cp.add_argument("--catalog")
    cp.add_argument("--changed-only", action="store_true")
    cp.add_argument("-o", "--output")
    cp.set_defaults(func=cmd_collect)

    vp = sub.add_parser("validate", help="Anti-hallucination gate verifying AI findings against live SHA-256, line bounds, and excerpts.")
    vp.add_argument("repo")
    vp.add_argument("--evidence", required=True)
    vp.add_argument("--findings", required=True)
    vp.add_argument("-o", "--output")
    vp.set_defaults(func=cmd_validate)

    rp = sub.add_parser("report", help="Render audit markdown, redacted trust brief, or OSCAL JSON.")
    rp.add_argument("evidence")
    rp.add_argument("--validated")
    rp.add_argument("--format", choices=("md", "trust", "oscal"), default="md")
    rp.add_argument("-o", "--output")
    rp.set_defaults(func=cmd_report)

    ap = sub.add_parser("audit", help="One-command Step 0 audit writing evidence, reports, ABOM, OSCAL, and CSV outputs.")
    ap.add_argument("repo")
    ap.add_argument("--out", default="grc-audit-out")
    ap.add_argument("--catalog")
    ap.add_argument("--config", help="Path to .crosscheck.json for the bundled crosscheck step.")
    ap.add_argument("--waivers", help="Path to grc-waivers.json for the bundled crosscheck step.")
    ap.add_argument("--changed-only", action="store_true")
    ap.add_argument("--validated")
    ap.add_argument("--fail-on-fail", action="store_true", help="Exit 10 if any control has status FAIL.")
    ap.set_defaults(func=cmd_audit)

    qp = sub.add_parser("questionnaire", help="Draft conservative evidence-grounded security questionnaire responses.")
    qp.add_argument("questions", help="Text file with one buyer question per line.")
    qp.add_argument("--evidence", required=True)
    qp.add_argument("--catalog")
    qp.add_argument("-o", "--output")
    qp.add_argument("--json-out")
    qp.set_defaults(func=cmd_questionnaire)

    rrp = sub.add_parser("risk-register", help="Export spreadsheet/Jira-ready risk register CSV.")
    rrp.add_argument("evidence")
    rrp.add_argument("-o", "--output")
    rrp.set_defaults(func=cmd_risk_register)

    dp = sub.add_parser("diff", help="Diff two evidence JSON snapshots to catch regressions and hash drift.")
    dp.add_argument("old_evidence")
    dp.add_argument("new_evidence")
    dp.add_argument("-o", "--output")
    dp.add_argument("--json-out")
    dp.add_argument("--fail-on-regression", action="store_true")
    dp.set_defaults(func=cmd_diff)

    abp = sub.add_parser("abom", help="Generate Agent Bill of Materials (ABOM) or diff capability escalations.")
    abp.add_argument("repo")
    abp.add_argument("-o", "--output")
    abp.add_argument("--md-out")
    abp.add_argument("--diff", help="Compare against baseline abom.json.")
    abp.add_argument("--fail-on-escalation", action="store_true", help="Exit 10 if ABOM diff detects risk escalation.")
    abp.set_defaults(func=cmd_abom)

    clp = sub.add_parser("claims", help="Claim-Lock: bind policy/questionnaire promises to controls and file hashes.")
    clsub = clp.add_subparsers(dest="claims_cmd", required=True)

    clip = clsub.add_parser("init", help="Create starter claims.json from PASS/PARTIAL controls.")
    clip.add_argument("evidence")
    clip.add_argument("--source", default="snapshot")
    clip.add_argument("-o", "--output")
    clip.set_defaults(func=cmd_claims_init)

    clcp = clsub.add_parser("check", help="Check live evidence against locked claims.json.")
    clcp.add_argument("claims")
    clcp.add_argument("--evidence", required=True)
    clcp.add_argument("-o", "--output")
    clcp.add_argument("--json-out")
    clcp.add_argument("--fail-on-broken", action="store_true", help="Exit 10 if any locked claim is broken.")
    clcp.set_defaults(func=cmd_claims_check)

    lgp = sub.add_parser("ledger", help="Append-only hash-chained compliance ledger for continuous observation windows.")
    lgsub = lgp.add_subparsers(dest="ledger_cmd", required=True)

    lgap = lgsub.add_parser("append", help="Append an evidence snapshot to the JSONL hash chain.")
    lgap.add_argument("evidence")
    lgap.add_argument("--ledger", default="grc-ledger.jsonl")
    lgap.set_defaults(func=cmd_ledger_append)

    lgvp = lgsub.add_parser("verify", help="Verify ledger chain integrity and compute window pass-rates.")
    lgvp.add_argument("ledger")
    lgvp.add_argument("--window-days", type=int, default=90)
    lgvp.add_argument("--json", action="store_true")
    lgvp.set_defaults(func=cmd_ledger_verify)

    xcp = sub.add_parser("crosscheck", help="Cross-check code hosts/proxies/telemetry & claims against privacy/subprocessor docs.")
    xcp.add_argument("repo")
    xcp.add_argument("--evidence", help="Optional pre-computed evidence.json.")
    xcp.add_argument("--abom", help="Optional pre-computed abom.json.")
    xcp.add_argument("--policy", action="append", help="External policy file (.md/.txt/.html); repeatable.")
    xcp.add_argument("--policy-url", action="append", help="Opt-in https:// Trust Center/policy URL; repeatable.")
    xcp.add_argument("--waivers", help="Path to grc-waivers.json (auto-discovered at repo root if present).")
    xcp.add_argument("--config", help="Path to .crosscheck.json config (auto-discovered at repo root if present).")
    xcp.add_argument("--project-type", choices=("saas", "library", "self_hosted"), help="Repo deployment model (only saas fails on NO_POLICY_DOC).")
    xcp.add_argument("--first-party", action="append", help="First-party vendor ID (INFO only); repeatable.")
    xcp.add_argument("--byok", action="append", help="BYOK user-choice provider ID (INFO only); repeatable.")
    xcp.add_argument("--baseline", help="Prior crosscheck.json baseline; fails only on new blocking vendors.")
    xcp.add_argument("--require-named", action="store_true", help="Treat category-only disclosures (DISCLOSED_BY_CATEGORY) as blocking.")
    xcp.add_argument("--strict-policy-paths", action="store_true", help="Load only --policy and config policy_files (disable repo auto-discovery).")
    xcp.add_argument("--allow-config-policy-urls", action="store_true", help="Opt-in to fetch policy_urls listed inside config JSON.")
    xcp.add_argument("--exclude-dir", action="append", help="Directory to exclude from scanning (e.g. custom out-dir); repeatable.")
    xcp.add_argument("--require-waiver-sig", action="store_true", help="Require valid hmac_sha256 using GRC_WAIVER_SECRET.")
    xcp.add_argument("-o", "--output", help="Write JSON report to path.")
    xcp.add_argument("--sarif-out", help="Write SARIF 2.1.0 report for GitHub Code Scanning.")
    xcp.add_argument("--md-out", help="Write Markdown report to path (defaults to stdout).")
    xcp.add_argument("--fail-on-undisclosed", action="store_true", help="Exit 10 on blocking policy gaps (distinct from argparse exit 2).")
    xcp.set_defaults(func=cmd_crosscheck)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
