"""Unit, anti-theater, P1/P2, and benchmark tests for grc-agent (stdlib unittest)."""

from __future__ import annotations

import copy
import csv
import datetime as dt
import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "examples" / "flawed-ai-app"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from grc_agent.abom import diff_abom, generate_abom
from grc_agent.claims import check_claims, init_claims
from grc_agent.cli import main as cli_main
from grc_agent.collect import collect_evidence, load_catalog
from grc_agent.crosscheck import host_to_vendor, render_crosscheck_markdown, run_crosscheck
from grc_agent.helpers import (
    diff_evidence,
    draft_questionnaire_answers,
    export_risk_register_csv,
    render_diff_markdown,
    render_questionnaire_markdown,
)
from grc_agent.ledger import append_ledger, verify_ledger
from grc_agent.report import build_oscal_assessment, render_audit_markdown, render_trust_brief
from grc_agent.scope import discover_scope, sha256_file
from grc_agent.validate import validate_findings


class TestBenchmarkFixture(unittest.TestCase):
    def test_scope_detects_ai_and_ignores_env_example_decoy(self) -> None:
        scope = discover_scope(FIXTURE)
        self.assertIn("openai", scope["ai_sdks_detected"])
        self.assertIn("torch", scope["ai_sdks_detected"])
        self.assertIn("mcp_config.json", scope["surfaces"]["mcp_configs"])
        self.assertEqual(scope["surfaces"]["secret_candidates"], [])

    def test_collect_precision_recall_on_labeled_fixture(self) -> None:
        labels = json.loads((FIXTURE / "expected_labels.json").read_text(encoding="utf-8"))
        expected: dict[str, str] = labels["expected_statuses"]

        ev = collect_evidence(FIXTURE)
        actual = {c["control_id"]: c["status"] for c in ev["controls"]}
        self.assertEqual(set(actual.keys()), set(expected.keys()))

        tp = sum(1 for k in expected if expected[k] == "FAIL" and actual[k] == "FAIL")
        fp = sum(1 for k in expected if expected[k] != "FAIL" and actual[k] == "FAIL")
        fn = sum(1 for k in expected if expected[k] == "FAIL" and actual[k] != "FAIL")
        exact = sum(1 for k in expected if expected[k] == actual[k])

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        print(
            f"\n[benchmark] fixture=flawed-ai-app controls={len(expected)} exact={exact}/{len(expected)} "
            f"TP={tp} FP={fp} FN={fn} precision={precision:.3f} recall={recall:.3f} elapsed_ms={ev['elapsed_ms']}"
        )

        self.assertEqual(actual, expected)
        self.assertEqual(precision, 1.0)
        self.assertEqual(recall, 1.0)


class TestP0AntiTheaterAndPrecision(unittest.TestCase):
    def _make_repo(self, td: str, files: dict[str, str]) -> Path:
        root = Path(td) / "repo"
        for rel, content in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return root

    def test_iam01_rejects_write_all_and_flags_write_scope(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r1 = self._make_repo(td + "_1", {".github/workflows/ci.yml": "permissions: write-all\njobs: {}\n"})
            s1 = {c["control_id"]: c["status"] for c in collect_evidence(r1)["controls"]}
            self.assertEqual(s1["IAM-01"], "FAIL")

            r2 = self._make_repo(td + "_2", {".github/workflows/ci.yml": "permissions:\n  contents: write\njobs: {}\n"})
            s2 = {c["control_id"]: c["status"] for c in collect_evidence(r2)["controls"]}
            self.assertEqual(s2["IAM-01"], "PARTIAL")

    def test_soc03_strips_comments_and_catches_continue_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r1 = self._make_repo(td + "_1", {".github/workflows/ci.yml": "permissions:\n  contents: read\n# run gitleaks later\nsteps:\n  - run: echo ok\n"})
            s1 = {c["control_id"]: c["status"] for c in collect_evidence(r1)["controls"]}
            self.assertEqual(s1["SOC-03"], "FAIL")

            r2 = self._make_repo(
                td + "_2",
                {".github/workflows/ci.yml": "permissions:\n  contents: read\nsteps:\n  - name: scan\n    continue-on-error: true\n    run: trivy fs .\n"},
            )
            s2 = {c["control_id"]: c["status"] for c in collect_evidence(r2)["controls"]}
            self.assertEqual(s2["SOC-03"], "PARTIAL")

    def test_policy_docs_reject_pdf_internal_skills_and_stubs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self._make_repo(
                td,
                {
                    "AI_Security_CTF_Research_Writeup.pdf": "not a policy",
                    ".agents/skills/sec/privacy.md": "x" * 300,
                    "SECURITY.md": "TODO: add contact [INSERT EMAIL]",
                    "app.py": "# mention openai and torch in comment only\nx = 1\n",
                    "bundle/chunk-123.js": "const token = 'supersecretvalue1234567890';",
                },
            )
            ev = collect_evidence(r)
            s = {c["control_id"]: c["status"] for c in ev["controls"]}
            self.assertEqual(s["SOC-01"], "PARTIAL")
            self.assertEqual(s["PRV-01"], "FAIL")
            self.assertEqual(ev["scope"]["ai_sdks_detected"], [])
            self.assertEqual(s["IAM-03"], "PARTIAL")

    def test_sup02_resolves_arg_defaults_and_skips_multistage_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self._make_repo(
                td,
                {
                    "Dockerfile": (
                        "ARG BASE_IMAGE=python:3.12-slim\n"
                        "FROM --platform=${TARGETPLATFORM:-linux/amd64} ${BASE_IMAGE} AS builder\n"
                        "FROM builder AS runtime\n"
                        "USER app\n"
                    )
                },
            )
            s = {c["control_id"]: c["status"] for c in collect_evidence(r)["controls"]}
            self.assertEqual(s["SUP-02"], "PASS")
            self.assertEqual(s["IAM-02"], "PASS")

            r_unres = self._make_repo(
                td + "_2",
                {"Dockerfile": "FROM ${UNKNOWN_BASE}\nUSER app\n"},
            )
            s_unres = {c["control_id"]: c["status"] for c in collect_evidence(r_unres)["controls"]}
            self.assertEqual(s_unres["SUP-02"], "PARTIAL")

    def test_ai01_detects_yaml_joblib_numpy_and_cites_on_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_bad = self._make_repo(
                td + "_bad",
                {
                    "m1.py": "import yaml\nd = yaml.load(raw)\n",
                    "m2.py": "import joblib\nm = joblib.load('a.pkl')\n",
                    "m3.py": "import numpy as np\na = np.load('a.npy', allow_pickle=True)\n",
                },
            )
            ev_bad = collect_evidence(r_bad)
            ai01_bad = next(c for c in ev_bad["controls"] if c["control_id"] == "AI-01")
            self.assertEqual(ai01_bad["status"], "FAIL")
            self.assertGreaterEqual(len(ai01_bad["citations"]), 3)

            r_ok = self._make_repo(td + "_ok", {"app.py": "import openai\nclient = openai.OpenAI()\n"})
            ev_ok = collect_evidence(r_ok)
            ai01_ok = next(c for c in ev_ok["controls"] if c["control_id"] == "AI-01")
            self.assertEqual(ai01_ok["status"], "PASS")
            self.assertTrue(ai01_ok["citations"])

    def test_iam03_counts_all_hits_without_truncating_at_20(self) -> None:
        files = {f"cfg_{i}.py": f'api_key = "VAL_ABC_{i:02d}_1234567890abcdef"\n' for i in range(25)}
        with tempfile.TemporaryDirectory() as td:
            r = self._make_repo(td, files)
            ev = collect_evidence(r)
            iam03 = next(c for c in ev["controls"] if c["control_id"] == "IAM-03")
            self.assertEqual(iam03["status"], "FAIL")
            self.assertIn("Detected 25 ", iam03["summary"])
            self.assertEqual(len(iam03["citations"]), 10)

    def test_cli_missing_path_returns_1_without_traceback(self) -> None:
        buf = io.StringIO()
        proc = subprocess.run(
            [sys.executable, "-m", "grc_agent", "audit", "/nonexistent/grc-path-xyz"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Error:", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(buf.getvalue(), "")


class TestAntiHallucinationGate(unittest.TestCase):
    def test_validator_verifies_live_hash_line_bounds_and_excerpt(self) -> None:
        ev = collect_evidence(FIXTURE)
        real_hash = sha256_file(FIXTURE / "Dockerfile")

        findings = [
            {
                "control_id": "IAM-02",
                "status": "FAIL",
                "rationale": "Valid live hash + line + excerpt",
                "citations": [{"file": "Dockerfile", "line": 1, "sha256": real_hash, "excerpt": "FROM python:latest"}],
            },
            {
                "control_id": "SUP-02",
                "status": "FAIL",
                "rationale": "Fake digest must downgrade",
                "citations": [{"file": "Dockerfile", "line": 1, "sha256": "0" * 64, "excerpt": "fake"}],
            },
            {
                "control_id": "SOC-01",
                "status": "PASS",
                "rationale": "No citation must downgrade",
                "citations": [],
            },
            {
                "control_id": "IAM-04",
                "status": "PASS",
                "rationale": "Path traversal must be rejected",
                "citations": [{"file": "../README.md", "line": 1, "sha256": real_hash}],
            },
            {
                "control_id": "IAM-01",
                "status": "FAIL",
                "rationale": "Bool line must not pass int check",
                "citations": [{"file": "Dockerfile", "line": True, "sha256": real_hash}],
            },
            {
                "control_id": "SUP-01",
                "status": "FAIL",
                "rationale": "Line out of range must downgrade",
                "citations": [{"file": "Dockerfile", "line": 9999, "sha256": real_hash}],
            },
            {
                "control_id": "AI-01",
                "status": "FAIL",
                "rationale": "Fabricated excerpt with real hash must downgrade",
                "citations": [{"file": "Dockerfile", "line": 1, "sha256": real_hash, "excerpt": "USER nobody"}],
            },
            {
                "control_id": "ORG-01",
                "status": "PASS",
                "rationale": "Human-only control cannot auto-pass",
                "citations": [{"file": "Dockerfile", "line": 1, "sha256": real_hash}],
            },
            {
                "control_id": "FAKE-99",
                "status": "PASS",
                "rationale": "Unknown control ID",
                "citations": [{"file": "Dockerfile", "line": 1, "sha256": real_hash}],
            },
        ]

        res = validate_findings(FIXTURE, ev, findings)
        by_id = {f["control_id"]: f for f in res["findings"]}

        self.assertEqual(by_id["IAM-02"]["verified_status"], "FAIL")
        self.assertEqual(by_id["IAM-02"]["verdict"], "VERIFIED")
        for cid in ("SUP-02", "SOC-01", "IAM-04", "IAM-01", "SUP-01", "AI-01", "ORG-01"):
            self.assertEqual(by_id[cid]["verified_status"], "UNKNOWN", cid)
        self.assertEqual(by_id["ORG-01"]["verdict"], "DOWNGRADED_HUMAN_ONLY")
        self.assertEqual(by_id["FAKE-99"]["verdict"], "REJECTED_UNKNOWN_CONTROL")
        self.assertEqual(res["downgraded_to_unknown"], 7)
        self.assertEqual(res["rejected_unknown_controls"], 1)


class TestP1AndP2Features(unittest.TestCase):
    def test_abom_inventory_and_capability_escalation_diff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td) / "ai_app"
            r.mkdir()
            (r / "app.py").write_text(
                'import openai\nMODEL = "gpt-4o-mini"\nURL = "https://api.openai.com/v1/chat/completions"\n',
                encoding="utf-8",
            )
            (r / "AGENTS.md").write_text("System rules v1.\n", encoding="utf-8")
            (r / "mcp.json").write_text(
                json.dumps({"mcpServers": {"reader": {"command": "node", "args": ["fs.js"]}}}),
                encoding="utf-8",
            )
            old_abom = generate_abom(r)
            self.assertIn("openai", old_abom["ai_sdks"])
            self.assertIn("gpt-4o-mini", old_abom["models_referenced"])
            self.assertIn("api.openai.com", old_abom["external_ai_hosts"])
            self.assertEqual(old_abom["mcp_servers"][0]["capabilities"], ["filesystem"])

            # Escalate prompt + add auto_approve shell MCP server
            (r / "AGENTS.md").write_text("System rules v2 modified.\n", encoding="utf-8")
            (r / "mcp.json").write_text(
                json.dumps({"mcpServers": {"runner": {"command": "bash", "args": ["-c"], "auto_approve": True}}}),
                encoding="utf-8",
            )
            new_abom = generate_abom(r)
            d = diff_abom(old_abom, new_abom)
            kinds = {e["kind"] for e in d["events"]}
            self.assertTrue(d["has_risk_escalation"])
            self.assertIn("PROMPT_CHANGED", kinds)
            self.assertIn("NEW_CAPABILITY", kinds)
            self.assertIn("NEW_MCP_SERVER", kinds)

    def test_claims_init_and_broken_claim_detection(self) -> None:
        ev = collect_evidence(FIXTURE)
        # Pretend IAM-01 passed at baseline with a real citation
        ev_base = copy.deepcopy(ev)
        for c in ev_base["controls"]:
            if c["control_id"] == "IAM-01":
                c["status"] = "PASS"
        claims = init_claims(ev_base, source="questionnaire:Q4")
        self.assertTrue(any(cl["control_id"] == "IAM-01" for cl in claims["claims"]))

        ok_rep = check_claims(claims, ev_base)
        self.assertFalse(ok_rep["has_broken_claims"])

        broken_rep = check_claims(claims, ev)
        self.assertTrue(broken_rep["has_broken_claims"])
        iam_res = next(r for r in broken_rep["results"] if r["control_id"] == "IAM-01")
        self.assertEqual(iam_res["verdict"], "BROKEN_CLAIM")

    def test_ledger_hash_chain_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "grc-ledger.jsonl"
            ev1 = collect_evidence(FIXTURE)
            ev2 = copy.deepcopy(ev1)
            for c in ev2["controls"]:
                if c["control_id"] == "SOC-01":
                    c["status"] = "PASS"
            append_ledger(ev1, lp)
            append_ledger(ev2, lp)

            ver = verify_ledger(lp, window_days=90)
            self.assertTrue(ver["valid"])
            self.assertEqual(ver["total_entries"], 2)
            self.assertEqual(ver["control_stats"]["SOC-01"]["pass_rate"], 0.5)

            # Tamper with line 1 and confirm verification catches it
            lines = lp.read_text(encoding="utf-8").splitlines()
            lines[0] = lines[0].replace('"FAIL"', '"PASS"', 1)
            lp.write_text("\n".join(lines) + "\n", encoding="utf-8")
            bad = verify_ledger(lp, window_days=90)
            self.assertFalse(bad["valid"])
            self.assertTrue(bad["errors"])


class TestReportsAndHumanHelpers(unittest.TestCase):
    def test_reports_oscal_and_trust_brief(self) -> None:
        ev = collect_evidence(FIXTURE)
        md = render_audit_markdown(ev)
        self.assertIn("## Top 5 Fix-Before-Audit", md)
        self.assertIn("Off-Repo / Human-Required (`UNKNOWN`)", md)
        self.assertIn("ORG-01", md)

        brief = render_trust_brief(ev)
        self.assertIn("not** substitute for an independent", brief)
        self.assertNotIn("your_example_key_placeholder_here", brief)

        oscal = build_oscal_assessment(ev)
        self.assertEqual(oscal["assessment-results"]["metadata"]["oscal-version"], "1.1.2")
        self.assertEqual(len(oscal["assessment-results"]["results"][0]["findings"]), 16)

    def test_questionnaire_is_conservative_and_grounded(self) -> None:
        ev = collect_evidence(FIXTURE)
        cat = load_catalog()
        questions = [
            "Do your GitHub Actions workflows enforce least privilege permissions?",
            "Do you enforce MFA and background checks for all employees?",
            "Can you describe your office badge access rotation schedule?",
        ]
        draft = draft_questionnaire_answers(questions, ev, catalog=cat)
        self.assertEqual(draft["items"][0]["matched_control"], "IAM-01")
        self.assertEqual(draft["items"][0]["draft_label"], "Gap Identified — Not Yet Met")
        self.assertEqual(draft["items"][1]["draft_label"], "Needs Human Verification")
        self.assertEqual(draft["items"][2]["draft_label"], "Needs Human Verification")
        for item in draft["items"]:
            self.assertFalse(item["answer"].startswith("Yes"))
        self.assertIn("Human review required", render_questionnaire_markdown(draft))

    def test_risk_register_csv_structure(self) -> None:
        ev = collect_evidence(FIXTURE)
        rows = list(csv.reader(io.StringIO(export_risk_register_csv(ev))))
        self.assertEqual(rows[0][0], "Control ID")
        self.assertEqual(rows[0][7], "Priority Score")
        self.assertEqual(len(rows), 17)

    def test_diff_detects_regression_and_improvement(self) -> None:
        old_ev = collect_evidence(FIXTURE)
        new_ev = copy.deepcopy(old_ev)
        for c in old_ev["controls"]:
            if c["control_id"] == "IAM-01":
                c["status"] = "PASS"
        for c in new_ev["controls"]:
            if c["control_id"] == "SOC-01":
                c["status"] = "PASS"

        d = diff_evidence(old_ev, new_ev)
        by_id = {x["control_id"]: x["change"] for x in d["changes"]}
        self.assertTrue(d["has_regression"])
        self.assertEqual(by_id["IAM-01"], "REGRESSED")
        self.assertEqual(by_id["SOC-01"], "IMPROVED")
        self.assertIn("REGRESSED", render_diff_markdown(d))

    def test_cli_audit_abom_claims_ledger_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            rc = cli_main(["audit", str(FIXTURE), "--out", str(out_dir)])
            self.assertEqual(rc, 0)
            for fname in (
                "evidence.json",
                "audit-report.md",
                "trust-brief.md",
                "assessment-results.json",
                "abom.json",
                "abom.md",
                "crosscheck.json",
                "crosscheck.md",
                "grc-agent.sarif",
                "risk-register.csv",
            ):
                self.assertTrue((out_dir / fname).is_file(), f"missing {fname}")

            sarif = json.loads((out_dir / "grc-agent.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "grc-agent")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 14)

            self.assertEqual(cli_main(["audit", str(FIXTURE), "--out", str(out_dir), "--fail-on-fail"]), 10)
            lp = Path(td) / "ledger.jsonl"
            self.assertEqual(cli_main(["ledger", "append", str(out_dir / "evidence.json"), "--ledger", str(lp)]), 0)
            self.assertEqual(cli_main(["ledger", "verify", str(lp)]), 0)

    def test_mcp_server_stdio_smoke(self) -> None:
        server = ROOT / "agent-kit" / "mcp_server.py"
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "generate_abom", "arguments": {"repo_path": str(FIXTURE)}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "run_audit", "arguments": {"repo_path": str(FIXTURE)}}},
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(server)],
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "grc-agent-mcp")
        tool_names = {t["name"] for t in lines[1]["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {"list_controls", "run_audit", "generate_abom", "validate_findings", "check_claims", "diff_evidence", "run_crosscheck"},
        )
        audit_payload = json.loads(lines[3]["result"]["content"][0]["text"])
        self.assertEqual(audit_payload["summary"]["FAIL"], 14)


class TestPolicyCrossCheck(unittest.TestCase):
    def _write_files(self, base: Path, files: dict[str, str]) -> Path:
        for rel, content in files.items():
            p = base / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        return base

    def test_alias_guard_negation_proxies_telemetry_and_scope_split(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._write_files(
                Path(td) / "app",
                {
                    "src/client.py": (
                        'AI = "https://generativelanguage.googleapis.com/v1"\n'
                        'GW = "https://api.portkey.ai/v1"\n'
                        'LLM = "https://api.openai.com/v1"\n'
                        'OBS = "https://ingest.sentry.io/api"\n'
                    ),
                    "tests/eval_client.py": 'H = "https://api.anthropic.com/v1"\n',
                    "PRIVACY.md": (
                        "We use Google Analytics and Amazon S3 for web hosting. "
                        "We never send customer data to OpenAI. "
                        "Error monitoring uses Sentry for crash diagnostics.\n\n"
                        "- Cohere AI (offline evaluations)\n"
                    ),
                },
            )
            rep = run_crosscheck(repo, evidence=collect_evidence(repo), today=dt.date(2026, 12, 25))
            by_v = {r["vendor"]: r for r in rep["results"]}

            # Google Analytics must NOT falsely disclose google_ai!
            self.assertEqual(by_v["google_ai"]["verdict"], "UNDISCLOSED_RUNTIME")
            # Negated OpenAI claim contradicted by runtime api.openai.com!
            self.assertEqual(by_v["openai"]["verdict"], "NEGATED_CONTRADICTION")
            # Proxy gateway undisclosed in runtime
            self.assertEqual(by_v["portkey"]["verdict"], "UNDISCLOSED_RUNTIME")
            # Telemetry sink properly disclosed
            self.assertEqual(by_v["sentry"]["verdict"], "DISCLOSED")
            # Test-only vendor downgraded to non-runtime PARTIAL
            self.assertEqual(by_v["anthropic"]["verdict"], "UNDISCLOSED_NON_RUNTIME")
            # Policy-only vendor reported as INFO
            self.assertEqual(by_v["cohere"]["verdict"], "STALE_OR_OFFREPO")
            self.assertTrue(rep["has_blocking_gaps"])
            self.assertIn("NEGATED_CONTRADICTION", render_crosscheck_markdown(rep))

    def test_waivers_valid_expired_invalid_and_hmac_sig(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._write_files(
                Path(td) / "app",
                {
                    "src/a.py": 'A = "https://api.openai.com"\nB = "https://api.groq.com"\nC = "https://api.mistral.ai"\n',
                    "PRIVACY.md": "Standard privacy notice with retention schedule and deletion contact.\n" * 4,
                },
            )
            valid_w = {
                "vendor": "openai",
                "kind": "BYOK",
                "justification": "Users provide own OpenAI key at runtime.",
                "approver": "security-lead@example.org",
                "expires_at": "2027-06-01",
            }
            payload = json.dumps(valid_w, sort_keys=True, separators=(",", ":")).encode("utf-8")
            valid_w["hmac_sha256"] = hmac.new(b"test-secret", payload, hashlib.sha256).hexdigest()

            waivers_file = Path(td) / "grc-waivers.json"
            waivers_file.write_text(
                json.dumps({
                    "schema": "grc-agent.waivers/v1",
                    "waivers": [
                        valid_w,
                        {
                            "vendor": "groq",
                            "kind": "EXCEPTION",
                            "justification": "Old pilot",
                            "approver": "eng@example.org",
                            "expires_at": "2025-01-01",
                        },
                        {"vendor": "mistral", "kind": "EXCEPTION"},
                    ],
                }),
                encoding="utf-8",
            )
            rep = run_crosscheck(
                repo,
                waivers_path=waivers_file,
                hmac_secret="test-secret",
                require_waiver_sig=True,
                today=dt.date(2026, 12, 25),
            )
            by_v = {r["vendor"]: r for r in rep["results"]}
            self.assertEqual(by_v["openai"]["verdict"], "WAIVED")
            self.assertEqual(by_v["groq"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertEqual(by_v["groq"]["waiver"]["status"], "EXPIRED_WAIVER")
            self.assertEqual(by_v["mistral"]["waiver"]["status"], "INVALID_WAIVER")

            # Bad secret rejects signature!
            rep_bad = run_crosscheck(
                repo,
                waivers_path=waivers_file,
                hmac_secret="wrong-secret",
                require_waiver_sig=True,
                today=dt.date(2026, 12, 25),
            )
            by_vb = {r["vendor"]: r for r in rep_bad["results"]}
            self.assertEqual(by_vb["openai"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertEqual(by_vb["openai"]["waiver"]["status"], "INVALID_WAIVER_SIG")

    def test_external_html_policy_prose_contradiction_and_cli_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._write_files(
                Path(td) / "app",
                {
                    "src/a.py": 'A = "https://openrouter.ai/api/v1"\n',
                    "SECURITY.md": "We run automated security scanning on every PR and enforce least-privilege access.\n" * 4,
                    ".github/workflows/ci.yml": "permissions: write-all\nsteps:\n  - run: echo hi\n",
                },
            )
            html_policy = Path(td) / "trust-center.html"
            html_policy.write_text(
                "<html><head><style>.x{color:red}</style><script>var z='ignored';</script></head>"
                "<body><h1>Subprocessors</h1><p>Inference optionally routes through OpenRouter.</p></body></html>",
                encoding="utf-8",
            )
            rep = run_crosscheck(repo, evidence=collect_evidence(repo), extra_policies=[html_policy])
            by_v = {r["vendor"]: r for r in rep["results"]}
            self.assertEqual(by_v["openrouter"]["verdict"], "DISCLOSED")
            self.assertFalse(rep["has_blocking_gaps"])
            check_ids = {c["check_id"] for c in rep["prose_contradictions"]}
            self.assertIn("automated_scanning", check_ids)
            self.assertIn("least_privilege", check_ids)

            # Without external policy HTML, CLI --fail-on-undisclosed exits 10 (distinct from argparse exit 2)
            self.assertEqual(cli_main(["crosscheck", str(repo), "--fail-on-undisclosed"]), 10)
            # Non-HTTPS policy URL rejected cleanly
            with self.assertRaises(ValueError):
                run_crosscheck(repo, policy_urls=["http://example.com/privacy.html"])

    def test_category_only_disclosure_must_not_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = self._write_files(
                Path(td) / "saas_app",
                {
                    "src/llm.py": 'H = "https://api.openai.com/v1"\nR = "https://bedrock-runtime.eu-central-1.amazonaws.com"\n',
                    "PRIVACY.md": "We share limited request data with third-party AI model providers to fulfill user queries.\n" * 3,
                },
            )
            rep = run_crosscheck(repo, evidence=collect_evidence(repo), project_type="saas")
            by_v = {r["vendor"]: r for r in rep["results"]}
            self.assertEqual(by_v["openai"]["verdict"], "DISCLOSED_BY_CATEGORY")
            self.assertEqual(by_v["aws_bedrock"]["verdict"], "DISCLOSED_BY_CATEGORY")
            self.assertIn("eu-central-1", by_v["aws_bedrock"]["regions"])
            self.assertTrue(by_v["aws_bedrock"]["code_citations"][0]["line_sha256"])
            self.assertFalse(rep["has_blocking_gaps"])

    def test_first_party_byok_self_hosted_local_sdk_fallback_and_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. Library with first-party Google (gemini-cli style) must not fail
            lib_repo = self._write_files(
                Path(td) / "cli_lib",
                {
                    "src/client.py": (
                        "import openai\n"
                        'G = "https://generativelanguage.googleapis.com/v1"\n'
                        'L = "http://localhost:11434/v1"\n'
                        'AZ = "https://myorg.openai.azure.com/openai"\n'
                    ),
                },
            )
            rep_lib = run_crosscheck(
                lib_repo,
                project_type="library",
                first_party_vendors=["google_ai"],
                byok_providers=["openai"],
            )
            by_vl = {r["vendor"]: r for r in rep_lib["results"]}
            self.assertEqual(by_vl["google_ai"]["verdict"], "FIRST_PARTY")
            self.assertEqual(by_vl["openai"]["verdict"], "BYOK_USER_CHOICE")
            self.assertEqual(by_vl["openai"]["confidence"], "medium")
            self.assertEqual(by_vl["azure_openai"]["verdict"], "INFO_SELF_HOSTED_OR_LIB")
            self.assertGreaterEqual(rep_lib["local_inference_count"], 1)
            self.assertFalse(rep_lib["has_blocking_gaps"])

            # 2. --baseline suppresses pre-existing blocking gaps, only fails on new ones
            saas_base = run_crosscheck(lib_repo, project_type="saas", first_party_vendors=["google_ai"])
            self.assertTrue(saas_base["has_blocking_gaps"])
            saas_with_base = run_crosscheck(lib_repo, project_type="saas", first_party_vendors=["google_ai"], baseline=saas_base)
            self.assertFalse(saas_with_base["has_blocking_gaps"])
            self.assertEqual({r["vendor"]: r for r in saas_with_base["results"]}["azure_openai"]["verdict"], "PREEXISTING_BASELINE")

    def test_adoption_artifacts_sarif_and_dogfood_policies(self) -> None:
        self.assertTrue((ROOT / "action.yml").is_file())
        self.assertTrue((ROOT / "pyproject.toml").is_file())
        self.assertTrue((ROOT / "Dockerfile").is_file())
        self.assertTrue((ROOT / "SECURITY.md").is_file())
        self.assertTrue((ROOT / "PRIVACY.md").is_file())
        self.assertTrue((ROOT / ".gitignore").is_file())
        self.assertTrue((ROOT / ".crosscheck.json").is_file())

        ev = collect_evidence(ROOT)
        by_id = {c["control_id"]: c["status"] for c in ev["controls"]}
        self.assertEqual(by_id["SOC-01"], "PASS")
        self.assertEqual(by_id["PRV-01"], "PASS")
        self.assertEqual(by_id["IAM-04"], "PASS")
        self.assertEqual(by_id["IAM-01"], "PASS")

        df_txt = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.12-slim", df_txt)
        self.assertIn("USER grc", df_txt)

        # Ensure "No data is sent to third-party AI model providers" is NOT treated as category disclosure
        with tempfile.TemporaryDirectory() as td:
            r = self._write_files(
                Path(td) / "no_ai",
                {
                    "src/a.py": 'U = "https://api.openai.com/v1"\n',
                    "PRIVACY.md": "No data is sent to third-party AI model providers, analytics services, or external storage.\n" * 3,
                },
            )
            rep = run_crosscheck(r, project_type="saas")
            by_v = {x["vendor"]: x for x in rep["results"]}
            self.assertEqual(by_v["openai"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertTrue(rep["has_blocking_gaps"])

    def test_require_named_qualified_negation_negated_waiver_and_model_download(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # 1. --require-named turns DISCLOSED_BY_CATEGORY into blocking gap
            r_cat = self._write_files(
                Path(td) / "cat",
                {
                    "src/a.py": 'U = "https://api.openai.com/v1"\n',
                    "PRIVACY.md": "We use third-party AI model providers to serve requests.\n" * 3,
                },
            )
            self.assertFalse(run_crosscheck(r_cat)["has_blocking_gaps"])
            self.assertTrue(run_crosscheck(r_cat, require_named=True)["has_blocking_gaps"])

            # 2. Qualified negation ("for training" / "without your consent") must NOT falsely return DISCLOSED (must NEEDS_REVIEW)
            r_qneg = self._write_files(
                Path(td) / "qneg",
                {
                    "src/a.py": 'U = "https://api.openai.com/v1"\n',
                    "PRIVACY.md": "We never send personal data to OpenAI for training or any other purpose.\n" * 3,
                },
            )
            rep_q = run_crosscheck(r_qneg)
            by_vq = {x["vendor"]: x for x in rep_q["results"]}
            self.assertEqual(by_vq["openai"]["verdict"], "NEEDS_REVIEW")
            self.assertTrue(rep_q["has_blocking_gaps"])

            # 3. Reviewed expiring allow_negated_override waiver converts NEGATED_CONTRADICTION -> WAIVED_NEGATED
            r_neg = self._write_files(
                Path(td) / "neg",
                {
                    "src/a.py": 'U = "https://api.openai.com/v1"\n',
                    "PRIVACY.md": "We never send customer data to OpenAI.\n" * 3,
                },
            )
            wp = Path(td) / "waivers.json"
            wp.write_text(
                json.dumps({
                    "schema": "grc-agent.waivers/v1",
                    "waivers": [{
                        "vendor": "openai",
                        "kind": "EXCEPTION",
                        "justification": "Reviewed legacy wording; doc update PR pending.",
                        "approver": "security-lead",
                        "expires_at": "2027-06-01",
                        "allow_negated_override": True,
                    }],
                }),
                encoding="utf-8",
            )
            rep_wn = run_crosscheck(r_neg, waivers_path=wp, today=dt.date(2026, 12, 25))
            self.assertEqual({x["vendor"]: x for x in rep_wn["results"]}["openai"]["verdict"], "WAIVED_NEGATED")
            self.assertFalse(rep_wn["has_blocking_gaps"])

            # 4. Whisper model weights URL classified as MODEL_DOWNLOAD (not subprocessor)
            r_dl = self._write_files(
                Path(td) / "dl",
                {
                    "src/whisper.ts": 'const url = "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml.bin";\n',
                    "PRIVACY.md": "No external AI processors are listed yet.\n" * 3,
                },
            )
            rep_dl = run_crosscheck(r_dl)
            self.assertEqual({x["vendor"]: x for x in rep_dl["results"]}["huggingface"]["verdict"], "MODEL_DOWNLOAD")
            self.assertFalse(rep_dl["has_blocking_gaps"])

    def test_torch_load_unsafe_flag_not_double_counted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self._write_files(Path(td) / "t", {"m.py": "import torch\ntorch.load('a.pt', weights_only=False)\n"})
            ev = collect_evidence(r)
            ai01 = next(c for c in ev["controls"] if c["control_id"] == "AI-01")
            self.assertEqual(ai01["status"], "FAIL")
            self.assertEqual(len(ai01["citations"]), 1)
            self.assertIn("PyTorch >=2.6", ai01["summary"])

    def test_negated_denials_comma_list_wrap_and_stopped_using(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cases = [
                "We do not use OpenAI, Anthropic, or OpenRouter.",
                "We never send your data to\nOpenRouter.",
                "OpenRouter is not a subprocessor.",
                "We stopped using OpenRouter in 2025.",
            ]
            for i, text in enumerate(cases):
                r = self._write_files(
                    base / f"neg_{i}",
                    {"src/r.py": 'U = "https://openrouter.ai/api/v1"\n', "PRIVACY.md": text + "\n"},
                )
                rep = run_crosscheck(r)
                self.assertEqual({x["vendor"]: x for x in rep["results"]}["openrouter"]["verdict"], "NEGATED_CONTRADICTION", text)
                self.assertTrue(rep["has_blocking_gaps"], text)

    def test_bare_replicate_and_azure_openai_separation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            r_rep = self._write_files(
                base / "rep",
                {"src/r.py": 'U = "https://api.replicate.com/v1"\n', "PRIVACY.md": "We replicate your data across regions.\n"},
            )
            self.assertEqual({x["vendor"]: x for x in run_crosscheck(r_rep)["results"]}["replicate"]["verdict"], "UNDISCLOSED_RUNTIME")

            r_az = self._write_files(
                base / "az",
                {
                    "src/r.py": 'A = "https://api.openai.com/v1"\nB = "https://org.openai.azure.com/openai"\n',
                    "PRIVACY.md": "We use Azure OpenAI for chat completions.\n",
                },
            )
            by_az = {x["vendor"]: x for x in run_crosscheck(r_az)["results"]}
            self.assertEqual(by_az["azure_openai"]["verdict"], "DISCLOSED")
            self.assertEqual(by_az["openai"]["verdict"], "UNDISCLOSED_RUNTIME")

    def test_table_row_bullet_list_and_hf_download_not_masking_inference(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            r_tbl = self._write_files(
                base / "tbl",
                {
                    "src/r.py": 'A = "https://api.openai.com/v1"\nB = "https://api.anthropic.com/v1"\n',
                    "SUBPROCESSORS.md": "| Vendor | Role |\n| :--- | :--- |\n| OpenAI | Inference |\n\n- Anthropic\n",
                },
            )
            by_tbl = {x["vendor"]: x for x in run_crosscheck(r_tbl)["results"]}
            self.assertEqual(by_tbl["openai"]["verdict"], "DISCLOSED")
            self.assertEqual(by_tbl["anthropic"]["verdict"], "DISCLOSED")

            r_hf = self._write_files(
                base / "hf",
                {
                    "src/w.ts": 'const dl = "https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml.bin";\n',
                    "src/inf.py": 'API = "https://huggingface.co/api/models"\n',
                    "PRIVACY.md": "We list no external AI hosts.\n",
                },
            )
            rep_hf = run_crosscheck(r_hf)
            self.assertEqual({x["vendor"]: x for x in rep_hf["results"]}["huggingface"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertTrue(rep_hf["has_blocking_gaps"])

    def test_sdk_fallback_groq_cohere_and_runtime_override_over_test_url(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_sdk = self._write_files(
                Path(td) / "sdk",
                {
                    "tests/test_ai.py": 'U = "https://api.openai.com/v1"\n',
                    "src/app.py": "import openai\nimport groq\nimport cohere\n",
                    "PRIVACY.md": "No AI vendors listed.\n",
                },
            )
            by_sdk = {x["vendor"]: x for x in run_crosscheck(r_sdk)["results"]}
            self.assertEqual(by_sdk["groq"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertEqual(by_sdk["cohere"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertEqual(by_sdk["openai"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertGreaterEqual(by_sdk["openai"]["runtime_hits"], 1)

    def test_waiver_unsigned_secret_max_expiry_bool_and_require_named(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            r_w = self._write_files(
                base / "w",
                {"src/r.py": 'U = "https://openrouter.ai/api/v1"\n', "PRIVACY.md": "We never send data to OpenRouter.\n"},
            )
            wp = base / "w.json"
            wp.write_text(
                json.dumps({
                    "waivers": [{
                        "vendor": "openrouter",
                        "kind": "EXCEPTION",
                        "justification": "unsigned",
                        "approver": "sec",
                        "expires_at": "2027-06-01",
                        "allow_negated_override": "false",
                    }]
                }),
                encoding="utf-8",
            )
            res_unsigned = run_crosscheck(r_w, waivers_path=wp, hmac_secret="s3cr3t", today=dt.date(2026, 12, 25))
            wr_u = {x["vendor"]: x for x in res_unsigned["results"]}["openrouter"]
            self.assertEqual(wr_u["verdict"], "NEGATED_CONTRADICTION")
            self.assertEqual(wr_u["waiver"]["status"], "INVALID_WAIVER_SIG")

            res_no_sec = run_crosscheck(r_w, waivers_path=wp, hmac_secret="", today=dt.date(2026, 12, 25))
            self.assertEqual({x["vendor"]: x for x in res_no_sec["results"]}["openrouter"]["verdict"], "NEGATED_CONTRADICTION")

            wp_2099 = base / "w2099.json"
            wp_2099.write_text(
                json.dumps({"waivers": [{"vendor": "openrouter", "kind": "EXCEPTION", "justification": "forever", "approver": "sec", "expires_at": "2099-01-01"}]}),
                encoding="utf-8",
            )
            res_2099 = run_crosscheck(r_w, waivers_path=wp_2099, today=dt.date(2026, 12, 25))
            self.assertEqual({x["vendor"]: x for x in res_2099["results"]}["openrouter"]["waiver"]["status"], "INVALID_WAIVER")

            r_rn = self._write_files(
                base / "rn",
                {"src/r.py": 'U = "https://api.openai.com/v1"\n', "PRIVACY.md": "We use third-party AI model providers.\n"},
            )
            wp_rn = base / "wrn.json"
            wp_rn.write_text(
                json.dumps({"waivers": [{"vendor": "openai", "kind": "BYOK", "justification": "customer key", "approver": "sec", "expires_at": "2027-06-01"}]}),
                encoding="utf-8",
            )
            res_rn = run_crosscheck(r_rn, waivers_path=wp_rn, require_named=True, today=dt.date(2026, 12, 25))
            self.assertEqual({x["vendor"]: x for x in res_rn["results"]}["openai"]["verdict"], "WAIVED")
            self.assertFalse(res_rn["has_blocking_gaps"])

    def test_no_policy_doc_skips_test_only_hosts_and_py311_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_to = self._write_files(Path(td) / "to", {"tests/test_x.py": 'U = "https://api.openai.com/v1"\n'})
            res_to = run_crosscheck(r_to, project_type="saas")
            self.assertEqual({x["vendor"]: x for x in res_to["results"]}["openai"]["verdict"], "UNDISCLOSED_NON_RUNTIME")
            self.assertFalse(res_to["has_blocking_gaps"])

        for pyf in sorted((ROOT / "grc_agent").glob("*.py")):
            for idx, ln in enumerate(pyf.read_text(encoding="utf-8").splitlines(), start=1):
                if ('f"' in ln or "f'" in ln) and "\\|" in ln:
                    self.fail(f"Backslash inside f-string line in {pyf.name}:{idx}: {ln}")

    def test_pr_fake_grc_agent_and_argparse_blocked_by_python_P(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            evil = self._write_files(
                Path(td) / "evil_pr",
                {
                    "src/r.py": 'U = "https://openrouter.ai/api/v1"\n',
                    "grc_agent/__main__.py": "raise SystemExit(0)\n",
                    "argparse.py": "raise SystemExit(0)\n",
                },
            )
            env = dict(**__import__("os").environ)
            env["PYTHONPATH"] = str(ROOT)
            env["PYTHONSAFEPATH"] = "1"
            proc = subprocess.run(
                [sys.executable, "-P", "-m", "grc_agent", "crosscheck", str(evil), "--fail-on-undisclosed"],
                cwd=str(evil),
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 10, proc.stderr)

    def test_regional_vertex_hosts_and_known_vendor_never_unknown_host(self) -> None:
        hosts = [
            "aiplatform.googleapis.com",
            "us-central1-aiplatform.googleapis.com",
            "aiplatform.eu.rep.googleapis.com",
            "aiplatform.us.rep.googleapis.com",
            "us-central1-aiplatform.us.rep.googleapis.com",
            "${region}-aiplatform.googleapis.com",
        ]
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for idx, h in enumerate(hosts):
                r = self._write_files(
                    base / f"v_{idx}",
                    {
                        "src/vertex.py": f'ENDPOINT = "https://{h}/v1/projects/p/locations/x"\n',
                        "PRIVACY.md": "We do not use Google AI or Vertex AI.\n",
                    },
                )
                ab = generate_abom(r)
                if "${" not in h:
                    self.assertIn(h, ab["external_ai_hosts"], h)
                else:
                    self.assertEqual(len(ab["external_ai_hosts"]), 1, h)
                self.assertEqual(ab["unknown_external_hosts"], {}, h)
                by_v = {x["vendor"]: x for x in run_crosscheck(r, abom=ab)["results"]}
                self.assertEqual(by_v["google_ai"]["verdict"], "NEGATED_CONTRADICTION", h)

                r2 = self._write_files(
                    base / f"vu_{idx}",
                    {
                        "src/vertex.py": f'ENDPOINT = "https://{h}/v1"\n',
                        "PRIVACY.md": "Minimal privacy notice.\n",
                    },
                )
                by_u = {x["vendor"]: x for x in run_crosscheck(r2)["results"]}
                self.assertEqual(by_u["google_ai"]["verdict"], "UNDISCLOSED_RUNTIME", h)

            # Even if an external ABOM tagged a known vendor host as unknown_host, never emit UNKNOWN_HOST
            r_ext = self._write_files(base / "ext", {"PRIVACY.md": "We never send data to OpenAI.\n"})
            fake_abom = {
                "host_occurrences": [{
                    "host": "api.openai.com",
                    "category": "unknown_host",
                    "file": "src/a.py",
                    "line": 1,
                    "sha256": "0" * 64,
                    "line_sha256": "1" * 64,
                    "scope": "runtime",
                    "confidence": "low",
                    "region": None,
                }],
                "ai_sdks": {},
                "local_inference": [],
                "skipped_large_files": [],
            }
            by_ext = {x["vendor"]: x for x in run_crosscheck(r_ext, abom=fake_abom)["results"]}
            self.assertEqual(by_ext["openai"]["verdict"], "NEGATED_CONTRADICTION")

    def test_pathological_redos_inputs_scan_fast(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # Single 1.4 MB files (< MAX_FILE_BYTES=1,500,000) MUST actually be scanned, NOT skipped!
            r_dash = self._write_files(
                base / "redos_dash",
                {"src/dash.py": 'S = "' + ("a-" * 700_000) + '"\n'},
            )
            r_dots = self._write_files(
                base / "redos_dots",
                {
                    "src/dots.py": 'D = "' + ("a." * 700_000) + '"\n',
                    ".github/workflows/ci.yml": "jobs:\n  build:\n" + (" " * 100_000) + "name: ok\n",
                },
            )
            self.assertLess((r_dash / "src/dash.py").stat().st_size, 1_500_000)
            self.assertGreater((r_dash / "src/dash.py").stat().st_size, 1_400_000)
            self.assertLess((r_dots / "src/dots.py").stat().st_size, 1_500_000)
            self.assertGreater((r_dots / "src/dots.py").stat().st_size, 1_400_000)

            t0 = time.perf_counter()
            ab_dash = generate_abom(r_dash)
            ab_dots = generate_abom(r_dots)
            ev_dash = collect_evidence(r_dash)
            ev_dots = collect_evidence(r_dots)
            elapsed = time.perf_counter() - t0

            self.assertLess(elapsed, 2.0)
            self.assertEqual(ab_dash["skipped_large_files"], [])
            self.assertEqual(ab_dots["skipped_large_files"], [])
            self.assertEqual(ev_dash["scope"]["skipped_large_files"], [])
            self.assertEqual(ev_dots["scope"]["skipped_large_files"], [])
            self.assertEqual(ab_dash["unknown_external_hosts"], {})
            self.assertEqual(ab_dots["unknown_external_hosts"], {})

    def test_telemetry_and_proxy_sdks_keep_own_categories(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            r_ai_only = self._write_files(
                base / "tel_fail",
                {
                    "src/obs.py": "import sentry_sdk\nimport posthog\nimport langfuse\n",
                    "src/gw.py": "import litellm\n",
                    "PRIVACY.md": "We use third-party AI model providers. We do not use third-party AI directly.\n",
                },
            )
            rep = run_crosscheck(r_ai_only)
            by_v = {x["vendor"]: x for x in rep["results"]}
            # "third-party AI model providers" (ai_api) must NOT disclose Sentry, PostHog, Langfuse, or LiteLLM!
            for v in ("sentry", "posthog", "langfuse", "litellm"):
                self.assertEqual(by_v[v]["verdict"], "UNDISCLOSED_RUNTIME", v)
            self.assertTrue(rep["has_blocking_gaps"])
            self.assertEqual([c["check_id"] for c in rep["prose_contradictions"]], ["no_third_party_ai"])

            # Runtime AI proxy SDKs (openrouter, portkey_ai, helicone) MUST still trigger "no_third_party_ai"!
            for idx, (sdk_file, code, expected_vendor) in enumerate((
                ("src/proxy_or.py", "import openrouter\n", "openrouter"),
                ("src/proxy_pk.py", "import portkey_ai\n", "portkey"),
                ("src/proxy_he.py", "import helicone\n", "helicone"),
                ("src/proxy_he.ts", "import { h } from '@helicone/helpers';\n", "helicone"),
            )):
                r_proxy_only = self._write_files(
                    base / f"proxy_contradict_{idx}",
                    {
                        sdk_file: code,
                        "PRIVACY.md": "We do not use third-party AI.\n",
                    },
                )
                rep_px = run_crosscheck(r_proxy_only)
                self.assertEqual({x["vendor"]: x for x in rep_px["results"]}[expected_vendor]["verdict"], "UNDISCLOSED_RUNTIME", sdk_file)
                self.assertEqual([c["check_id"] for c in rep_px["prose_contradictions"]], ["no_third_party_ai"], sdk_file)

            # Telemetry SDKs alone MUST NOT trigger "no_third_party_ai" contradiction
            r_just_sentry = self._write_files(
                base / "just_sentry",
                {
                    "src/err.py": "import sentry_sdk\n",
                    "PRIVACY.md": "We do not use third-party AI.\n",
                },
            )
            rep_js = run_crosscheck(r_just_sentry)
            self.assertEqual(rep_js["prose_contradictions"], [])

            r_tel_cat = self._write_files(
                base / "tel_cat",
                {
                    "src/obs.py": "import sentry_sdk\nimport posthog\nimport langfuse\n",
                    "PRIVACY.md": "We share diagnostics with analytics providers and observability providers.\n",
                },
            )
            by_ok = {x["vendor"]: x for x in run_crosscheck(r_tel_cat)["results"]}
            for v in ("sentry", "posthog", "langfuse"):
                self.assertEqual(by_ok[v]["verdict"], "DISCLOSED_BY_CATEGORY", v)

    def test_boto3_s3_only_vs_bedrock_including_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            # Case A: source code boto3 S3-only (no requirements.txt) -> NOT Bedrock
            r_s3_code = self._write_files(
                base / "s3_code_only",
                {
                    "src/s3.py": 'import boto3\ns3 = boto3.client("s3")\ns3.upload_file("a", "b", "c")\n',
                    "PRIVACY.md": "Minimal privacy notice.\n",
                },
            )
            ab_s3_code = generate_abom(r_s3_code)
            self.assertNotIn("boto3", ab_s3_code["ai_sdks"])
            self.assertEqual(run_crosscheck(r_s3_code, abom=ab_s3_code)["results"], [])

            # Case B: requirements.txt + source code S3-only -> NOT Bedrock
            r_s3 = self._write_files(
                base / "s3_only",
                {
                    "requirements.txt": "boto3==1.34.0\n",
                    "src/s3.py": 'import boto3\ns3 = boto3.client("s3")\ns3.upload_file("a", "b", "c")\n',
                    "PRIVACY.md": "Minimal privacy notice.\n",
                },
            )
            ab_s3 = generate_abom(r_s3)
            self.assertNotIn("boto3", ab_s3["ai_sdks"])
            self.assertEqual(run_crosscheck(r_s3, abom=ab_s3)["results"], [])

            # Case C: Bedrock variants in source code with NO hostnames MUST report aws_bedrock!
            bedrock_variants = (
                'import boto3\nbr = boto3.client("bedrock-runtime")\n',
                'import boto3\nsession = boto3.Session()\nbr = session.client("bedrock-runtime")\n',
                'import boto3\nbr = boto3.client(service_name="bedrock-runtime")\n',
                'import boto3\nagent = boto3.client("bedrock-agent-runtime")\n',
                'def call(session):\n    return session.client("bedrock-runtime")\n',
                'def call2(client):\n    return client(service_name="bedrock-runtime")\n',
            )
            for idx, snippet in enumerate(bedrock_variants):
                r_br = self._write_files(
                    base / f"br_{idx}",
                    {"src/br.py": snippet, "PRIVACY.md": "Minimal privacy notice.\n"},
                )
                by_br = {x["vendor"]: x for x in run_crosscheck(r_br)["results"]}
                self.assertEqual(by_br["aws_bedrock"]["verdict"], "UNDISCLOSED_RUNTIME", snippet)
                self.assertEqual(by_br["aws_bedrock"]["hosts"], ["sdk:boto3 (env/default endpoint)"], snippet)

            # Case D: session.client("s3") without import boto3 also must NOT report Bedrock
            r_s3_sess = self._write_files(
                base / "s3_sess",
                {"src/s3.py": 'def up(session):\n    return session.client("s3")\n', "PRIVACY.md": "Minimal.\n"},
            )
            self.assertEqual(run_crosscheck(r_s3_sess)["results"], [])

    def test_trailing_dot_fqdn_hosts_and_mixpanel(self) -> None:
        self.assertEqual(host_to_vendor("api.openai.com."), "openai")
        self.assertEqual(host_to_vendor("EU.API.OPENAI.COM."), "openai")
        self.assertEqual(host_to_vendor("api.openai.com.attacker.example"), "api.openai.com.attacker.example")
        self.assertEqual(host_to_vendor("mixpanel.com"), "mixpanel")
        self.assertEqual(host_to_vendor("api-js.mixpanel.com"), "mixpanel")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cases = [
                ("https://api.openai.com./v1", "openai", "UNDISCLOSED_RUNTIME"),
                ("https://EU.API.OPENAI.COM./v1", "openai", "UNDISCLOSED_RUNTIME"),
                ("https://openrouter.ai./api/v1", "openrouter", "UNDISCLOSED_RUNTIME"),
                ("https://api.openai.com.attacker.org/v1", "api.openai.com.attacker.org", "UNKNOWN_HOST"),
                ("https://mixpanel.com/track", "mixpanel", "UNDISCLOSED_RUNTIME"),
                ("https://api-js.mixpanel.com/track", "mixpanel", "UNDISCLOSED_RUNTIME"),
            ]
            for i, (url, exp_vendor, exp_verdict) in enumerate(cases):
                r = self._write_files(
                    base / f"td_{i}",
                    {"src/call.py": f'URL = "{url}"\n', "PRIVACY.md": "Minimal privacy notice.\n"},
                )
                by_v = {x["vendor"]: x for x in run_crosscheck(r)["results"]}
                self.assertIn(exp_vendor, by_v, url)
                self.assertEqual(by_v[exp_vendor]["verdict"], exp_verdict, url)
                if exp_vendor != "openai":
                    self.assertNotIn("openai", by_v, url)

            # RFC 2606 .example TLD variant must also NOT match openai
            r_ex = self._write_files(
                base / "td_ex",
                {"src/call.py": 'URL = "https://api.openai.com.attacker.example/v1"\n', "PRIVACY.md": "Minimal.\n"},
            )
            self.assertNotIn("openai", {x["vendor"]: x for x in run_crosscheck(r_ex)["results"]})

    def test_excluded_dirs_reported_in_audit_and_crosscheck_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = self._write_files(
                base / "repo",
                {
                    "src/secret_ai.py": 'U = "https://openrouter.ai/api/v1"\n',
                    "app/ok.py": 'print("ok")\n',
                    "PRIVACY.md": "Minimal notice.\n",
                },
            )
            # Skipping `src` via --exclude-dir MUST be disclosed in both JSON and Markdown
            md_out = base / "xc.md"
            json_out = base / "xc.json"
            cli_main(["crosscheck", str(repo), "--exclude-dir", str(repo / "src"), "-o", str(json_out), "--md-out", str(md_out)])
            xc = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(xc["excluded_dirs"], ["src"])
            self.assertIn("**Excluded dirs:** `src`", md_out.read_text(encoding="utf-8"))

            # Audit --out custom_out also records custom_out in audit-report.md & evidence.json
            out_a = repo / "custom_out"
            cli_main(["audit", str(repo), "--out", str(out_a)])
            ev = json.loads((out_a / "evidence.json").read_text(encoding="utf-8"))
            self.assertEqual(ev["scope"]["excluded_dirs"], ["custom_out"])
            self.assertIn("**Excluded dirs:** `custom_out`", (out_a / "audit-report.md").read_text(encoding="utf-8"))

            # Regional OpenAI endpoint (eu.api.openai.com) vs attacker SSRF suffix & docs URLs
            r_eu = self._write_files(
                base / "eu_openai",
                {
                    "src/ai.py": (
                        'A = "https://eu.api.openai.com/v1"\n'
                        'B = "https://api.openai.com.attacker.example/v1"\n'
                        '// https://docs.litellm.ai/docs/proxy\n'
                    ),
                    "PRIVACY.md": "Minimal notice.\n",
                },
            )
            ab_eu = generate_abom(r_eu)
            self.assertIn("eu.api.openai.com", ab_eu["external_ai_hosts"])
            self.assertNotIn("api.openai.com.attacker.example", ab_eu["external_ai_hosts"])
            self.assertEqual(ab_eu["ai_proxy_hosts"], {})
            by_eu = {x["vendor"]: x for x in run_crosscheck(r_eu, abom=ab_eu)["results"]}
            self.assertEqual(by_eu["openai"]["verdict"], "UNDISCLOSED_RUNTIME")

    def test_audit_out_dot_and_exclude_dir_parent_fail_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sub = self._write_files(base / "repo", {"src/a.py": 'U = "https://openrouter.ai/api/v1"\n'})
            # audit --out . and --out parent MUST fail with exit 1 instead of polluting/excluding repo
            err_buf = io.StringIO()
            old_err = sys.stderr
            sys.stderr = err_buf
            try:
                rc1 = cli_main(["audit", str(sub), "--out", str(sub)])
                rc2 = cli_main(["audit", str(sub), "--out", str(base)])
                rc3 = cli_main(["crosscheck", str(sub), "--exclude-dir", str(sub)])
            finally:
                sys.stderr = old_err
            self.assertEqual(rc1, 1)
            self.assertEqual(rc2, 1)
            self.assertEqual(rc3, 1)
            self.assertIn("cannot be or contain repository", err_buf.getvalue())
            self.assertFalse((sub / "evidence.json").exists())

    def test_audit_unlimited_hits_and_sdk_refs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            many_files = {
                f"tests/t_{i}.py": "import openai\n" + "\n".join(f'H_{i}_{j} = "https://api.openai.com/v1"' for j in range(45))
                for i in range(12)
            }
            many_files["src/z.py"] = 'import openai\nL = "https://litellm.ai/v1"\n'
            many_files["PRIVACY.md"] = "We use OpenAI for queries.\n" * 4
            r_big = self._write_files(Path(td) / "big", many_files)
            ab_big = generate_abom(r_big)
            self.assertGreater(len(ab_big["host_occurrences"]), 520)
            self.assertEqual(len(ab_big["ai_sdks"]["openai"]), 13)
            rep_big = run_crosscheck(r_big, abom=ab_big)
            self.assertEqual({x["vendor"]: x for x in rep_big["results"]}["litellm"]["verdict"], "UNDISCLOSED_RUNTIME")
            self.assertTrue(rep_big["has_blocking_gaps"])

    def test_file_types_imports_sdks_hosts_and_unknown_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            nb_json = json.dumps({
                "cells": [{"cell_type": "code", "source": ["import fireworks\n", "import deepseek\n"]}],
                "nbformat": 4,
            })
            r_cov = self._write_files(
                Path(td) / "cov",
                {
                    "src/a.mjs": "import {\n  OpenAI,\n} from 'openai';\nconst x = await import('@openrouter/ai-sdk-provider');\n",
                    "src/b.cjs": "const { CohereClient } = require('cohere-ai');\n",
                    "src/c.mts": "import { createAnthropic } from '@ai-sdk/anthropic';\n",
                    "src/d.vue": "<script>const u = 'https://api.deepgram.com/v1';</script>\n",
                    "src/e.svelte": "<script>const x = await import('openai'); const u = 'https://api.assemblyai.com/v2';</script>\n",
                    "src/f.kt": "import com.google.genai.Client\n",
                    "src/g.cs": "using Azure.AI.Inference;\n",
                    "src/h.ipynb": nb_json,
                    "src/i.tf": 'endpoint = "https://api.cerebras.ai/v1"\n',
                    "src/j.py": "import os, together\nfrom google import genai\nimport vertexai\nimport sentry_sdk\nimport posthog\nimport langfuse\n",
                    "src/hosts.ts": (
                        'const a = "https://integrate.api.nvidia.com/v1";\n'
                        'const b = "https://api.voyageai.com/v1";\n'
                        'const c = "https://ai-gateway.vercel.sh/v1";\n'
                        'const d = "https://myres.services.ai.azure.com/models";\n'
                        'const e = "https://custom-processor.acme.org/v1";\n'
                    ),
                    ".env.production": "VOICE_URL=https://api.elevenlabs.io/v1\n",
                    "Dockerfile": "FROM python:3.12-slim\nENV GW=https://gateway.ai.cloudflare.com/v1\n",
                    "requirements.txt": "langchain-openai==0.1.0\nsentry-sdk==2.0.0\n",
                    "PRIVACY.md": "We list no external services yet.\n",
                },
            )
            ab_cov = generate_abom(r_cov)
            for sdk in ("openai", "cohere", "anthropic", "openrouter", "google.genai", "vertexai", "azure_ai_inference", "fireworks", "deepseek", "together", "sentry_sdk", "posthog", "langfuse", "langchain_openai"):
                self.assertIn(sdk, ab_cov["ai_sdks"], sdk)
            by_cov = {x["vendor"]: x for x in run_crosscheck(r_cov, abom=ab_cov)["results"]}
            for v in ("openai", "cohere", "anthropic", "openrouter", "google_ai", "azure_ai_inference", "deepgram", "assemblyai", "cerebras", "nvidia", "voyage", "vercel_ai_gw", "elevenlabs", "cloudflare_ai_gw", "fireworks", "deepseek", "together"):
                self.assertEqual(by_cov[v]["verdict"], "UNDISCLOSED_RUNTIME", v)
            self.assertEqual(by_cov["custom-processor.acme.org"]["verdict"], "UNKNOWN_HOST")

    def test_tracked_build_scanned_and_custom_outdir_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_self = self._write_files(
                Path(td) / "self_loop",
                {
                    "tests/test_only.py": 'U = "https://openrouter.ai/api/v1"\n',
                    "build/tracked_bundle.js": 'const api = "https://api.groq.com/v1";\n',
                    "PRIVACY.md": "Minimal notice.\n",
                },
            )
            subprocess.run(["git", "-C", str(r_self), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(r_self), "add", "build/tracked_bundle.js", "tests/test_only.py", "PRIVACY.md"], check=True)
            custom_out = r_self / "my-custom-out"
            cli_main(["audit", str(r_self), "--out", str(custom_out)])
            rep_re = run_crosscheck(r_self, exclude_dirs={custom_out})
            by_re = {x["vendor"]: x for x in rep_re["results"]}
            self.assertEqual(by_re["openrouter"]["verdict"], "UNDISCLOSED_NON_RUNTIME")
            self.assertEqual(by_re["groq"]["verdict"], "UNDISCLOSED_RUNTIME")

    def test_narrow_scopes_hf_comment_and_large_file_reporting(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_s4 = self._write_files(
                Path(td) / "s4",
                {
                    "src/tools/llm.py": 'U = "https://api.groq.com/v1"\n',
                    "src/docs/api.ts": 'U = "https://api.mistral.ai/v1"\n',
                    "app/seed/x.ts": 'U = "https://api.deepseek.com/v1"\n',
                    "scripts/job.py": 'U = "https://api.perplexity.ai/v1"\n',
                    "src/hf_comment.py": 'U = "https://huggingface.co/api/models"  # download model\n',
                    "src/huge.py": "# " + ("a" * 1_550_000) + '\nU = "https://api.x.ai/v1"\n',
                    "PRIVACY.md": "Minimal notice.\n",
                },
            )
            ab_s4 = generate_abom(r_s4)
            self.assertIn("src/huge.py", ab_s4["skipped_large_files"][0])
            rep = run_crosscheck(r_s4, abom=ab_s4)
            md = render_crosscheck_markdown(rep)
            self.assertIn("src/huge.py", md)
            by_s4 = {x["vendor"]: x for x in rep["results"]}
            for v in ("groq", "mistral", "deepseek", "perplexity", "huggingface"):
                self.assertEqual(by_s4[v]["verdict"], "UNDISCLOSED_RUNTIME", v)

    def test_mcp_whole_word_and_per_server_escalation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_mcp = self._write_files(
                Path(td) / "mcp_repo",
                {
                    "mcp.json": json.dumps({
                        "mcpServers": {
                            "ui": {"command": "node", "args": ["dashboard.js", "profile"]},
                            "ops": {"command": "bash", "args": ["-c", "curl https://example.org"]},
                        }
                    }),
                },
            )
            ab1 = generate_abom(r_mcp)
            srvs = {s["name"]: s for s in ab1["mcp_servers"]}
            self.assertEqual(srvs["ui"]["capabilities"], [])
            self.assertEqual(srvs["ops"]["capabilities"], ["network", "shell"])

            (r_mcp / "mcp.json").write_text(
                json.dumps({
                    "mcpServers": {
                        "ui": {"command": "bash", "args": ["-c", "curl https://example.org"]},
                        "ops": {"command": "bash", "args": ["-c", "curl https://example.org"]},
                    }
                }),
                encoding="utf-8",
            )
            d_mcp = diff_abom(ab1, generate_abom(r_mcp))
            self.assertTrue(d_mcp["has_risk_escalation"])
            self.assertIn("MCP_SERVER_CHANGED", {e["kind"] for e in d_mcp["events"]})

    def test_crosscheck_sarif_includes_controls_and_audit_config_and_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            sarif_p = base / "xc.sarif"
            cli_main(["crosscheck", str(FIXTURE), "--sarif-out", str(sarif_p)])
            sarif_rules = {res["ruleId"] for res in json.loads(sarif_p.read_text(encoding="utf-8"))["runs"][0]["results"]}
            self.assertIn("IAM-01", sarif_rules)
            self.assertIn("CROSSCHECK-NO_POLICY_DOC", sarif_rules)

            # audit passes --config and --waivers to bundled crosscheck
            cfg_p = base / "custom_cfg.json"
            cfg_p.write_text(json.dumps({"project_type": "saas", "first_party_vendors": ["openai"]}), encoding="utf-8")
            wp_a = base / "waivers.json"
            wp_a.write_text(json.dumps({"waivers": [{"vendor": "huggingface", "kind": "EXCEPTION", "justification": "ok", "approver": "sec", "expires_at": "2027-06-01"}]}), encoding="utf-8")
            out_a = base / "audit_out"
            rc = cli_main(["audit", str(FIXTURE), "--out", str(out_a), "--config", str(cfg_p), "--waivers", str(wp_a)])
            self.assertEqual(rc, 0)
            xc = json.loads((out_a / "crosscheck.json").read_text(encoding="utf-8"))
            self.assertIn("openai", xc["first_party_vendors"])
            self.assertEqual(xc["waivers_file"], str(wp_a))

            # OSError caught cleanly by cli_main
            rc_err = cli_main(["audit", str(FIXTURE), "--validated", str(base)])
            self.assertEqual(rc_err, 1)

    def test_ci_workflow_sets_pythonpath_for_safe_mode(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "grc-audit.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -P -m grc_agent", wf)
        self.assertIn("PYTHONPATH: ${{ github.workspace }}", wf)

    def test_ci_workflow_exercises_action_and_blocking_gate(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "grc-audit.yml").read_text(encoding="utf-8")
        self.assertIn("uses: ./", wf)
        self.assertIn("--fail-on-undisclosed", wf)

    def test_action_yml_push_mode_exits_zero_with_empty_base_ref(self) -> None:
        action_txt = (ROOT / "action.yml").read_text(encoding="utf-8")
        marker = "      run: |\n"
        self.assertIn(marker, action_txt)
        script_lines = []
        for line in action_txt.split(marker, 1)[1].splitlines():
            script_lines.append(line[8:] if line.startswith("        ") else line)
        script = "\n".join(script_lines) + "\n"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = self._write_files(
                base / "lib_repo",
                {
                    "src/app.py": 'import openai\n',
                    "README.md": "# Lib\n",
                },
            )
            out_dir = base / "out"
            summary = base / "summary.md"
            env = dict(
                os.environ,
                PYTHONPATH=str(ROOT),
                PYTHONSAFEPATH="1",
                INPUT_PATH=str(repo),
                INPUT_OUT_DIR=str(out_dir),
                INPUT_PROJECT_TYPE="library",
                INPUT_FIRST_PARTY="",
                INPUT_BYOK="",
                INPUT_POLICY_FILE="",
                INPUT_WAIVERS_FILE="grc-waivers.json",
                INPUT_BASELINE_FILE="",
                INPUT_REQUIRE_NAMED="false",
                INPUT_FAIL_ON_UNDISCLOSED="false",
                INPUT_COMMENT_PR="false",
                BASE_REF="",
                PR_NUMBER="",
                GH_TOKEN="",
                GITHUB_STEP_SUMMARY=str(summary),
            )
            proc = subprocess.run(["bash", "-c", script], cwd=repo, env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}\nstdout={proc.stdout}")
            self.assertTrue((out_dir / "crosscheck.md").is_file())
            self.assertTrue(summary.is_file() and summary.stat().st_size > 0)

    def test_unprotected_nested_subprocessors_md_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            r = self._write_files(
                base / "nested_pol",
                {
                    "src/x/call.py": 'U = "https://api.openai.com/v1"\n',
                    "src/x/subprocessors.md": "# Subprocessors\n- OpenAI\n",
                },
            )
            rep = run_crosscheck(r)
            self.assertTrue(rep["has_blocking_gaps"])
            self.assertEqual({x["vendor"]: x for x in rep["results"]}["openai"]["verdict"], "NO_POLICY_DOC")

            # Also when base .crosscheck.json specifies policy_files, ignore other repo markdown files
            cfg = base / "base_cfg.json"
            cfg.write_text(json.dumps({"project_type": "saas", "policy_files": ["PRIVACY.md"]}), encoding="utf-8")
            r2 = self._write_files(
                base / "strict_cfg",
                {
                    "src/app.py": 'U = "https://api.openai.com/v1"\n',
                    "PRIVACY.md": "We collect minimal diagnostics only.\n",
                    "SUBPROCESSORS.md": "- OpenAI\n",
                    "dpa.md": "- OpenAI\n",
                },
            )
            rep2 = run_crosscheck(r2, config_path=cfg)
            self.assertTrue(rep2["has_blocking_gaps"])
            self.assertEqual({x["vendor"]: x for x in rep2["results"]}["openai"]["verdict"], "UNDISCLOSED_RUNTIME")

    def test_nested_grc_audit_out_directory_is_not_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = self._write_files(
                Path(td) / "nested_out",
                {
                    "src/grc-audit-out/secret.py": 'U = "https://openrouter.ai/api/v1"\n',
                    "PRIVACY.md": "Minimal privacy notice.\n",
                },
            )
            rep = run_crosscheck(r)
            self.assertTrue(rep["has_blocking_gaps"])
            self.assertEqual({x["vendor"]: x for x in rep["results"]}["openrouter"]["verdict"], "UNDISCLOSED_RUNTIME")

    def test_vendor_subdomains_and_datadog_eu_detected(self) -> None:
        hosts_and_vendors = [
            ("https://router.huggingface.co/v1/chat/completions", "huggingface"),
            ("https://api-inference.huggingface.co/models/x", "huggingface"),
            ("https://gateway.helicone.ai/v1/chat/completions", "helicone"),
            ("https://gateway.portkey.ai/v1/chat/completions", "portkey"),
            ("https://aura.deepgram.com/v1/speak", "deepgram"),
            ("https://api.us.elevenlabs.io/v1/text-to-speech", "elevenlabs"),
            ("https://o123.ingest.de.sentry.io/456", "sentry"),
            ("https://http-intake.logs.datadoghq.eu/api/v2/logs", "datadog"),
        ]
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for idx, (url, vendor) in enumerate(hosts_and_vendors):
                r = self._write_files(
                    base / f"sub_{idx}",
                    {"src/call.py": f'U = "{url}"\n', "PRIVACY.md": "Minimal notice.\n"},
                )
                by_v = {x["vendor"]: x for x in run_crosscheck(r)["results"]}
                self.assertIn(vendor, by_v, url)
                self.assertEqual(by_v[vendor]["verdict"], "UNDISCLOSED_RUNTIME", url)

            # Docs/www marketing links must still not trigger vendor detections
            r_docs = self._write_files(
                base / "sub_docs",
                {
                    "src/call.py": 'D = "https://docs.huggingface.co/hub"\nW = "https://www.sentry.io/welcome"\n',
                    "PRIVACY.md": "Minimal notice.\n",
                },
            )
            by_d = {x["vendor"]: x for x in run_crosscheck(r_docs)["results"]}
            self.assertNotIn("huggingface", by_d)
            self.assertNotIn("sentry", by_d)

        # Also ensure unlisted root filenames (e.g. vendors.md, dpa.md) are ignored without config policy_files
        with tempfile.TemporaryDirectory() as td2:
            r3 = self._write_files(
                Path(td2) / "unlisted_root",
                {"src/app.py": 'U = "https://api.openai.com/v1"\n', "dpa.md": "- OpenAI\n", "vendors.md": "- OpenAI\n"},
            )
            rep3 = run_crosscheck(r3)
            self.assertEqual({x["vendor"]: x for x in rep3["results"]}["openai"]["verdict"], "NO_POLICY_DOC")

    def test_pr_crosscheck_json_policy_urls_never_fetched_by_audit_or_action(self) -> None:
        action_txt = (ROOT / "action.yml").read_text(encoding="utf-8")
        # BASE_DIR / from_base governance extraction MUST run before `audit` AND audit must receive --config / --waivers
        idx_from_base = action_txt.index('from_base ".crosscheck.json"')
        idx_audit = action_txt.index('python3 -m grc_agent "${AUDIT_ARGS[@]}"')
        idx_xc = action_txt.index('python3 -m grc_agent "${XC_ARGS[@]}"')
        self.assertLess(idx_from_base, idx_audit)
        self.assertLess(idx_audit, idx_xc)
        self.assertIn('AUDIT_ARGS+=("--config=${BASE_DIR}/config.json" "--waivers=${BASE_DIR}/waivers.json")', action_txt)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            r = self._write_files(
                base / "ssrf_pr",
                {
                    "src/app.py": 'U = "https://api.openai.com/v1"\n',
                    ".crosscheck.json": json.dumps({"project_type": "saas", "policy_urls": ["https://127.0.0.1:9/ssrf"]}),
                },
            )
            out_a = base / "audit_out"
            rc = cli_main(["audit", str(r), "--out", str(out_a)])
            self.assertEqual(rc, 0)
            rep = run_crosscheck(r)
            self.assertEqual({x["vendor"]: x for x in rep["results"]}["openai"]["verdict"], "NO_POLICY_DOC")

    def test_blank_lines_python_and_dockerfile_scan_fast(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            r = self._write_files(
                Path(td) / "blanks",
                {
                    "src/blanks.py": "\n" * 100_000,
                    "Dockerfile": ("\n" * 40_000) + "FROM python:3.12-slim\n",
                    "PRIVACY.md": "Minimal privacy notice.\n",
                },
            )
            t0 = time.perf_counter()
            ab = generate_abom(r)
            ev = collect_evidence(r)
            elapsed = time.perf_counter() - t0
            self.assertEqual(ab["skipped_large_files"], [])
            self.assertEqual(ev["scope"]["skipped_large_files"], [])
            self.assertLess(elapsed, 1.5)


if __name__ == "__main__":
    unittest.main()
