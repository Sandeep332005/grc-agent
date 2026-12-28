"""Regression tests for the 0.1.1 fixes (each one failed on 0.1.0)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import grc_agent
from grc_agent.abom import generate_abom
from grc_agent.cli import main as cli_main
from grc_agent.collect import DEFAULT_CATALOG, collect_evidence
from grc_agent.crosscheck import render_crosscheck_markdown, run_crosscheck
from grc_agent.report import build_sarif
from grc_agent.scope import git_info
from grc_agent.validate import validate_findings

OPENAI = {"src/a.py": 'U = "https://api.openai.com/v1"\n'}


def git(cwd: Path, *args: str) -> str:
    cmd = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args]
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


class Base(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self._n = 0

    def write(self, files: dict[str, str], root: Path | None = None) -> Path:
        self._n += 1
        root = root or self.tmp / f"r{self._n}"
        for rel, txt in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(txt, encoding="utf-8")
        return root

    def verdicts(self, files: dict[str, str], **kw) -> tuple[dict[str, str], bool]:
        rep = run_crosscheck(self.write(files), **kw)
        return {r["vendor"]: r["verdict"] for r in rep["results"]}, rep["has_blocking_gaps"]


class TestDeniedVendorsNeverDisclosed(Base):
    def test_vendor_under_denial_intro_or_heading_blocks(self) -> None:
        for policy in (
            "We do not use the following providers:\n\n- OpenAI\n- Groq\n",
            "## Vendors we do not use\n\n- OpenAI\n",
            "## Prohibited vendors\n\n### AI\n\n| Vendor |\n| --- |\n| OpenAI |\n",
            "**Vendors we no longer use**\n\n- OpenAI\n",
            "- OpenAI\n  is not used by us\n",
        ):
            with self.subTest(policy=policy):
                v, blocking = self.verdicts({**OPENAI, "PRIVACY.md": policy})
                self.assertEqual(v["openai"], "NEGATED_CONTRADICTION")
                self.assertTrue(blocking)

    def test_html_comment_is_not_a_disclosure(self) -> None:
        v, _ = self.verdicts({**OPENAI, "PRIVACY.md": "Hello.\n<!--\n- OpenAI\n-->\n"})
        self.assertEqual(v["openai"], "UNDISCLOSED_RUNTIME")

    def test_real_disclosures_still_pass(self) -> None:
        for policy in (
            "## Vendors we do not use\n\n- Groq\n\n## Sub-processors\n\n- OpenAI\n",
            "| Vendor | Data Handling |\n| --- | --- |\n| OpenAI | No training on your data |\n",
            "| Vendor | Data Handling |\n| --- | --- |\n| OpenAI | Not used for model training; zero data retention |\n",
            "- OpenAI (no data retention)\n",
            "| Vendor | AI Provider |\n| --- | --- |\n| OpenAI | Chat completions |\n\nWe never send personal data to OpenAI for training.\n",
            "We do not sell your data.\n\n- OpenAI\n",
            "# Do Not Sell or Share My Personal Information\n\n- OpenAI\n",
            "These providers do not use your data for training:\n\n- OpenAI\n",
            "We do not use these:\n\n- Groq\n\nOur providers are:\n\n- OpenAI\n",
        ):
            with self.subTest(policy=policy):
                v, blocking = self.verdicts({**OPENAI, "PRIVACY.md": policy})
                self.assertEqual(v["openai"], "DISCLOSED")
                self.assertFalse(blocking)

    def test_table_vendor_denials_and_mixed_disclose_deny_contradictions_still_block(self) -> None:
        for table_denial in (
            "| Vendor | Status |\n| --- | --- |\n| OpenAI | Not used |\n",
            "| Vendor | Status |\n| --- | --- |\n| OpenAI | No longer used; no training |\n",
        ):
            with self.subTest(policy=table_denial):
                v, blocking = self.verdicts({**OPENAI, "PRIVACY.md": table_denial})
                self.assertEqual(v["openai"], "NEGATED_CONTRADICTION")
                self.assertTrue(blocking)

        mixed_repo = self.write({
            **OPENAI,
            "PRIVACY.md": "## Sub-processors\n\n- OpenAI\n\n## Legacy\n\nWe do not use OpenAI.\n",
        })
        rep = run_crosscheck(mixed_repo)
        by_v = {r["vendor"]: r for r in rep["results"]}
        self.assertEqual(by_v["openai"]["verdict"], "NEEDS_REVIEW")
        self.assertTrue(rep["has_blocking_gaps"])
        self.assertEqual(len(by_v["openai"]["policy_citations"]), 2)

        wp = self.tmp / "mixed-waiver.json"
        wp.write_text(json.dumps({
            "schema": "grc-agent.waivers/v1",
            "waivers": [{
                "vendor": "openai",
                "kind": "EXCEPTION",
                "justification": "Reviewed conflicting section wording pending doc cleanup.",
                "approver": "sec-lead",
                "expires_at": "2027-06-01",
                "allow_negated_override": True,
            }],
        }))
        w_rep = run_crosscheck(mixed_repo, waivers_path=wp, today=__import__("datetime").date(2026, 12, 1))
        self.assertEqual({r["vendor"]: r["verdict"] for r in w_rep["results"]}["openai"], "WAIVED_NEGATED")
        self.assertFalse(w_rep["has_blocking_gaps"])


class TestSdkCoverage(Base):
    def test_previously_missed_sdks_block(self) -> None:
        cases = {
            "a.ts": ('import { X } from "@aws-sdk/client-bedrock-runtime";', "aws_bedrock"),
            "b.ts": ('import { mistral } from "@ai-sdk/mistral";', "mistral"),
            "c.ts": ('import { azure } from "@ai-sdk/azure";', "azure_openai"),
            "d.ts": ('import { t } from "@ai-sdk/togetherai";', "together"),
            "e.ts": ('import { p } from "@ai-sdk/perplexity";', "perplexity"),
            "f.ts": ('import { G } from "@langchain/google-genai";', "google_ai"),
            "g.ts": ('import { G } from "@langchain/groq";', "groq"),
            "h.py": ("from langchain_google_genai import X", "google_ai"),
            "i.py": ("from langchain_groq import X", "groq"),
            "j.py": ("from langchain_mistralai import X", "mistral"),
            "k.py": ('U = "https://api.together.ai/v1"', "together"),
        }
        for name, (code, vendor) in cases.items():
            with self.subTest(code=code):
                v, _ = self.verdicts({f"src/{name}": code + "\n", "PRIVACY.md": "We use Stripe.\n"})
                self.assertEqual(v, {vendor: "UNDISCLOSED_RUNTIME"})

    def test_package_json_scoped_dependencies(self) -> None:
        deps = '{\n  "dependencies": {\n    "@aws-sdk/client-bedrock-runtime": "^3",\n    "@langchain/groq": "^1",\n    "@aws-sdk/client-s3": "^3"\n  }\n}\n'
        v, _ = self.verdicts({"package.json": deps, "PRIVACY.md": "We use Stripe.\n"})
        self.assertEqual(set(v), {"aws_bedrock", "groq"})

    def test_huggingface_hub_download_vs_inference_client(self) -> None:
        v_dl, b_dl = self.verdicts({
            "src/dl.py": "from huggingface_hub import hf_hub_download\n",
            "requirements.txt": "huggingface-hub==0.28.0\n",
            "PRIVACY.md": "We use Stripe.\n",
        })
        self.assertEqual(v_dl, {"huggingface": "MODEL_DOWNLOAD"})
        self.assertFalse(b_dl)

        v_inf, b_inf = self.verdicts({
            "src/inf.py": "import os\nfrom huggingface_hub import InferenceClient\n",
            "PRIVACY.md": "We use Stripe.\n",
        })
        self.assertEqual(v_inf, {"huggingface": "UNDISCLOSED_RUNTIME"})
        self.assertTrue(b_inf)

        v_mix, b_mix = self.verdicts({
            "requirements.txt": "huggingface-hub==0.28.0\n",
            "src/dl.py": "from huggingface_hub import hf_hub_download\n",
            "src/inf.py": "import os\nfrom huggingface_hub import InferenceClient\n",
            "PRIVACY.md": "We use Stripe.\n",
        })
        self.assertEqual(v_mix, {"huggingface": "UNDISCLOSED_RUNTIME"})
        self.assertTrue(b_mix)

        rep = run_crosscheck(self.write({
            "src/inf.py": "import os\nfrom huggingface_hub import InferenceClient\n",
            "PRIVACY.md": "We use Stripe.\n",
        }))
        cite = rep["results"][0]["code_citations"][0]
        self.assertEqual(cite["line"], 2)
        self.assertTrue(cite["line_sha256"])
        self.assertNotIn("l:``", render_crosscheck_markdown(rep))

    def test_legacy_abom_without_line_hash_renders_cleanly(self) -> None:
        repo = self.write({"src/a.py": "import openai\n", "PRIVACY.md": "We use Stripe.\n"})
        abom = generate_abom(repo)
        abom["ai_sdks"]["openai"][0].pop("line_sha256", None)
        md = render_crosscheck_markdown(run_crosscheck(repo, abom=abom))
        self.assertNotIn("l:``", md)


class TestBaselineAndOwnFiles(Base):
    def test_regenerated_baseline_and_require_named(self) -> None:
        repo = self.write({**OPENAI, "PRIVACY.md": "We use Stripe.\n"})
        first = run_crosscheck(repo)
        second = run_crosscheck(repo, baseline=first)
        third = run_crosscheck(repo, baseline=second)
        self.assertEqual([r["has_blocking_gaps"] for r in (first, second, third)], [True, False, False])

        repo = self.write({**OPENAI, "PRIVACY.md": "We share data with third-party AI providers.\n"})
        named = run_crosscheck(repo, require_named=True)
        self.assertTrue(named["has_blocking_gaps"])
        self.assertIn("CROSSCHECK-DISCLOSED_BY_CATEGORY", json.dumps(build_sarif(crosscheck=named)))
        self.assertFalse(run_crosscheck(repo, require_named=True, baseline=named)["has_blocking_gaps"])
        # A category-only baseline must not excuse losing the category disclosure altogether.
        (repo / "PRIVACY.md").write_text("We use Stripe.\n", encoding="utf-8")
        self.assertTrue(run_crosscheck(repo, require_named=True, baseline=named)["has_blocking_gaps"])

    def test_waivers_and_own_report_are_not_scanned_as_code(self) -> None:
        waivers = json.dumps({"waivers": [{"host": "openrouter.ai"}]})
        repo = self.write({
            "a.py": "x = 1\n",
            "PRIVACY.md": "Hi.\n",
            "grc-waivers.json": waivers,
            "compliance/custom-waivers.json": waivers,
            "ops/xc.json": '{"project_type": "saas", "waivers_file": "compliance/custom-waivers.json", "note": "openrouter.ai"}',
            "crosscheck.json": '{"h": "openrouter.ai"}',
        })
        out = repo / "crosscheck.json"
        self.assertEqual(
            cli_main([
                "crosscheck", str(repo),
                "--config", str(repo / "ops/xc.json"),
                "-o", str(out),
                "--md-out", str(repo / "x.md"),
                "--fail-on-undisclosed",
            ]),
            0,
        )
        self.assertEqual(json.loads(out.read_text())["excluded_dirs"], ["crosscheck.json"])

    def test_untracked_root_grc_audit_out_ignored_even_with_custom_out_dir(self) -> None:
        repo = self.write({
            "src/a.py": "x = 1\n",
            "grc-audit-out/abom.json": '{"ai_sdks": {"openai": []}}\n',
            "grc-audit-out/leak.py": 'U = "https://openrouter.ai/api"\n',
        })
        ev = collect_evidence(repo, exclude_dirs={self.tmp / "other-out"})
        ai02 = next(c["status"] for c in ev["controls"] if c["control_id"] == "AI-02")
        self.assertEqual(ai02, "UNKNOWN")
        self.assertEqual(generate_abom(repo, exclude_dirs={self.tmp / "other-out"})["host_occurrences"], [])


class TestGitHandling(Base):
    def test_monorepo_subdir_keeps_commit_and_tracked_dist(self) -> None:
        repo = self.write({"app/dist/r.js": 'U="https://openrouter.ai/api"\n', "app/PRIVACY.md": "We use Stripe.\n"})
        git(repo, "init", "-q")
        git(repo, "add", "-Af")
        git(repo, "commit", "-qm", "x")
        rep = run_crosscheck(repo / "app")
        self.assertEqual(rep["git_commit"], git(repo, "rev-parse", "HEAD"))
        self.assertEqual([r["vendor"] for r in rep["results"]], ["openrouter"])
        (repo / "untracked").mkdir()
        self.assertEqual(git_info(repo / "untracked")["commit"], "non-git")

    def test_ignored_env_is_not_a_committed_secret(self) -> None:
        repo = self.write({".gitignore": ".env\n*.pem\n", ".env": "API_KEY=abcdefghij0123456789\n"})
        git(repo, "init", "-q")

        def iam03() -> str:
            return next(c["status"] for c in collect_evidence(repo)["controls"] if c["control_id"] == "IAM-03")

        self.assertEqual(iam03(), "PARTIAL")
        git(repo, "add", "-f", ".env")
        self.assertEqual(iam03(), "FAIL")


class TestPackagingAndValidator(Base):
    def test_catalog_ships_inside_package(self) -> None:
        self.assertEqual(DEFAULT_CATALOG.parent.parent, Path(grc_agent.__file__).resolve().parent)
        self.assertIn(f'version = "{grc_agent.__version__}"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        df_txt = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("git", df_txt)
        self.assertIn("safe.directory", df_txt)

    def test_malformed_findings_are_downgraded_not_crashing(self) -> None:
        ev = {"controls": [{"control_id": "IAM-01"}]}
        res = validate_findings(self.write({"a.py": ""}), ev, ["x", {"control_id": "IAM-01", "status": "PASS", "citations": "a.py:1"}])
        self.assertEqual([f["verified_status"] for f in res["findings"]], ["UNKNOWN", "UNKNOWN"])


@unittest.skipIf(sys.version_info < (3, 11), "action.yml requires Python 3.11+")
class TestActionOnPullRequest(Base):
    """Runs the action.yml script against a real base/PR git pair, with a stub `gh`."""

    def setUp(self) -> None:
        super().setUp()
        body = (ROOT / "action.yml").read_text(encoding="utf-8").split("      run: |\n", 1)[1]
        self.script = "\n".join(ln[8:] if ln.startswith("        ") else ln for ln in body.splitlines()) + "\n"
        self.origin = self.write({"web/PRIVACY.md": "We use Stripe.\n", "web/.crosscheck.json": '{"project_type": "saas", "byok_providers": ["groq"]}'})
        git(self.origin, "init", "-q", "-b", "main")
        git(self.origin, "add", "-A")
        git(self.origin, "commit", "-qm", "base")
        self.pr = self.tmp / "pr"
        git(self.tmp, "clone", "-q", str(self.origin), str(self.pr))

    def run_action(self, **over: str) -> subprocess.CompletedProcess[str]:
        git(self.pr, "add", "-A")
        git(self.pr, "commit", "-qm", "pr", "--allow-empty")
        env = dict(
            os.environ, PYTHONPATH=str(ROOT), PYTHONSAFEPATH="1", INPUT_PATH="web", INPUT_OUT_DIR=str(self.tmp / "out"),
            INPUT_PROJECT_TYPE="library", INPUT_FIRST_PARTY="", INPUT_BYOK="", INPUT_POLICY_FILE="",
            INPUT_WAIVERS_FILE="grc-waivers.json", INPUT_BASELINE_FILE="", INPUT_REQUIRE_NAMED="false",
            INPUT_FAIL_ON_UNDISCLOSED="true", INPUT_COMMENT_PR="false", BASE_REF="main", PR_NUMBER="7", GH_TOKEN="",
            GITHUB_REPOSITORY="o/r", GITHUB_WORKSPACE=str(self.pr), GITHUB_STEP_SUMMARY=str(self.tmp / "summary.md"),
        )
        env.update(over)
        return subprocess.run(["bash", "-c", self.script], cwd=self.pr, env=env, capture_output=True, text=True)

    def test_base_package_config_wins_over_pr_edit(self) -> None:
        self.write({"web/src/a.py": "import openai\nimport groq\n", "web/.crosscheck.json": '{"first_party_vendors": ["openai"]}'}, self.pr)
        proc = self.run_action()
        self.assertEqual(proc.returncode, 10, proc.stderr)
        rep = json.loads((self.tmp / "out" / "crosscheck.json").read_text())
        self.assertEqual({r["vendor"]: r["verdict"] for r in rep["results"]}, {"groq": "BYOK_USER_CHOICE", "openai": "UNDISCLOSED_RUNTIME"})
        self.assertIn("web/.crosscheck.json", (self.tmp / "summary.md").read_text())

    def test_code_hidden_in_out_dir_is_refused(self) -> None:
        self.write({"grc-audit-out/a.py": "import openai\n"}, self.pr)
        proc = self.run_action(INPUT_PATH=".", INPUT_OUT_DIR="grc-audit-out")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not scanned", proc.stdout)

    def test_comment_is_created_once_then_updated(self) -> None:
        log = self.tmp / "gh.log"
        stub = self.write({"gh": '#!/bin/sh\necho "$*" >> "$GH_LOG"\ncase "$*" in *--paginate*) printf "%s" "$GH_CID";; esac\n'})
        (stub / "gh").chmod(0o755)
        env = {"PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", "GH_LOG": str(log), "INPUT_COMMENT_PR": "true"}
        self.assertEqual(self.run_action(**env, GH_CID="").returncode, 0)
        self.assertIn("pr comment 7", log.read_text())
        log.write_text("")
        self.assertEqual(self.run_action(**env, GH_CID="42\n").returncode, 0)
        self.assertIn("-X PATCH repos/o/r/issues/comments/42", log.read_text())
        self.assertNotIn("pr comment", log.read_text())
        self.assertTrue((self.tmp / "out" / "pr-comment.md").read_text().startswith("<!-- grc-agent:crosscheck -->"))
        self.assertIn('(.body // \\"\\")', self.script)
        # If PATCH fails (e.g. insufficient permission on existing comment), fall back to creating a fresh comment
        stub_fail = self.write({"gh": '#!/bin/sh\necho "$*" >> "$GH_LOG"\ncase "$*" in *--paginate*) echo "99";; *-X\\ PATCH*) exit 1;; esac\n'})
        (stub_fail / "gh").chmod(0o755)
        log.write_text("")
        env_fail = {"PATH": f"{stub_fail}{os.pathsep}{os.environ['PATH']}", "GH_LOG": str(log), "INPUT_COMMENT_PR": "true"}
        self.assertEqual(self.run_action(**env_fail).returncode, 0)
        self.assertIn("pr comment 7", log.read_text())


if __name__ == "__main__":
    unittest.main()
