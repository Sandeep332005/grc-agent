# grc-agent

**Your PR added an AI vendor your privacy policy doesn't mention.**

`crosscheck` catches silent drift between your code and `PRIVACY.md` / `SUBPROCESSORS.md` / `SECURITY.md` at pull-request time, citing both the code line and policy line with commit and SHA-256 hashes. **The scanner makes no network calls by default** *(opt-in `--policy-url https://...` fetches a public policy doc; PR comments and SARIF uploads send findings to GitHub when enabled)*.

> **Pre-release notice:** `grc-agent` is **not** published on PyPI yet. Install from this repository only (do not run `uvx grc-agent` or `pip install grc-agent` until a release is published and the name is reserved).

## Blocked PR Example (Real Exit Code `10` Output)

Exit code **`10`** signals a policy block — kept separate from Python `argparse` usage errors (exit code `2`) so CI can distinguish a mistyped flag from an undisclosed subprocessor.

```bash
python3 -m grc_agent crosscheck /tmp/grc-pr-demo --fail-on-undisclosed
```

Key findings (regenerated from the real demo repo, **`EXIT_CODE=10`**):
- **`openrouter`** (`src/llm/router.py:1`) → **`UNDISCLOSED_RUNTIME`** (possible disclosure gap; blocks merge)
- **`openai`** (`src/llm/client.py:1`) → **`DISCLOSED`** (`SUBPROCESSORS.md:3`)
- **`huggingface`** (`evals/bench_hf.py:1`) → **`UNDISCLOSED_NON_RUNTIME`** (non-blocking eval-only ref)
- Prose-vs-CI checks (`SECURITY.md:3`): `automated_scanning` vs `SOC-03=FAIL`, `least_privilege` vs `IAM-01=FAIL` (`PARTIAL`, human review only).

## Quickstart (Source Install Only)

```bash
python3 -m pip install .
# or run straight from checkout (Python 3.9+ stdlib only):
python3 -m grc_agent crosscheck . \
  --fail-on-undisclosed \
  --md-out=crosscheck.md \
  --sarif-out=grc-agent.sarif
```

Container run (note: `Dockerfile` currently uses tag `python:3.12-slim`; pin to a verified `@sha256:...` digest before production use):

```bash
docker build -t grc-agent .
docker run --rm -v "$PWD:/repo:ro" grc-agent crosscheck /repo
```

### GitHub Action (`action.yml` — Base-Branch Protected)

On `pull_request` events, `action.yml` loads `.crosscheck.json`, `grc-waivers.json`, and any baseline from **`origin/${{ github.base_ref }}`** (never from the PR branch) so a PR cannot silently change `project_type` to `self_hosted` or add its own waiver. Any PR touching those files triggers a `CODEOWNERS` warning (see [`.github/CODEOWNERS`](.github/CODEOWNERS)).

```yaml
name: grc-crosscheck
permissions:
  contents: read
  pull-requests: write # only if comment-pr: "true"
jobs:
  grc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<pinned-40-char-sha>
      - uses: <owner>/grc-agent@<pinned-40-char-sha>
        with:
          project-type: saas # fallback only when base-branch .crosscheck.json is absent
          fail-on-undisclosed: "true"
          require-named: "false" # set "true" for contracts requiring named subprocessors
          comment-pr: "true"
```

## Real-Repo Smoke Runs (Honest Context)

These two committed reports are smoke tests showing noise filtering and commit anchoring — **not** a precision/recall benchmark. A real evaluation requires 15–20 hand-labeled SaaS repositories with real policies (planned next).

- **[`examples/benchmarks/langfuse/crosscheck.md`](examples/benchmarks/langfuse/crosscheck.md)** (`--project-type=self_hosted --first-party=langfuse`):
  - `Blocking gaps present: False` **mainly reflects the `self_hosted` setting**, which turns 11 providers into `INFO_SELF_HOSTED_OR_LIB`. The repo contains no privacy policy or subprocessor list (only a 289-byte `SECURITY.md`), so there was almost nothing to cross-check.
  - Useful signal demonstrated: `aws_bedrock` (`0/0/7` test-only), `huggingface` (`0/0/1` Storybook), `sentry` (`1/8/0`, `8` CI lockfile refs), `8` local inference refs isolated, and cross-border regions extracted (`eu-central-1`, `eu-west-1`, `us-east-1`, `us-east5`).
- **[`examples/benchmarks/gemini-cli/crosscheck.md`](examples/benchmarks/gemini-cli/crosscheck.md)** (`--project-type=library --first-party=google_ai`):
  - `google_ai` tagged **`FIRST_PARTY`** (`4/2/13`, region `us-central1`).
  - `huggingface.co` (`packages/core/src/voice/whisperModelManager.ts:140` builds the URL; line `146` runs `fetch`) downloads open Whisper model weights rather than uploading user audio or prompts, so it is now classified as **`MODEL_DOWNLOAD`** (`INFO`) instead of a likely subprocessor.

## Regulatory Hooks & Honest Boundary

> **Not legal advice.** Have counsel review final policy wording and contracts. Every finding is phrased as a *possible disclosure gap*, never a finding of legal non-compliance.

| Signal | GDPR | SOC 2 | ISO/IEC 27001 | DPDP Act (India) |
| :--- | :--- | :--- | :--- | :--- |
| `UNDISCLOSED_RUNTIME` / `NO_POLICY_DOC` (`saas` only) | **Art. 28(2) & 28(4)** *(sub-processor notice/objection)*; **Art. 13(1)(e)** *(recipients or categories)* | **CC9.2, CC2.3** *(privacy in scope: **P6.1, P6.4, P1.1**)* | **A.5.19–A.5.22** | **Sec. 8, Sec. 11(1)(b), Sec. 16** *(main duties start **May 2027**; notice hook: Sec. 5)* |
| `DISCLOSED_BY_CATEGORY` | May satisfy Art. 13(1)(e) phrasing | Review contractual scope | A.5.19–A.5.22 | Use **`--require-named`** if contracts require a named list |
| Endpoint region tag (`eu-central-1`, `us-east5`, etc.) | **Ch. V** *(cross-border)* | CC9.2 | A.5.19–A.5.22 | **Sec. 16** *(cross-border)* |
| `NEGATED_CONTRADICTION` (unqualified denial vs runtime code) | Art. 5(2), Art. 13 | CC2.3, CC9.2 | A.5.19, A.5.34 | Sec. 8 |
| Prose claim ↔ CI control (`SOC-03`, `IAM-01`, `AI-03`) | Art. 25, Art. 32 | CC6.1, CC6.3, CC7.1 | A.8.3, A.8.8 | Sec. 8(5) |

### Honest Boundary & Safeguards
- **Calling a host ≠ sending personal data.** No taint/dataflow tracing yet.
- **Regex limitations:** dynamic URLs assembled across variables can be missed; `ABOM` model-ID regex can match test strings.
- **Qualified negations:** phrases like `"never send your data to OpenAI for training"` or `"without your consent"` do **not** trigger `NEGATED_CONTRADICTION`. Genuine regex false positives can use a reviewed, expiring waiver with `"allow_negated_override": true` (`WAIVED_NEGATED`).
- **Contractual terms** (DPAs, zero-retention, no-training, consent wording) and off-repo controls (`ORG-01`: cloud MFA, live SIEM, backups, HR) cannot be proven from git alone.
- **PyTorch `torch.load` (`AI-01`):** PyTorch `>=2.6` defaults to `weights_only=True` unless `weights_only=False` or `pickle_module=` is passed; unchecked calls are flagged with that version caveat.
- **Self-audit separation:** `examples/flawed-ai-app/` intentionally contains planted `FAIL`s for testing, so always measure tool hygiene separately from fixture tests.

---

## Below the Fold: Companion Modules (v0.1 Extras)

| Command | Purpose |
| :--- | :--- |
| `audit` | Runs `scope`, `collect`, `abom`, `crosscheck`, `oscal`, `sarif`, `trust-brief`, `risk-register.csv` |
| `abom` | Agent Bill of Materials + capability-escalation diff (`--fail-on-escalation` exits `10`) |
| `validate` | Anti-hallucination gate (`sha256`, `1 <= line <= num_lines`, verbatim excerpt check) |
| `claims` | Claim-Lock (`init` / `check`, `--fail-on-broken` exits `10`) |
| `ledger` | Hash-chained JSONL log — **tamper-evident only when externally anchored** (e.g., signed git tag / transparency log) |
| `questionnaire` | Conservative evidence-grounded questionnaire draft (never bare `"Yes"`) |
| `risk-register` | Formula-injection-safe spreadsheet/Jira CSV |
| `diff` | Evidence regression & hash-drift tracker (`--fail-on-regression` exits `10`) |
| `agent-kit/mcp_server.py` | Stdio JSON-RPC 2.0 MCP server (7 read-only tools) |

### Governance Config & Waivers
- **`.crosscheck.json`:** `project_type` (`saas` | `library` | `self_hosted`), `first_party_vendors`, `byok_providers`, `policy_files`, `policy_urls`, `waivers_file`.
- **`grc-waivers.json`:** `vendor`/`host`, `scope` (`runtime` | `non_runtime` | `all`), `kind` (`BYOK` | `OPT_IN` | `SELF_HOSTED` | `EXCEPTION`), `justification`, `approver`, ISO `expires_at`, optional `allow_negated_override`, optional `hmac_sha256` (`GRC_WAIVER_SECRET` — note GitHub does not normally pass secrets to fork PRs, so rely on base-branch loading + `CODEOWNERS`).

### Dogfood & License
- [`SECURITY.md`](SECURITY.md) · [`PRIVACY.md`](PRIVACY.md) · [`.crosscheck.json`](.crosscheck.json) · [`.github/CODEOWNERS`](.github/CODEOWNERS) · [`LICENSE`](LICENSE) (MIT).
