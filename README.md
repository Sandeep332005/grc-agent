<p align="center">
  <img src="assets/grc-agent-logo.jpg" alt="grc-agent" width="760">
</p>

# grc-agent

**Your PR added an AI vendor your privacy policy doesn't mention.**

`crosscheck` catches silent drift between your code and `PRIVACY.md` / `SUBPROCESSORS.md` / `SECURITY.md` at pull-request time, citing both the code line and policy line with commit and SHA-256 hashes. **The scanner makes no network calls by default** *(opt-in `--policy-url https://...` fetches a public policy doc; PR comments and SARIF uploads send findings to GitHub when enabled)*.

> **PyPI (`0.1.0`):** Published at [`pypi.org/project/grc-agent`](https://pypi.org/project/grc-agent/0.1.0/). Run zero-install via `uvx grc-agent` or `pip install grc-agent`.

## Blocked PR Example (Reproducible Exit Code `10`)

Exit code **`10`** signals a policy block — kept separate from Python `argparse` usage errors (exit code `2`) so CI can distinguish a mistyped flag from an undisclosed subprocessor.

```bash
python3 -m grc_agent crosscheck examples/pr-demo --fail-on-undisclosed
```

In [`examples/pr-demo`](examples/pr-demo):
- **`openrouter`** (`src/llm/router.py:1`) → **`UNDISCLOSED_RUNTIME`** (blocks merge, exit `10`)
- **`openai`** (`src/llm/client.py:1`) → **`DISCLOSED`** (`SUBPROCESSORS.md:3`: `"We use OpenAI..."`)
- **`huggingface`** (`evals/bench_hf.py:1`) → **`UNDISCLOSED_NON_RUNTIME`** (non-blocking eval-only ref)
- Prose-vs-CI checks (`SECURITY.md:3`): `automated_scanning` vs `SOC-03=FAIL`, `least_privilege` vs `IAM-01=FAIL` (`PARTIAL`, human review only).

## Quickstart

Core CLI supports Python `3.9+` stdlib only; `action.yml` requires Python `3.11+` for `PYTHONSAFEPATH=1` isolation.

```bash
# Run directly from PyPI via uvx (zero install)
uvx grc-agent crosscheck . \
  --fail-on-undisclosed \
  --md-out=crosscheck.md \
  --sarif-out=grc-agent.sarif

# Or install via pip / from source
python3 -m pip install grc-agent
# From local checkout:
python3 -m grc_agent crosscheck . --fail-on-undisclosed
```

Container run (`Dockerfile` uses tag `python:3.12-slim`; pin to a verified `@sha256:...` digest via `docker buildx imagetools inspect python:3.12-slim` before production use):

```bash
docker build -t grc-agent .
docker run --rm -v "$PWD:/repo:ro" grc-agent crosscheck /repo
```

### GitHub Action (`action.yml` — Base-Branch Isolated)

- Note **`fail-on-undisclosed` defaults to `"false"`** (report-only unless you explicitly set `"true"`).
- On `pull_request` and `merge_group` events, `action.yml`:
  - Runs with `PYTHONSAFEPATH=1` (Python `3.11+`) so a PR cannot shadow `grc_agent/` or stdlib modules (e.g., `argparse.py`).
  - Fetches the base ref/SHA and exits with an error if the fetch fails (never treats failed fetch as "file absent").
  - Loads `.crosscheck.json`, `grc-waivers.json`, and any baseline **strictly from base**, writing safe defaults when absent on base so a PR cannot add its own first `.crosscheck.json` or waiver.
  - With `path: apps/web`, uses `apps/web/.crosscheck.json` from base when it exists, otherwise the root file.
  - Refuses to pass (when `fail-on-undisclosed` is `"true"`) if tracked files sit inside `out-dir`, because that folder is not scanned.
  - With `comment-pr: "true"`, keeps one PR comment up to date instead of posting a new one per push.
  - Uses `git diff --quiet <base_sha> HEAD` (shallow-safe) to flag governance edits.
- **Required in your own repository:** `.github/CODEOWNERS` in *this* repo protects only *this* repo. In your repo:
  - Copy and customize `.github/CODEOWNERS` (replacing `@Sandeep332005`) to cover `.github/CODEOWNERS`, `.github/workflows/`, `action.yml`, `.crosscheck.json`, `grc-waivers.json`, any baseline file (`*baseline*.json`), and root privacy/subprocessor/security policies (`PRIVACY*`, `SUBPROCESSORS.md`, `SECURITY*`, etc., plus any paths listed in `policy_files`).
  - Turn on branch protection: **Require a status check to pass before merging** (select this job), **Require review from Code Owners**, and **Do not allow bypassing the above settings** (block admin bypass — `CODEOWNERS` alone only requests reviews).
  - For live scratch-repo verification: use a separate **public organization repository** calling this action with `fail-on-undisclosed: "true"` (personal repos lack merge queues, and private repos need GitHub Enterprise Cloud; keep the `merge_group` trigger so merge-queue checks report status) and open test PRs from a **second GitHub account** (GitHub blocks approving your own PR). This repo's own CI stays report-only on self-scan because `abom.py`/`crosscheck.py` contain detector pattern literals, and smoke-verifies `action.yml` plus exit `10` on `examples/pr-demo`. Note that `push` events have no `base_ref`, so PR base-branch protection applies only on `pull_request` and `merge_group`.

```yaml
name: grc-crosscheck
on:
  pull_request:
  merge_group:
permissions:
  contents: read
  pull-requests: write # only if comment-pr: "true"
jobs:
  grc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
      - uses: Sandeep332005/grc-agent@<pinned-40-char-sha>
        with:
          project-type: saas # fallback only when base-branch .crosscheck.json is absent
          fail-on-undisclosed: "true"
          require-named: "false" # set "true" for contracts requiring named subprocessors
          comment-pr: "true"
```

## Real-Repo Smoke Runs (Honest Context)

These two committed reports are smoke tests showing noise filtering and commit anchoring — **not** a precision/recall benchmark. A real evaluation requires 15–20 hand-labeled SaaS repositories with real policies (planned next).

- **[`examples/benchmarks/langfuse/crosscheck.md`](examples/benchmarks/langfuse/crosscheck.md)** (`ee7f4624`, upstream commit; `--project-type=self_hosted --first-party=langfuse`):
  - `Blocking gaps present: False` **mainly reflects `self_hosted`**, which turns `11` providers into `INFO_SELF_HOSTED_OR_LIB` (`langfuse` is `FIRST_PARTY`, plus `38` unlisted `https://` `UNKNOWN_HOST` review URLs). The repo contains no privacy policy or subprocessor list (only a 289-byte `SECURITY.md`), so there was almost nothing to cross-check.
  - Demonstrates path-scope split (`aws_bedrock` `2/0/7`, `huggingface` `1/0/1`, `sentry` `1/8/0` incl. CI lockfiles), `8` local inference refs isolated, and cross-border regions (`eu-central-1`, `eu-west-1`, `eu-west-2`, `us-east-1`, `us-east5`).
- **[`examples/benchmarks/gemini-cli/crosscheck.md`](examples/benchmarks/gemini-cli/crosscheck.md)** (upstream `origin/main` commit `60f8082b`; `--project-type=library --first-party=google_ai --policy=docs/resources/tos-privacy.md`):
  - `google_ai` tagged **`FIRST_PARTY`** (`8/0/17`, including `aiplatform.us.rep.googleapis.com`, `aiplatform.eu.rep.googleapis.com`, and template-interpolated `${location}-aiplatform.googleapis.com`), `5` `DISCLOSED` docs/service hosts, `15` `UNKNOWN_HOST` URLs, `1` unscanned file `>1.5 MB`, and `huggingface.co` (`packages/core/src/voice/whisperModelManager.ts:140` builds the URL; line `146` runs `fetch`) classified as **`MODEL_DOWNLOAD`** (`INFO`) via `/resolve/` URL matching.

*(Synthetic fixture [`examples/flawed-ai-app`](examples/flawed-ai-app): `16/16` exact match, `precision=1.000`, `recall=1.000` — **from our own 7-file synthetic fixture only**, not real-world accuracy.)*

## Fail-Closed Policy Matching (`crosscheck` v3)

- **`DISCLOSED`** is returned **only** for a vendor named in a markdown table row, a bullet/numbered list item, or a negation-free explicit affirmative sentence (`"we use X"`, `"powered by X"`), with soft-wrapped paragraph lines joined before matching.
- **Unqualified denials** (`"We do not use OpenAI, Anthropic, or OpenRouter."`, `"We stopped using OpenRouter."`, `"OpenRouter is not a subprocessor."`, wrapped `"We never send your data to\nOpenRouter."`) return **`NEGATED_CONTRADICTION`** (blocking).
- **Qualified or ambiguous mentions** (`"We never send personal data to OpenAI for training or any other purpose."`, bare prose) return **`NEEDS_REVIEW`** (blocking until clarified in a table/list or waived with strict boolean `"allow_negated_override": true`).
- **Denied lists:** vendors listed under a denial (`"We do not use:"` followed by a list, or a heading such as `## Prohibited vendors`) return **`NEGATED_CONTRADICTION`**, wrapped list lines are read as one item, and HTML comments never count as disclosure.
- Bare words `"replicate"` and `"cohere"` are removed from aliases, and `azure_openai` is separated from `openai`.
- `NO_POLICY_DOC` blocks **only** runtime hits (never test-only hosts).
- When `GRC_WAIVER_SECRET` is set, **every** waiver must carry a valid `hmac_sha256` signature (deleting the signature fails). Max waiver duration is `365` days.

## Regulatory Hooks & Honest Boundary

> **Not legal advice.** Have counsel review final policy wording and contracts. Every finding is phrased as a *possible disclosure gap*, never a finding of legal non-compliance.

| Signal | GDPR | SOC 2 | ISO/IEC 27001 | DPDP Act (India) |
| :--- | :--- | :--- | :--- | :--- |
| `UNDISCLOSED_RUNTIME` / `NO_POLICY_DOC` (`saas` only) | **Art. 28(2) & 28(4)** *(sub-processor notice/objection)*; **Art. 13(1)(e)** *(recipients or categories)* | **CC9.2, CC2.3** *(privacy in scope: **P6.1, P6.4, P1.1**)* | **A.5.19–A.5.22** | **Sec. 8, Sec. 11(1)(b), Sec. 16** *(main duties start **May 2027**; notice hook: Sec. 5)* |
| `DISCLOSED_BY_CATEGORY` | May satisfy Art. 13(1)(e) phrasing | Review contractual scope | A.5.19–A.5.22 | Use **`--require-named`** if contracts require a named list |
| Endpoint region tag (`eu-central-1`, `us-east5`, etc.) | **Ch. V** *(cross-border)* | CC9.2 | A.5.19–A.5.22 | **Sec. 16** *(cross-border)* |
| `NEGATED_CONTRADICTION` / `NEEDS_REVIEW` | Art. 5(2), Art. 13 | CC2.3, CC9.2 | A.5.19, A.5.34 | Sec. 8 |
| Prose claim ↔ CI control (`SOC-03`, `IAM-01`, `AI-03`) | Art. 25, Art. 32 | CC6.1, CC6.3, CC7.1 | A.8.3, A.8.8 | Sec. 8(5) |

### Honest Boundary
- **Calling a host ≠ sending personal data.** No taint/dataflow tracing yet.
- **Catalog coverage limit:** Only listed vendors/SDKs/hosts are matched automatically; unlisted runtime `https://` endpoints are surfaced as **`UNKNOWN_HOST`** for human review. Dynamic URLs assembled across variables can be missed.
- **Bounded hostname & SDK precision:** Extracts hostnames in one linear pass and maps them (and vendor subdomains, including EU endpoints such as `.datadoghq.eu`) against a single catalog (`abom.classify_host`); `UNKNOWN_HOST` applies only when a host does not map to a known vendor. Telemetry SDKs (`sentry_sdk`, `posthog`, `langfuse`) map to category `"telemetry"` (so `"AI providers"` never discloses telemetry), AI proxies map to `"ai_proxy"`, and `boto3` is ignored on S3-only / manifest-only repos without `bedrock` usage.
- **Policy-path & config isolation:** Only root-level `PRIVACY.md`, `privacy-policy.md`, `SUBPROCESSORS.md`, and `SECURITY.md` are auto-discovered (unless `policy_files` is set in base config or `--strict-policy-paths` is passed, which disables auto-discovery). Unlisted nested files like `src/x/subprocessors.md` are ignored. Repo config `policy_urls` is ignored without explicit `--policy-url` (or `--allow-config-policy-urls`).
- **Walker & skip-dir limits:** Tracked files inside `build/` or `dist/` **are** scanned; valid descendant `--out`/`--exclude-dir` directories, symlinks, `.git/`, `node_modules/`, and `.venv/` are excluded (only the configured output directory is excluded — never arbitrary nested `*/grc-audit-out/` folders). Passing `--out .` or an `--exclude-dir` that equals/contains the repository fails with an error instead of running an empty scan, and every active `--exclude-dir` is printed in both Markdown and JSON reports (`Excluded dirs:`) so omitted folders cannot go unnoticed. Unscanned files over `1.5 MB` are listed explicitly in `skipped_large_files`.
- **Contractual terms** (DPAs, zero-retention, no-training, consent wording) and off-repo controls (`ORG-01`: cloud MFA, live SIEM, backups, HR) cannot be proven from git alone.
- **PyTorch `torch.load` (`AI-01`):** PyTorch `>=2.6` defaults to `weights_only=True` unless `weights_only=False` or `pickle_module=` is passed.
- **Self-audit separation:** `examples/flawed-ai-app/` intentionally contains planted `FAIL`s; measure tool hygiene separately from fixture tests.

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

### Dogfood & License
- [`SECURITY.md`](SECURITY.md) · [`PRIVACY.md`](PRIVACY.md) · [`.crosscheck.json`](.crosscheck.json) · [`.github/CODEOWNERS`](.github/CODEOWNERS) · [`LICENSE`](LICENSE) (MIT).
