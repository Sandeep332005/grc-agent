---
name: grc-pre-audit
description: Read-only Step 0 GRC pre-audit workflow using grc-agent with SHA-256 anti-hallucination validation.
---

# `grc-pre-audit` Agent Skill

Use this workflow before formal SOC 2, ISO/IEC 27001, DPDP, NIST CSF, or AI-governance audits.

## Mandatory Loop
1. **Collect deterministically first (never guess from memory):**
   ```bash
   python3 -m grc_agent audit <repo_path> --out <out_dir>
   ```
2. **Review AI prompts only as candidate findings:**
   Inspect each control's `ai_review_prompt` against actual repository files. Never assert `PASS` or `FAIL` without quoting the exact `file`, positive `line`, and live `sha256` digest from `evidence.json`.
3. **Gate every AI finding through the validator:**
   ```bash
   python3 -m grc_agent validate <repo_path> --evidence <out_dir>/evidence.json --findings candidate_findings.json -o <out_dir>/validated.json
   ```
   Accept only `verified_status` values returned by `validate`. Any unverified claim is downgraded to `UNKNOWN`.
4. **Continuous accountability (P1/P2):**
   - Run `python3 -m grc_agent abom <repo_path> --diff baseline_abom.json --fail-on-escalation` on AI/MCP PRs.
   - Lock answered promises with `claims init` / `claims check --fail-on-broken`.
   - Record periodic snapshots via `ledger append` / `ledger verify --window-days 90`.
5. **Honesty rules:**
   - Never mark `ORG-01` (cloud MFA, live SIEM alerts, backups, HR, legal sign-off) as `PASS` from git files alone.
   - Never output bare `"Yes"` answers on security questionnaires; use `grc_agent questionnaire`.
   - Never print raw secret values; redact excerpts.
   - Always label outputs as **pre-audit technical readiness**, never formal legal certification.
