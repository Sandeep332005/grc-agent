# Repository GRC Pre-Audit Directives (`AGENTS.md`)

When auditing this repository or drafting compliance / security questionnaire responses:

1. Run `python3 -m grc_agent audit . --out ./grc-audit-out` (read-only, offline, zero dependencies).
2. Read `grc-audit-out/evidence.json` before answering any control question.
3. Pass any AI-generated `PASS`/`FAIL` claim through:
   `python3 -m grc_agent validate . --evidence grc-audit-out/evidence.json --findings findings.json`
4. Keep off-repo controls (`ORG-01`: cloud console MFA, live SIEM, backups, HR, legal advice) strictly `UNKNOWN` until human console/document evidence is supplied.
5. For customer security questionnaires, use `python3 -m grc_agent questionnaire <questions.txt> --evidence grc-audit-out/evidence.json` and preserve `"Needs Human Verification"` flags.
6. Never commit or paste literal credential values into findings, logs, or reports.
