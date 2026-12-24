# Privacy & Data-Handling Notice

## Zero Telemetry & Local Execution
`grc-agent` collects, transmits, sells, and retains **zero** personal data, analytics, crash telemetry, or source code. All scanning, ABOM generation, cross-checking, questionnaire drafting, OSCAL/SARIF export, and ledger verification execute locally on disk using only the Python 3 standard library.

## Data Processed Locally
- Repository files explicitly targeted by the user's CLI command or MCP tool call.
- Generated output files written only to user-selected paths (`evidence.json`, `audit-report.md`, `trust-brief.md`, `abom.json`, `crosscheck.json`, `grc-agent.sarif`, `risk-register.csv`, `grc-ledger.jsonl`).
- Optional user-initiated outbound request: only when `--policy-url https://...` is explicitly supplied, `grc-agent` downloads that single public HTTPS document into memory to perform local cross-checking and records its SHA-256 hash.

## Retention, Third-Party AI, & Deletion
No data is sent to third-party AI model providers, analytics services, or external storage by `grc-agent`. To remove all processed data, delete the local output directory and any generated `grc-ledger.jsonl`.
