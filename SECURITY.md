# Security Policy

## Local Scanner Architecture
`grc-agent` is a read-only, zero-dependency Python toolkit. **The scanner makes no network calls by default.** The only outbound network call in the codebase is opt-in HTTPS fetching when a user explicitly passes `--policy-url https://...` to `crosscheck`. *(Enabling PR comments or uploading SARIF in GitHub Actions sends findings to GitHub.)*

## Supported Versions
| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability
Please report suspected security issues privately through GitHub Private Vulnerability Reporting (Security tab -> Report a vulnerability) rather than opening a public issue. Include:
- Affected command or module path and commit SHA.
- Minimal reproduction steps using benign synthetic inputs (never real secrets or customer data).
- Expected versus observed behavior.

Initial acknowledgment target is within 72 hours. Valid reports affecting secret redaction, path-traversal checks in `validate`, waiver-signature verification, or SSRF handling in `--policy-url` will be prioritized for immediate patch and regression test coverage.
