# Policy ↔ Code ↔ Evidence Cross-Check — gemini-cli

> **Scope & Honest Boundary:** Flags **possible disclosure gaps** only — never formal legal compliance verdicts. Calling a host does **not** prove personal data is sent; regional endpoints matter for cross-border review (DPDP Sec.16 / GDPR Ch.V); zero-retention and no-training terms are contractual and cannot be proven from code.

- **Project type:** `library` | **Target commit:** `60f8082b14ffa7f10b608270232f3f57b5abbec8` (`HEAD`) | **Tool commit:** `4ec3ecdbc9f2ccb74ca7fc64d377003f19899d9d`
- **Generated (UTC):** `2026-12-25T13:17:04+00:00`
- **Blocking gaps present:** `False` | **Require named:** `False` | **Baseline active:** `False`
- **Policies loaded:** 2 | **Waivers:** `none` | **Local inference refs:** `1` | **Unscanned >1.5MB:** `1`
- **Regulatory hooks:** GDPR `Art.13(1)(e), Art.28(2)/(4), Ch.V` · SOC 2 `CC9.2, CC2.3` (privacy: `P6.1, P6.4, P1.1`) · ISO 27001 `A.5.19-A.5.22` · DPDP `Sec.8, Sec.11(1)(b), Sec.16` (main duties May 2027; notice: `Sec.5`)
- **Summary:** Disclosed `3` · By-category `0` · Model-DL `1` · Unknown host `12` · First-party `1` · BYOK `0` · Waived `0` · Waived-neg `0` · Baseline `0` · Self-hosted/Lib `0` · Needs review `0` · Negated `0` · Undisclosed RT `0` · Non-RT `0` · No policy `0` · Policy-only `0`

## Vendor & Sink Disclosure Matrix

| Vendor | Verdict | Conf | RT / Oth / Non-RT | Code Evidence (file:line, file/line hash) | Policy Evidence | Note |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `accounts.google.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/billing/billing.ts:52` (f:`e66f3a31` l:`491b3cc0`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `ai.google.dev` | `DISCLOSED` | `high` | 3/0/0 | `packages/cli/src/commands/gemma/setup.ts:188` (f:`cb387599` l:`dbc48b30`)<br>`packages/cli/src/ui/privacy/GeminiPrivacyNotice.tsx:47` (f:`88144705` l:`75e1d04c`) | `docs/resources/tos-privacy.md:47` (`522e2c6f`)<br>`docs/resources/tos-privacy.md:48` (`522e2c6f`) | External host referenced in code appears in policy text. |
| `aistudio.google.com` | `UNKNOWN_HOST` | `high` | 2/0/0 | `packages/cli/src/ui/auth/ApiAuthDialog.tsx:119` (f:`2b9d3228` l:`14de2852`)<br>`packages/cli/src/ui/privacy/GeminiPrivacyNotice.tsx:50` (f:`88144705` l:`20089dec`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `cloud.google.com` | `DISCLOSED` | `high` | 3/0/0 | `packages/cli/src/ui/hooks/useQuotaAndFallback.ts:188` (f:`1f5d3634` l:`55d935ba`)<br>`packages/cli/src/ui/privacy/CloudPaidPrivacyNotice.tsx:51` (f:`e9a58cc4` l:`0bf19b89`) | `docs/resources/tos-privacy.md:49` (`522e2c6f`)<br>`docs/resources/tos-privacy.md:91` (`522e2c6f`) | External host referenced in code appears in policy text. |
| `cloudcode-pa.googleapis.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/code_assist/server.ts:73` (f:`34c51c4a` l:`d3ec68da`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `codeassist.google.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/code_assist/oauth2.ts:443` (f:`a3f8c55a` l:`09d20c9a`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `google_ai` | `FIRST_PARTY` | `high` | 8/0/13 | `packages/core/src/core/contentGenerator.ts:127` (f:`dabe4942` l:`b6b31c6d`)<br>`packages/core/src/core/contentGenerator.ts:130` (f:`dabe4942` l:`60884166`) | `docs/resources/tos-privacy.md:31` (`522e2c6f`)<br>`docs/resources/tos-privacy.md:47` (`522e2c6f`) | Configured as first-party vendor (INFO; not a third-party subprocessor). Detected endpoint region(s): us-central1 (review DPDP Sec.16 / GDPR Ch.V). |
| `huggingface` | `MODEL_DOWNLOAD` | `high` | 1/0/0 | `packages/core/src/voice/whisperModelManager.ts:140` (f:`17d84270` l:`3154290c`) | — | Model weights/artifact download URL (does not imply user data or prompts are uploaded; verify license & provenance). |
| `iamcredentials.googleapis.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/mcp/sa-impersonation-provider.ts:20` (f:`6ff86a5a` l:`2bbe5680`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `jsonplaceholder.typicode.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/cli/src/commands/extensions/examples/mcp-server/example.js:24` (f:`3029738a` l:`0dd5cd69`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `marketplace.visualstudio.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/vscode-ide-companion/src/extension.ts:49` (f:`6c443935` l:`524fb1c5`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `one.google.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/billing/billing.ts:49` (f:`e66f3a31` l:`8c6d0d29`) | `docs/resources/tos-privacy.md:61` (`522e2c6f`) | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `play.googleapis.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/telemetry/clearcut-logger/clearcut-logger.ts:244` (f:`b304581d` l:`3dc55604`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `policies.google.com` | `DISCLOSED` | `high` | 2/0/0 | `packages/cli/src/ui/privacy/CloudFreePrivacyNotice.tsx:186` (f:`df3f17a7` l:`47330706`)<br>`packages/core/src/utils/browserConsent.ts:62` (f:`66327457` l:`bd19341f`) | `docs/resources/tos-privacy.md:47` (`522e2c6f`)<br>`docs/resources/tos-privacy.md:48` (`522e2c6f`) | External host referenced in code appears in policy text. |
| `positron.posit.co` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/core/src/ide/ide-installer.ts:217` (f:`989ce057` l:`24a66563`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `www.googleapis.com` | `UNKNOWN_HOST` | `high` | 5/0/0 | `packages/core/src/agents/auth-provider/google-credentials-provider.ts:71` (f:`fba325e5` l:`3d7f82e8`)<br>`packages/core/src/code_assist/oauth2.ts:89` (f:`a3f8c55a` l:`f34f87fb`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |
| `www.youtube.com` | `UNKNOWN_HOST` | `high` | 1/0/0 | `packages/cli/src/config/config.ts:347` (f:`5f99002e` l:`15e7a8f8`) | — | Unlisted external HTTPS endpoint (not in built-in vendor catalog; review whether this is a third-party processor or AI service). |

## Unscanned Large Files (>1.5 MB)

- `memory-tests/large-chat-session.json (56434129 bytes)`
