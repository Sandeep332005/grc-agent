# Policy ↔ Code ↔ Evidence Cross-Check — gemini-cli

> **Scope & Honest Boundary:** Flags **possible disclosure gaps** only — never formal legal compliance verdicts. Calling a host does **not** prove personal data is sent; regional endpoints matter for cross-border review (DPDP Sec.16 / GDPR Ch.V); zero-retention and no-training terms are contractual and cannot be proven from code.

- **Project type:** `library` | **Commit / Branch:** `1373fae417811febbd74a08d684b6093716d4b20` (`feat/manual-skill-activation-21165`)
- **Generated (UTC):** `2026-12-24T23:29:32+00:00`
- **Blocking gaps present:** `True` | **Baseline active:** `False`
- **Policies loaded:** 2 | **Waivers:** `none` | **Local inference refs:** `1`
- **Regulatory hooks:** SOC 2 `CC9.2, CC2.3` (sec: `P1.1`) · ISO 27001 `A.5.19-A.5.22` · GDPR `Art.13(1)(e), Ch.V` · DPDP `Sec.8, Sec.16` (notice: `Sec.5`)
- **Summary:** Disclosed `0` · By-category `0` · First-party `1` · BYOK `0` · Waived `0` · Baseline `0` · Self-hosted/Lib `0` · Negated `0` · Undisclosed RT `1` · Non-RT `0` · No policy `0` · Policy-only `0`

## Vendor & Sink Disclosure Matrix

| Vendor | Verdict | Conf | RT / Oth / Non-RT | Code Evidence (file:line, file/line hash) | Policy Evidence | Note |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `google_ai` | `FIRST_PARTY` | `high` | 4/2/13 | `packages/core/src/core/contentGenerator.ts:127` (f:`f052b1b6` l:`b6b31c6d`)<br>`packages/core/src/core/loggingContentGenerator.ts:227` (f:`798a25aa` l:`45ac8933`) | `docs/resources/tos-privacy.md:31` (`522e2c6f`)<br>`docs/resources/tos-privacy.md:49` (`522e2c6f`) | Configured as first-party vendor (INFO; not a third-party subprocessor). Detected endpoint region(s): us-central1 (review DPDP Sec.16 / GDPR Ch.V). |
| `huggingface` | `UNDISCLOSED_RUNTIME` | `high` | 1/0/0 | `packages/core/src/voice/whisperModelManager.ts:140` (f:`17d84270` l:`3154290c`) | — | Possible disclosure gap under SOC 2 CC9.2/CC2.3, ISO 27001 A.5.19-A.5.22, GDPR Art.13(1)(e), DPDP Sec.8/16: runtime reference not disclosed by name or category. |
