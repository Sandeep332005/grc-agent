# Policy ↔ Code ↔ Evidence Cross-Check — gemini-cli

> **Scope & Honest Boundary:** Flags **possible disclosure gaps** only — never formal legal compliance verdicts. Calling a host does **not** prove personal data is sent; regional endpoints matter for cross-border review (DPDP Sec.16 / GDPR Ch.V); zero-retention and no-training terms are contractual and cannot be proven from code.

- **Project type:** `library` | **Target commit:** `1373fae417811febbd74a08d684b6093716d4b20` (`feat/manual-skill-activation-21165`) | **Tool commit:** `f2784c1b2097fda2430b4f417a7b6b9374082fed`
- **Generated (UTC):** `2026-12-25T00:02:41+00:00`
- **Blocking gaps present:** `False` | **Require named:** `False` | **Baseline active:** `False`
- **Policies loaded:** 2 | **Waivers:** `none` | **Local inference refs:** `1`
- **Regulatory hooks:** GDPR `Art.13(1)(e), Art.28(2)/(4), Ch.V` · SOC 2 `CC9.2, CC2.3` (privacy: `P6.1, P6.4, P1.1`) · ISO 27001 `A.5.19-A.5.22` · DPDP `Sec.8, Sec.11(1)(b), Sec.16` (main duties May 2027; notice: `Sec.5`)
- **Summary:** Disclosed `0` · By-category `0` · Model-DL `1` · First-party `1` · BYOK `0` · Waived `0` · Waived-neg `0` · Baseline `0` · Self-hosted/Lib `0` · Needs review `0` · Negated `0` · Undisclosed RT `0` · Non-RT `0` · No policy `0` · Policy-only `0`

## Vendor & Sink Disclosure Matrix

| Vendor | Verdict | Conf | RT / Oth / Non-RT | Code Evidence (file:line, file/line hash) | Policy Evidence | Note |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `google_ai` | `FIRST_PARTY` | `high` | 4/2/13 | `packages/core/src/core/contentGenerator.ts:127` (f:`f052b1b6` l:`b6b31c6d`)<br>`packages/core/src/core/loggingContentGenerator.ts:227` (f:`798a25aa` l:`45ac8933`) | `docs/resources/tos-privacy.md:31` (`522e2c6f`)<br>`docs/resources/tos-privacy.md:47` (`522e2c6f`) | Configured as first-party vendor (INFO; not a third-party subprocessor). Detected endpoint region(s): us-central1 (review DPDP Sec.16 / GDPR Ch.V). |
| `huggingface` | `MODEL_DOWNLOAD` | `high` | 1/0/0 | `packages/core/src/voice/whisperModelManager.ts:140` (f:`17d84270` l:`3154290c`) | — | Model weights/artifact download URL (does not imply user data or prompts are uploaded; verify license & provenance). |
