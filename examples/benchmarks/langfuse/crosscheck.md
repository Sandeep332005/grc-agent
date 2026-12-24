# Policy ↔ Code ↔ Evidence Cross-Check — langfuse

> **Scope & Honest Boundary:** Flags **possible disclosure gaps** only — never formal legal compliance verdicts. Calling a host does **not** prove personal data is sent; regional endpoints matter for cross-border review (DPDP Sec.16 / GDPR Ch.V); zero-retention and no-training terms are contractual and cannot be proven from code.

- **Project type:** `self_hosted` | **Commit / Branch:** `ee7f4624f93b5258b673bad490a79c500c4a1125` (`main`)
- **Generated (UTC):** `2026-12-24T23:29:01+00:00`
- **Blocking gaps present:** `False` | **Baseline active:** `False`
- **Policies loaded:** 1 | **Waivers:** `none` | **Local inference refs:** `8`
- **Regulatory hooks:** SOC 2 `CC9.2, CC2.3` (sec: `P1.1`) · ISO 27001 `A.5.19-A.5.22` · GDPR `Art.13(1)(e), Ch.V` · DPDP `Sec.8, Sec.16` (notice: `Sec.5`)
- **Summary:** Disclosed `0` · By-category `0` · First-party `1` · BYOK `0` · Waived `0` · Baseline `0` · Self-hosted/Lib `11` · Negated `0` · Undisclosed RT `0` · Non-RT `0` · No policy `0` · Policy-only `0`

## Vendor & Sink Disclosure Matrix

| Vendor | Verdict | Conf | RT / Oth / Non-RT | Code Evidence (file:line, file/line hash) | Policy Evidence | Note |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `anthropic` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 9/10/17 | `ai-gateway/src/resolution/contracts.rs:48` (f:`ba2d3d72` l:`dad16a76`)<br>`ai-gateway/src/resolution/tests.rs:498` (f:`00102731` l:`8e72ea0d`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `aws_bedrock` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 0/0/7 | `packages/shared/src/server/llm/ai-sdk/requestShape.test.ts:842` (f:`772daa26` l:`0d2607c5`)<br>`packages/shared/src/server/llm/ai-sdk/requestShape.test.ts:855` (f:`772daa26` l:`2d043dfd`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). Detected endpoint region(s): eu-central-1, eu-west-1, us-east-1 (review DPDP Sec.16 / GDPR Ch.V). |
| `azure_openai` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 1/0/13 | `web/src/features/public-api/components/CreateLLMApiKeyForm.tsx:1409` (f:`3dea18c9` l:`ed402ef5`)<br>`packages/shared/src/server/llm/ai-sdk/requestShape.test.ts:500` (f:`772daa26` l:`9d5f7102`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `google_ai` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 4/0/11 | `packages/shared/src/server/llm/ai-sdk/providers/google.ts:10` (f:`e3de8ed4` l:`921428b8`)<br>`packages/shared/src/server/llm/ai-sdk/providers/vertex.ts:40` (f:`aa0995e0` l:`af11c7a2`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). Detected endpoint region(s): us-east5 (review DPDP Sec.16 / GDPR Ch.V). |
| `huggingface` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 0/0/1 | `web/src/components/design-system/CodeSection/CodeSection.stories.tsx:44` (f:`385c57a1` l:`15e5cd4d`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `langfuse` | `FIRST_PARTY` | `high` | 71/15/111 | `fern/apis/organizations/definition/api.yml:15` (f:`2608d410` l:`5cea62f2`)<br>`fern/apis/server/definition/api.yml:16` (f:`ed346ac4` l:`a0fa32fe`) | — | Configured as first-party vendor (INFO; not a third-party subprocessor). |
| `litellm` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 2/0/0 | `web/src/features/playground/page/components/JumpToPlaygroundDropdownMenuController.tsx:612` (f:`f7957c70` l:`de487b96`)<br>`web/src/features/playground/page/components/JumpToPlaygroundDropdownMenuController.tsx:613` (f:`f7957c70` l:`0b90523b`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `mixpanel` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 1/0/1 | `web/src/features/mixpanel-integration/types.ts:7` (f:`bcf0c4e0` l:`790cfa35`)<br>`worker/src/__tests__/analyticsIntegrationUrlValidation.test.ts:74` (f:`45733414` l:`9e2ac765`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `openai` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 17/0/54 | `ai-gateway/src/resolution/contracts.rs:47` (f:`ba2d3d72` l:`9ade743b`)<br>`ai-gateway/src/resolution/tests.rs:102` (f:`00102731` l:`5bc0aefb`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `openrouter` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 2/0/10 | `packages/shared/src/server/llm/types.ts:486` (f:`c15775b1` l:`15fb3d0f`)<br>`packages/shared/src/server/llm/ai-sdk/providers/openai.ts:118` (f:`2ea3c9ff` l:`6e417c44`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `posthog` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 9/0/16 | `web/src/features/posthog-analytics/ServerPosthog.ts:6` (f:`7457bc46` l:`dfa56146`)<br>`web/src/features/posthog-integration/PostHogIntegrationPage.tsx:61` (f:`cb40b347` l:`8abed00c`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
| `sentry` | `INFO_SELF_HOSTED_OR_LIB` | `high` | 1/8/0 | `web/instrumentation-client.ts:137` (f:`378cc88f` l:`45e51f32`)<br>`.github/workflows/ci-runtime-analyst.lock.yml:873` (f:`4673cc3b` l:`803d3d99`) | — | project_type=self_hosted: deployer controls data & subprocessor disclosures (INFO only). |
