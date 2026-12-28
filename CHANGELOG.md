# Changelog

All notable changes to `grc-agent` are documented in this file.

## [0.1.1] - 2026-12-28

### Fixed
- **Packaging:** Moved `catalog.json` inside `grc_agent/controls/` so `pip install --user`, `pip install --target`, and distro Python layouts work without `FileNotFoundError`.
- **Policy matching & verdicts (`crosscheck`):**
  - Vendors listed under denial intros/headings (`"We do not use:"`, `"## Prohibited vendors"`), wrapped denied list items, or HTML comments now return `NEGATED_CONTRADICTION` or are ignored rather than passing as `DISCLOSED`.
  - Affirmative subprocessor table rows and list items with data-handling assurances (e.g., `| OpenAI | No training on your data |`, `Zero data retention`) stay `DISCLOSED` while keeping explicit vendor denials (`Not used`, `No longer used`) blocking and prose qualifiers `NEEDS_REVIEW`.
  - Same-vendor internal contradictions (disclosed in one block, explicitly denied in another) now flag `NEEDS_REVIEW` with dual citations instead of passing.
  - Upgraded multi-category merges so `model_download` never shadows `ai_api` on the same vendor.
- **Self-scanning & baselines:** Excluded `.crosscheck.json`, `grc-waivers.json`, custom `--config`/`--waivers`/`waivers_file`, non-`.json` `--baseline`/`--output` paths, and untracked root `grc-audit-out/` directories from ABOM/scope scans; preserved `PREEXISTING_BASELINE` across baseline regenerations and `--require-named`.
- **Git & monorepo handling:** Preserved parent git commit SHAs and tracked `dist/`/`build/` files when auditing monorepo subdirectories; ignored `.gitignore`'d `.env` files in `IAM-03`.
- **Validator, SARIF & Docker:** Hardened `validate_findings` against non-dict inputs, updated SARIF `informationUri` and `DISCLOSED_BY_CATEGORY` reporting under `--require-named`, and added `git` + `safe.directory` config in `Dockerfile`.
- **GitHub Action (`action.yml`):** Preferred subdirectory `.crosscheck.json` from `BASE_SHA` when `path:` is set, rejected tracked files inside `out-dir`, guarded `null` comment bodies in `jq`, and updated one marked PR comment per PR with fallback creation if `PATCH` fails.

### Added
- **SDK & endpoint coverage:** Added `@aws-sdk/client-bedrock*`, `@ai-sdk/{mistral,azure,togetherai,perplexity}`, LangChain `google-genai`/`groq`/`mistral`/`cohere`/`together`/`fireworks`, `langsmith`, `api.together.ai`, and `huggingface_hub` (`model_download` vs `InferenceClient` -> `ai_api`).
- **SDK evidence lines:** Recorded 1-based line numbers and `line_sha256` on SDK hits (omitting `l:` cleanly when absent).

## [0.1.0] - 2026-12-28

### Added
- Initial public PyPI and GitHub Action release of `grc-agent`:
  - Offline Step 0 repository pre-audit (`audit`, `scope`, `collect`, `validate`, `report`), risk register CSV, OSCAL 1.1.2 assessment results, SARIF 2.1.0, Agent Bill of Materials (`abom`), `claims`, and append-only `ledger`.
  - Fail-closed 3-layer Policy <-> Code <-> Evidence cross-checker (`crosscheck` v3) with path scoping, time-bound HMAC waivers, baseline suppression, and base-branch PR governance protection.
