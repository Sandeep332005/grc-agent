## Summary

<!-- Describe what this PR fixes or improves and why. -->

## Type of change
- [ ] Bug fix
- [ ] Detection / policy-matching improvement
- [ ] Documentation / repository maintenance
- [ ] Release / CI / packaging

## Verification
- [ ] `python3 -m unittest discover -s tests -v`
- [ ] `python3 -P -m grc_agent audit . --out /tmp/grc-self-audit`
- [ ] `python3 -P -m grc_agent crosscheck examples/pr-demo --fail-on-undisclosed` (exits `10`)

## Governance note
- Changes to `.github/CODEOWNERS`, `.github/workflows/`, `action.yml`, `.crosscheck.json`, `grc-waivers.json`, or root policy files should be explicitly reviewed before merging.
