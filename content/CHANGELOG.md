# helmlock detection content: changelog

The content pack is versioned on its own (`VERSION`), independently of helmlock.

## 0.2.0 (2026-12-13)

- New rules for helmlock's detection v2 rule families: persistence, privilege escalation, credential access (browser stores, cloud CLI tokens, cloud metadata), the lethal trifecta, instruction and memory poisoning, runaway loops, and personal data sent out, plus a correlation for three or more personal-data sends in one session within ten minutes.
- Positive and negative fixtures for every new rule.

## 0.1.0 (2026-12-08)

- First set of Sigma rules (`logsource: product: helmlock`): secret sent to an unexpected destination after possible prompt injection; secret seen then sent; self-protection triggered; hooks removed or switched off; enforcement gaps; session history reset; repeated blocks in one session (correlation); first contact with a domain right after a secret read (correlation); approvals answered suspiciously fast.
- Positive and negative fixtures for every rule, checked in CI.
- pySigma processing pipelines for Splunk, Microsoft Sentinel (`Helmlock_CL`) and Elastic.
- A Splunk dashboard, Sentinel hunting queries, and the Sentinel DCR template.
