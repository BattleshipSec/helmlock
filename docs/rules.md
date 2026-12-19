# Custom risk rules


Create `rules.toml` in the data directory to add, override or switch off rules (format: header of [`crates/core/rules/default.toml`](../crates/core/rules/default.toml)):

```toml
# <data dir>/rules.toml
disable = ["supply-chain.package-install"]   # turn off a built-in rule

[[rule]]
id = "team.prod-cluster"
title = "Touches the production cluster"
severity = "high"                 # info | low | medium | high | critical
explanation = "Commands against prod need a second pair of eyes."
kinds = ["shell_command"]
command = ['^kubectl\s.*--context[= ]prod\b']
```

Every built-in rule is tagged with the SOC 2 and OWASP Agentic Top 10 controls its findings are evidence for, verified against the official sources ([docs/controls.md](controls.md)). Add `controls = [...]` to your own rules. helmlock provides evidence; compliance is determined by an auditor.

More: [enforcement.md](enforcement.md) (decisions and presets), [provenance.md](provenance.md) (conditions on the session's history), [detection.md](detection.md) (how the built-in rules are measured).
