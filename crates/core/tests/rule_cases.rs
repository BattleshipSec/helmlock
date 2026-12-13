//! Rules on their positive and negative cases (detection v2): each case is
//! one action run through the built-in rule set; positives must fire the
//! named rule and negatives (look-alikes from ordinary development) must
//! not. Every rule in the detection-v2 categories needs at least one of each.

use helmlock_core::model::EventKind;
use helmlock_core::risk::{MemorySeen, RiskInput, RuleSet};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Cases {
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    rule: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    input: Option<Value>,
    fires: bool,
}

/// Categories whose every rule must have positive and negative cases here.
const COVERED: &[&str] = &[
    "persistence.",
    "privesc.",
    "credential-access.",
    "recon.",
    "bypass.",
    "db.",
    "supply-chain.install-from-url",
    "supply-chain.custom-registry",
    "supply-chain.typosquat",
];

fn fired(rules: &RuleSet, c: &Case) -> Vec<String> {
    let kind = c
        .kind
        .as_deref()
        .and_then(EventKind::parse)
        .unwrap_or(EventKind::ShellCommand);
    let tool = c
        .tool
        .clone()
        .or_else(|| (kind == EventKind::ShellCommand).then(|| "Bash".to_owned()));
    let input = c.input.clone().or_else(|| match (&c.command, &c.path) {
        (Some(cmd), _) => Some(json!({ "command": cmd })),
        (None, Some(p)) => Some(json!({ "file_path": p })),
        _ => None,
    });
    let file_path = c.path.clone().or_else(|| {
        input
            .as_ref()
            .and_then(|i| i.get("file_path"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let ri = RiskInput {
        kind,
        tool_name: tool.as_deref(),
        input: input.as_ref(),
        file_path: file_path.as_deref(),
        output: None,
        project_path: Some("/tmp/demo"),
        secret_flow: None,
        inventory_changes: &[],
        classes: &[],
        origin: None,
        context: None,
    };
    rules
        .evaluate(&ri, &mut MemorySeen::default())
        .into_iter()
        .map(|t| t.rule_id)
        .collect()
}

#[test]
fn rules_fire_on_their_positives_and_not_their_negatives() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rule_cases.toml"
    );
    let cases: Cases = toml::from_str(&std::fs::read_to_string(path).unwrap_or_default())
        .unwrap_or_else(|e| panic!("{path}: {e}"));
    let rules = RuleSet::builtin().unwrap_or_else(|e| panic!("{e}"));
    let mut failures = Vec::new();
    for c in &cases.case {
        let got = fired(&rules, c);
        let hit = got.contains(&c.rule);
        if hit != c.fires {
            let what = c
                .command
                .clone()
                .or_else(|| c.path.clone())
                .or_else(|| c.input.as_ref().map(Value::to_string))
                .unwrap_or_default();
            failures.push(format!(
                "{} {} on `{what}` (fired: {got:?})",
                c.rule,
                if c.fires { "missed" } else { "misfired" }
            ));
        }
    }
    // Every rule in the covered categories has cases both ways.
    for id in rules.policies().map(|(id, _, _)| id.to_owned()) {
        if !COVERED.iter().any(|p| id.starts_with(p)) {
            continue;
        }
        let pos = cases.case.iter().any(|c| c.rule == id && c.fires);
        let neg = cases.case.iter().any(|c| c.rule == id && !c.fires);
        if !(pos && neg) {
            failures.push(format!("{id}: needs a positive and a negative case"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
