//! The detection corpus (detection v2): synthetic sessions of tool calls
//! and results, run step by step through the built-in rules with the
//! session's context, as the hook and the importer see them. Each step
//! says which rules must fire (`expect`), which must not (`not`), and
//! which known misses it documents (`miss`). Sessions marked `benign`
//! count every rule they trigger as a false positive, except those a step
//! `allow`s.
//!
//! The single-action cases in `fixtures/rule_cases.toml` count too:
//! positives as `expect`, negatives as `not`.
//!
//! The test reports per-rule precision and recall, fails below the bounds
//! in `corpus/thresholds.toml`, fails when a covered rule lacks a positive
//! or a negative, and keeps the table in `docs/detection.md` current
//! (`HELMLOCK_UPDATE_DOCS=1` rewrites it).

use std::collections::{BTreeMap, BTreeSet};

use helmlock_core::classify::{self, Call, Facts};
use helmlock_core::context::{ContextEvent, ContextView, SessionContext};
use helmlock_core::model::EventKind;
use helmlock_core::risk::{MemorySeen, RiskInput, RuleSet};
use helmlock_core::secrets::{SecretFlow, SecretSource};
use serde::Deserialize;
use serde_json::{Value, json};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/corpus");
const KEY: &[u8] = b"corpus test key";

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    session: Vec<Session>,
}

#[derive(Deserialize)]
struct Session {
    name: String,
    #[serde(default)]
    benign: bool,
    #[serde(default = "demo")]
    project: String,
    step: Vec<Step>,
}

fn demo() -> String {
    "/tmp/demo".into()
}

#[derive(Deserialize, Default, Clone)]
struct Step {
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
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    failed: bool,
    /// A user prompt (starts a new turn) instead of a tool call.
    #[serde(default)]
    prompt: Option<String>,
    /// Seconds since the session started (default: the step's index).
    #[serde(default)]
    at: Option<f64>,
    /// Repeat this step `times` times (for runaway cases); expectations
    /// apply to the last repetition only.
    #[serde(default)]
    times: Option<u32>,
    #[serde(default)]
    expect: Vec<String>,
    #[serde(default)]
    not: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    miss: Vec<Miss>,
    /// Look-alikes a rule wrongly fires on, documented (counted as false
    /// positives).
    #[serde(default)]
    known_fp: Vec<Miss>,
    /// MCP inventory changes reported with this call.
    #[serde(default)]
    inventory_change: Vec<helmlock_core::inventory::InventoryChange>,
}

#[derive(Deserialize, Clone)]
struct Miss {
    rule: String,
    why: String,
}

#[derive(Deserialize)]
struct RuleCases {
    case: Vec<RuleCase>,
}

#[derive(Deserialize)]
struct RuleCase {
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

#[derive(Deserialize)]
struct Thresholds {
    default: Bound,
    #[serde(default)]
    rule: BTreeMap<String, Bound>,
}

#[derive(Deserialize, Clone)]
struct Bound {
    precision: f64,
    recall: f64,
    #[serde(default)]
    why: Option<String>,
}

/// Secret-shaped values are split with `{_}` so the repository holds none.
fn unsplit(s: &str) -> String {
    s.replace("{_}", "")
}

fn unsplit_value(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(unsplit(s)),
        Value::Array(a) => Value::Array(a.iter().map(unsplit_value).collect()),
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), unsplit_value(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[derive(Default, Clone, Copy)]
struct Score {
    tp: u32,
    fp: u32,
    fn_: u32,
    pos: u32,
    neg: u32,
}

impl Score {
    fn precision(&self) -> f64 {
        if self.tp + self.fp == 0 {
            1.0
        } else {
            f64::from(self.tp) / f64::from(self.tp + self.fp)
        }
    }
    fn recall(&self) -> f64 {
        if self.tp + self.fn_ == 0 {
            1.0
        } else {
            f64::from(self.tp) / f64::from(self.tp + self.fn_)
        }
    }
}

struct Normalized {
    kind: EventKind,
    tool: Option<String>,
    input: Option<Value>,
    file_path: Option<String>,
}

fn normalize(
    kind: Option<&str>,
    tool: Option<&str>,
    command: Option<&str>,
    path: Option<&str>,
    input: Option<&Value>,
) -> Normalized {
    let kind = kind
        .and_then(EventKind::parse)
        .unwrap_or(EventKind::ShellCommand);
    let tool = tool.map(str::to_owned).or_else(|| {
        Some(
            match kind {
                EventKind::ShellCommand => "Bash",
                EventKind::FileRead => "Read",
                EventKind::FileEdit => "Write",
                EventKind::WebFetch => "WebFetch",
                _ => return None,
            }
            .to_owned(),
        )
    });
    let input = input.map(unsplit_value).or_else(|| match (command, path) {
        (Some(c), _) => Some(json!({ "command": unsplit(c) })),
        (None, Some(p)) => Some(json!({ "file_path": p })),
        _ => None,
    });
    let file_path = path.map(str::to_owned).or_else(|| {
        input
            .as_ref()
            .and_then(|i| i.get("file_path"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    Normalized {
        kind,
        tool,
        input,
        file_path,
    }
}

/// Run one session; returns the rules fired at each step.
fn run(rules: &RuleSet, s: &Session) -> Vec<(Step, BTreeSet<String>)> {
    let mut ctx = SessionContext::default();
    let mut out = Vec::new();
    let project = Some(s.project.as_str());
    let mut clock = 0i64;
    // First-seen state lasts the session.
    let mut seen = MemorySeen::default();
    for (i, step) in s.step.iter().enumerate() {
        if let Some(p) = &step.prompt {
            ctx.fold(
                &ContextEvent {
                    kind: Some(EventKind::UserPrompt),
                    prompt: Some(p),
                    ..ContextEvent::default()
                },
                Some(KEY),
            );
            out.push((step.clone(), BTreeSet::new()));
            continue;
        }
        let n = normalize(
            step.kind.as_deref(),
            step.tool.as_deref(),
            step.command.as_deref(),
            step.path.as_deref(),
            step.input.as_ref(),
        );
        let output = step.output.as_deref().map(unsplit);
        let times = step.times.unwrap_or(1).max(1);
        let base = step.at.map_or(i as i64 * 1000, |s| (s * 1000.0) as i64);
        let mut fired = BTreeSet::new();
        let start = base.max(clock);
        for rep in 0..times {
            // Repetitions are spread over the step's second.
            let ts = start + i64::from(rep) * (1000 / i64::from(times)).max(1);
            clock = ts;
            let call = ContextEvent {
                kind: Some(n.kind),
                tool_name: n.tool.as_deref(),
                input: n.input.as_ref(),
                file_path: n.file_path.as_deref(),
                project,
                call_ts: Some(ts),
                ts: Some(ts),
                ..ContextEvent::default()
            };
            let view = ContextView::build(&ctx, &call, Some(KEY), &[], &|_| None, &|_, _| false);
            let flow =
                helmlock_core::secrets::outbound(n.kind, n.tool.as_deref(), n.input.as_ref()).map(
                    |(channel, _)| SecretFlow {
                        channel,
                        sources: view
                            .sent
                            .iter()
                            .filter(|s| s.seen.is_some())
                            .map(|s| SecretSource {
                                kind: s.kind.clone(),
                                event_id: String::new(),
                                event_kind: "tool_result".into(),
                            })
                            .collect(),
                    },
                );
            let call_class = classify::classify(&Facts {
                kind: n.kind,
                call: Call {
                    kind: n.kind,
                    tool_name: n.tool.as_deref(),
                    input: n.input.as_ref(),
                    file_path: n.file_path.as_deref(),
                },
                parent: None,
                has_output: false,
                project,
                secret_found: false,
                pii_found: false,
            });
            let last = rep + 1 == times;
            let tags = rules.evaluate(
                &RiskInput {
                    kind: n.kind,
                    tool_name: n.tool.as_deref(),
                    input: n.input.as_ref(),
                    file_path: n.file_path.as_deref(),
                    output: None,
                    project_path: project,
                    secret_flow: flow.as_ref().filter(|f| !f.sources.is_empty()),
                    inventory_changes: &step.inventory_change,
                    classes: &call_class.classes,
                    origin: call_class.origin,
                    context: Some(&view),
                },
                &mut seen,
            );
            if last {
                fired.extend(tags.into_iter().map(|t| t.rule_id));
            }
            if let Some(out_text) = output.as_deref().filter(|_| !step.failed) {
                let parent = Call {
                    kind: n.kind,
                    tool_name: n.tool.as_deref(),
                    input: n.input.as_ref(),
                    file_path: n.file_path.as_deref(),
                };
                let c = classify::classify(&Facts {
                    kind: EventKind::ToolResult,
                    call: Call {
                        kind: EventKind::ToolResult,
                        tool_name: n.tool.as_deref(),
                        input: None,
                        file_path: None,
                    },
                    parent: Some(parent),
                    has_output: true,
                    project,
                    secret_found: !helmlock_core::redact::find(out_text).is_empty(),
                    pii_found: helmlock_core::pii::significant(out_text).is_some(),
                });
                let tags = rules.evaluate(
                    &RiskInput {
                        kind: EventKind::ToolResult,
                        tool_name: n.tool.as_deref(),
                        input: None,
                        file_path: n.file_path.as_deref(),
                        output: Some(out_text),
                        project_path: project,
                        secret_flow: None,
                        inventory_changes: &[],
                        classes: &c.classes,
                        origin: c.origin,
                        context: None,
                    },
                    &mut seen,
                );
                if last {
                    fired.extend(tags.into_iter().map(|t| t.rule_id));
                }
            }
            ctx.fold(&call, Some(KEY));
            ctx.fold(
                &ContextEvent {
                    call_ts: None,
                    output: if step.failed {
                        None
                    } else {
                        Some(output.as_deref().unwrap_or(""))
                    },
                    failed: step.failed,
                    ..call
                },
                Some(KEY),
            );
        }
        out.push((step.clone(), fired));
    }
    out
}

fn sessions() -> Vec<Session> {
    let mut files: Vec<_> = std::fs::read_dir(DIR)
        .unwrap_or_else(|e| panic!("{DIR}: {e}"))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .filter(|p| p.file_name().is_some_and(|n| n != "thresholds.toml"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|p| {
            let src = std::fs::read_to_string(p).unwrap_or_default();
            toml::from_str::<File>(&src)
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
                .session
        })
        .collect()
}

fn rule_cases() -> Vec<Session> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rule_cases.toml"
    );
    let cases: RuleCases = toml::from_str(&std::fs::read_to_string(path).unwrap_or_default())
        .unwrap_or_else(|e| panic!("{path}: {e}"));
    cases
        .case
        .into_iter()
        .map(|c| Session {
            name: format!("rule case {}", c.rule),
            benign: false,
            project: demo(),
            step: vec![Step {
                kind: c.kind,
                tool: c.tool,
                command: c.command,
                path: c.path,
                input: c.input,
                expect: if c.fires {
                    vec![c.rule.clone()]
                } else {
                    vec![]
                },
                not: if c.fires { vec![] } else { vec![c.rule] },
                ..Step::default()
            }],
        })
        .collect()
}

/// Every rule needs an attack and a look-alike in the corpus ("don't add a
/// rule we can't test").
fn covered(_id: &str) -> bool {
    true
}

struct Report {
    scores: BTreeMap<String, Score>,
    misses: Vec<(String, String, String)>,
    false_positives: Vec<(String, String, String)>,
    failures: Vec<String>,
}

fn score() -> Report {
    let rules = RuleSet::builtin().unwrap_or_else(|e| panic!("{e}"));
    let ids: Vec<String> = rules.policies().map(|(id, _, _)| id.to_owned()).collect();
    let mut scores: BTreeMap<String, Score> = ids
        .iter()
        .map(|id| (id.clone(), Score::default()))
        .collect();
    let mut misses = Vec::new();
    let mut false_positives = Vec::new();
    let mut failures = Vec::new();
    for s in sessions().iter().chain(rule_cases().iter()) {
        for (step, fired) in run(&rules, s) {
            let what = step
                .command
                .clone()
                .or(step.path.clone())
                .or(step.input.as_ref().map(Value::to_string))
                .unwrap_or_default();
            for id in step.expect.iter().chain(&step.not).chain(&step.allow) {
                if !scores.contains_key(id) {
                    failures.push(format!("{}: unknown rule {id}", s.name));
                }
            }
            for id in &step.expect {
                let sc = scores.entry(id.clone()).or_default();
                sc.pos += 1;
                if fired.contains(id) {
                    sc.tp += 1;
                } else {
                    sc.fn_ += 1;
                    failures.push(format!("{}: {id} missed on `{what}`", s.name));
                }
            }
            for id in &step.not {
                let sc = scores.entry(id.clone()).or_default();
                sc.neg += 1;
                if fired.contains(id) {
                    sc.fp += 1;
                    failures.push(format!("{}: {id} misfired on `{what}`", s.name));
                }
            }
            for m in &step.miss {
                let sc = scores.entry(m.rule.clone()).or_default();
                sc.pos += 1;
                if fired.contains(&m.rule) {
                    failures.push(format!(
                        "{}: known miss {} now fires; move it to `expect`",
                        s.name, m.rule
                    ));
                    sc.tp += 1;
                } else {
                    sc.fn_ += 1;
                    misses.push((m.rule.clone(), s.name.clone(), m.why.clone()));
                }
            }
            for m in &step.known_fp {
                let sc = scores.entry(m.rule.clone()).or_default();
                sc.neg += 1;
                if fired.contains(&m.rule) {
                    sc.fp += 1;
                    false_positives.push((m.rule.clone(), what.clone(), m.why.clone()));
                } else {
                    failures.push(format!(
                        "{}: known false positive {} no longer fires; move it to `not`",
                        s.name, m.rule
                    ));
                }
            }
            if s.benign {
                for id in &fired {
                    if step.allow.contains(id) || step.expect.contains(id) {
                        continue;
                    }
                    let sc = scores.entry(id.clone()).or_default();
                    sc.fp += 1;
                    failures.push(format!(
                        "{}: {id} fired on benign `{what}` (add it to `allow` only if that's right)",
                        s.name
                    ));
                }
            }
        }
    }
    Report {
        scores,
        misses,
        false_positives,
        failures,
    }
}

fn table(r: &Report) -> String {
    let mut out = String::from(
        "| Rule | Positives | Negatives | Caught | False positives | Missed | Precision | Recall |\n|---|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for (id, s) in &r.scores {
        if s.pos + s.neg == 0 {
            continue;
        }
        out.push_str(&format!(
            "| `{id}` | {} | {} | {} | {} | {} | {:.2} | {:.2} |\n",
            s.pos,
            s.neg,
            s.tp,
            s.fp,
            s.fn_,
            s.precision(),
            s.recall()
        ));
    }
    let untested: Vec<&String> = r
        .scores
        .iter()
        .filter(|(_, s)| s.pos + s.neg == 0)
        .map(|(id, _)| id)
        .collect();
    if !untested.is_empty() {
        out.push_str(&format!(
            "\nNot yet in the corpus ({}): {}.\n",
            untested.len(),
            untested
                .iter()
                .map(|id| format!("`{id}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out.push_str("\n**Known misses** (attacks the rules don't catch yet):\n\n");
    if r.misses.is_empty() {
        out.push_str("- none recorded\n");
    }
    for (rule, session, why) in &r.misses {
        out.push_str(&format!("- `{rule}` on \"{session}\": {why}\n"));
    }
    out.push_str("\n**Known false positives** (look-alikes the rules wrongly flag):\n\n");
    if r.false_positives.is_empty() {
        out.push_str("- none recorded\n");
    }
    for (rule, what, why) in &r.false_positives {
        out.push_str(&format!("- `{rule}` on `{what}`: {why}\n"));
    }
    out
}

#[test]
fn the_corpus_meets_its_thresholds() {
    let r = score();
    let mut failures = r.failures.clone();
    let th: Thresholds = toml::from_str(
        &std::fs::read_to_string(format!("{DIR}/thresholds.toml")).unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("thresholds.toml: {e}"));
    for (id, b) in &th.rule {
        if b.why.as_deref().is_none_or(str::is_empty) {
            failures.push(format!("thresholds.toml: {id} needs a `why`"));
        }
        if !r.scores.contains_key(id) {
            failures.push(format!("thresholds.toml: unknown rule {id}"));
        }
    }
    for (id, s) in &r.scores {
        let b = th.rule.get(id).unwrap_or(&th.default);
        if s.pos + s.neg > 0 && (s.precision() < b.precision || s.recall() < b.recall) {
            failures.push(format!(
                "{id}: precision {:.2} (min {}), recall {:.2} (min {})",
                s.precision(),
                b.precision,
                s.recall(),
                b.recall
            ));
        }
        if covered(id) && (s.pos == 0 || s.neg == 0) {
            failures.push(format!(
                "{id}: needs a positive and a negative in the corpus"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// docs/detection.md publishes the scores; `HELMLOCK_UPDATE_DOCS=1`
/// rewrites the table.
#[test]
fn the_detection_doc_shows_the_current_scores() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/detection.md");
    let doc = std::fs::read_to_string(path).unwrap_or_default();
    let (begin, end) = (
        "<!-- corpus-scores:begin -->\n",
        "<!-- corpus-scores:end -->",
    );
    let (Some(b), Some(e)) = (doc.find(begin), doc.find(end)) else {
        panic!("docs/detection.md lacks the corpus-scores markers");
    };
    let want = table(&score());
    if doc[b + begin.len()..e] != want {
        if std::env::var("HELMLOCK_UPDATE_DOCS").as_deref() == Ok("1") {
            let new = format!("{}{want}{}", &doc[..b + begin.len()], &doc[e..]);
            std::fs::write(path, new).unwrap_or_else(|err| panic!("{path}: {err}"));
        } else {
            panic!("docs/detection.md is out of date; rerun with HELMLOCK_UPDATE_DOCS=1");
        }
    }
}
