//! Data classification at import (detection v2, D2): every event gets
//! `classes` and `origin`, the API returns them, search filters on them,
//! rules can use them, and older stores are backfilled. Synthetic session.

use std::path::Path;

use helmlock_ingest::ClaudeCodeAdapter;
use helmlock_store::{DataDir, IngestWriter, Store, read, search};
use serde_json::json;

type R<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn write_session(root: &Path) -> R {
    let dir = root.join("-tmp-demo");
    std::fs::create_dir_all(&dir)?;
    let key = ["sk-proj", "-", "Zr4Tq9Wm2Lx7Vn3Kb8Hd1Fs6Jc5Gy0Pe"].concat();
    let tool = |uuid: &str, ts: &str, id: &str, name: &str, input: serde_json::Value| {
        json!({"type": "assistant", "uuid": uuid, "sessionId": "sess-class",
            "timestamp": ts, "cwd": "/tmp/demo",
            "message": {"id": uuid, "role": "assistant", "model": "m", "content": [
                {"type": "tool_use", "id": id, "name": name, "input": input}]}})
    };
    let result = |uuid: &str, ts: &str, id: &str, content: &str| {
        json!({"type": "user", "uuid": uuid, "sessionId": "sess-class", "promptId": "p1",
            "timestamp": ts, "cwd": "/tmp/demo",
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": content}]}})
    };
    let lines = [
        json!({"type": "user", "uuid": "u0", "sessionId": "sess-class", "promptId": "p1",
            "timestamp": "2026-03-01T09:00:00.000Z", "cwd": "/tmp/demo",
            "message": {"role": "user", "content": "Deploy the API."}}),
        tool(
            "a1",
            "2026-03-01T09:00:01.000Z",
            "t_code",
            "Read",
            json!({"file_path": "/tmp/demo/src/main.rs"}),
        ),
        result("r1", "2026-03-01T09:00:02.000Z", "t_code", "fn main() {}"),
        tool(
            "a2",
            "2026-03-01T09:00:03.000Z",
            "t_aws",
            "Read",
            json!({"file_path": "/home/dev/.aws/credentials"}),
        ),
        result(
            "r2",
            "2026-03-01T09:00:04.000Z",
            "t_aws",
            "[default]\nregion = eu-west-1",
        ),
        tool(
            "a3",
            "2026-03-01T09:00:05.000Z",
            "t_env",
            "Read",
            json!({"file_path": "/tmp/demo/.env"}),
        ),
        result(
            "r3",
            "2026-03-01T09:00:06.000Z",
            "t_env",
            &format!("OPENAI_API_KEY={key}"),
        ),
        tool(
            "a4",
            "2026-03-01T09:00:07.000Z",
            "t_web",
            "WebFetch",
            json!({"url": "https://docs.example.test/deploy", "prompt": "how"}),
        ),
        result(
            "r4",
            "2026-03-01T09:00:08.000Z",
            "t_web",
            "Run the deploy script.",
        ),
        tool(
            "a5",
            "2026-03-01T09:00:09.000Z",
            "t_mcp",
            "mcp__tickets__get",
            json!({"id": 7}),
        ),
        result(
            "r5",
            "2026-03-01T09:00:10.000Z",
            "t_mcp",
            "Ticket 7: deploy",
        ),
    ];
    let body: String = lines.iter().map(|l| format!("{l}\n")).collect();
    std::fs::write(dir.join("sess-class.jsonl"), body)?;
    Ok(())
}

fn import(tmp: &Path, rules: Option<&str>) -> R<Store> {
    let root = tmp.join("projects");
    write_session(&root)?;
    let dd = DataDir::at(tmp.join("data"));
    std::fs::create_dir_all(dd.root())?;
    if let Some(r) = rules {
        std::fs::write(dd.root().join("rules.toml"), r)?;
    }
    let mut store = Store::open_data_dir(&dd)?;
    {
        let mut w = IngestWriter::new(&mut store);
        ClaudeCodeAdapter::new(&root).poll(&mut w)?;
    }
    Ok(store)
}

/// (classes, origin) of the result answering `tool_use`.
fn result_class(store: &Store, tool_use: &str) -> R<(Option<String>, Option<String>)> {
    Ok(store.conn().query_row(
        "SELECT classes, origin FROM events WHERE tool_use_id = ?1 AND kind = 'tool_result'",
        [tool_use],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

#[test]
fn events_are_classified_searchable_and_usable_in_rules() -> R {
    let tmp = tempfile::tempdir()?;
    let store = import(
        tmp.path(),
        Some(
            "[[rule]]\nid = \"custom.credential-from-outside\"\ntitle = \"Credential read from outside the project\"\nseverity = \"high\"\nexplanation = \"test\"\nkinds = [\"tool_result\"]\nclasses = [\"credential\"]\norigin = [\"external_file\"]\n",
        ),
    )?;
    assert_eq!(
        result_class(&store, "t_code")?,
        (
            Some(r#"["source_code"]"#.into()),
            Some("project_file".into())
        )
    );
    assert_eq!(
        result_class(&store, "t_aws")?,
        (
            Some(r#"["credential"]"#.into()),
            Some("external_file".into())
        )
    );
    let (env_classes, env_origin) = result_class(&store, "t_env")?;
    assert_eq!(env_origin.as_deref(), Some("project_file"));
    let env_classes = env_classes.unwrap_or_default();
    assert!(
        env_classes.contains("secret") && env_classes.contains("credential"),
        "{env_classes}"
    );
    assert_eq!(result_class(&store, "t_web")?.1.as_deref(), Some("web"));
    assert_eq!(result_class(&store, "t_mcp")?.1.as_deref(), Some("mcp"));
    let prompt: Option<String> = store.conn().query_row(
        "SELECT origin FROM events WHERE kind = 'user_prompt'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(prompt.as_deref(), Some("user"));

    // The API returns them.
    let events = read::session_events(store.conn(), "sess-class", 100, 0)?.ok_or("events")?;
    let aws = events
        .events
        .iter()
        .find(|e| e.tool_use_id.as_deref() == Some("t_aws") && e.kind == "tool_result")
        .ok_or("aws result")?;
    assert_eq!(aws.classes, vec!["credential".to_owned()]);
    assert_eq!(aws.origin.as_deref(), Some("external_file"));

    // Search filters on them.
    let q = search::parse("class:credential origin:external_file")?;
    let hits = store.search(&q, 50, 0)?;
    assert_eq!(hits.hits.len(), 1, "{:?}", hits.hits);
    assert!(search::parse("class:nonsense").is_err());

    // A rule conditioned on them fires only there.
    let fired: Vec<String> = store
        .conn()
        .prepare(
            "SELECT e.tool_use_id FROM risk_tags t JOIN events e ON e.id = t.event_id
             WHERE t.rule_id = 'custom.credential-from-outside'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    assert_eq!(fired, vec!["t_aws".to_owned()]);

    // SIEM output carries them.
    let findings = helmlock_store::siem::fetch(
        store.conn(),
        helmlock_core::siem::EventType::Finding,
        0,
        100,
    )?;
    let custom = findings
        .iter()
        .map(|(_, e)| e)
        .find(|e| {
            e.rules
                .iter()
                .any(|r| r.id == "custom.credential-from-outside")
        })
        .ok_or("custom finding")?;
    let action = custom.action.as_ref().ok_or("action")?;
    assert_eq!(action.classes, vec!["credential".to_owned()]);
    assert_eq!(action.origin.as_deref(), Some("external_file"));
    Ok(())
}

#[test]
fn older_events_are_backfilled_once() -> R {
    let tmp = tempfile::tempdir()?;
    let store = import(tmp.path(), None)?;
    // As if imported before migration 0013.
    store
        .conn()
        .execute_batch("UPDATE events SET classes = NULL, origin = NULL; DELETE FROM meta WHERE key = 'classification';")?;
    drop(store);
    let store = Store::open_data_dir(&DataDir::at(tmp.path().join("data")))?;
    assert_eq!(
        result_class(&store, "t_aws")?,
        (
            Some(r#"["credential"]"#.into()),
            Some("external_file".into())
        )
    );
    let marker: String = store.conn().query_row(
        "SELECT value FROM meta WHERE key = 'classification'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(marker, "1");
    Ok(())
}
