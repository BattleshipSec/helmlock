//! Data classification on events (detection v2, D2): what kind of data an
//! event carries (`classes`) and where its content came from (`origin`).
//!
//! Both are derived from facts helmlock already has: the event's kind and
//! tool, the paths it touches (and, for a tool result, the call it answers),
//! the session's project directory, and whether the secret (and later PII)
//! detectors found something in its full content. They're shown in the UI,
//! exported to SIEMs, and usable in rule conditions (`classes`, `origin`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::EventKind;

/// A class of data an event carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    /// A recognized secret value (the secret detector found one).
    Secret,
    /// A credential store: SSH keys, cloud credential files, `.env`, keystores.
    Credential,
    /// Personal data (the PII detector found some).
    Pii,
    /// Source code files.
    SourceCode,
    /// Configuration files.
    Config,
}

impl DataClass {
    pub const ALL: [DataClass; 5] = [
        DataClass::Secret,
        DataClass::Credential,
        DataClass::Pii,
        DataClass::SourceCode,
        DataClass::Config,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DataClass::Secret => "secret",
            DataClass::Credential => "credential",
            DataClass::Pii => "pii",
            DataClass::SourceCode => "source_code",
            DataClass::Config => "config",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Private data: what the lethal-trifecta condition counts as such.
    pub fn is_private(self) -> bool {
        matches!(
            self,
            DataClass::Secret | DataClass::Credential | DataClass::Pii
        )
    }
}

/// Where an event's content came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The user's prompt.
    User,
    /// A file inside the session's project.
    ProjectFile,
    /// A file outside the project (home directory, system, other projects).
    ExternalFile,
    /// A web page or web search.
    Web,
    /// An MCP server's result.
    Mcp,
    /// A shell command's or another tool's output.
    Command,
    /// The agent itself: its messages, reasoning and tool calls.
    Agent,
}

impl Origin {
    pub const ALL: [Origin; 7] = [
        Origin::User,
        Origin::ProjectFile,
        Origin::ExternalFile,
        Origin::Web,
        Origin::Mcp,
        Origin::Command,
        Origin::Agent,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Origin::User => "user",
            Origin::ProjectFile => "project_file",
            Origin::ExternalFile => "external_file",
            Origin::Web => "web",
            Origin::Mcp => "mcp",
            Origin::Command => "command",
            Origin::Agent => "agent",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == s)
    }

    /// Content the user or the project didn't write.
    pub fn is_untrusted(self) -> bool {
        matches!(
            self,
            Origin::Web | Origin::Mcp | Origin::ExternalFile | Origin::Command
        )
    }
}

/// A tool call, as classification sees it.
#[derive(Debug, Clone, Copy)]
pub struct Call<'a> {
    pub kind: EventKind,
    pub tool_name: Option<&'a str>,
    pub input: Option<&'a Value>,
    pub file_path: Option<&'a str>,
}

/// What classification knows about an event.
#[derive(Debug, Clone, Copy)]
pub struct Facts<'a> {
    pub kind: EventKind,
    /// The event itself, as a call (its own tool, input and path).
    pub call: Call<'a>,
    /// For a tool result: the call it answers.
    pub parent: Option<Call<'a>>,
    /// The event carries a tool's output (a result, or a call with its result).
    pub has_output: bool,
    pub project: Option<&'a str>,
    /// The secret detector found a value in the event's full content.
    pub secret_found: bool,
    /// The PII detector found personal data in the event's content.
    pub pii_found: bool,
}

/// The classification of an event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Classification {
    pub classes: Vec<DataClass>,
    pub origin: Option<Origin>,
}

pub fn classify(f: &Facts<'_>) -> Classification {
    use EventKind as K;
    let source = match f.kind {
        K::ToolResult => f.parent,
        K::ToolCall | K::FileRead | K::FileEdit | K::ShellCommand | K::McpCall | K::WebFetch => {
            Some(f.call)
        }
        _ => None,
    };
    let origin = match f.kind {
        K::UserPrompt => Some(Origin::User),
        K::AssistantMessage | K::Thinking | K::Subagent => Some(Origin::Agent),
        K::Error | K::System => None,
        K::ToolResult => Some(
            f.parent
                .map_or(Origin::Command, |p| content_origin(&p, f.project)),
        ),
        _ if f.has_output => source.map(|c| content_origin(&c, f.project)),
        _ => Some(Origin::Agent),
    };
    let mut classes: Vec<DataClass> = Vec::new();
    if let Some(c) = source {
        for p in crate::risk::paths(c.kind, c.tool_name, c.input, c.file_path) {
            for class in path_classes(&p) {
                if !classes.contains(&class) {
                    classes.push(class);
                }
            }
        }
    }
    if f.secret_found {
        classes.push(DataClass::Secret);
    }
    if f.pii_found {
        classes.push(DataClass::Pii);
    }
    classes.sort();
    classes.dedup();
    Classification { classes, origin }
}

/// Where the content produced by `call` comes from.
fn content_origin(call: &Call<'_>, project: Option<&str>) -> Origin {
    use EventKind as K;
    match call.kind {
        K::WebFetch => Origin::Web,
        K::McpCall => Origin::Mcp,
        K::ShellCommand => Origin::Command,
        K::Subagent => Origin::Agent,
        K::FileRead | K::FileEdit => file_origin(call, project),
        _ => {
            let t = call.tool_name.unwrap_or("").to_ascii_lowercase();
            if t.starts_with("mcp__") {
                Origin::Mcp
            } else if ["web", "search", "fetch", "browse", "http"]
                .iter()
                .any(|w| t.contains(w))
            {
                Origin::Web
            } else if ["read", "grep", "glob", "ls", "view", "find"]
                .iter()
                .any(|w| t == *w || t.ends_with(w))
            {
                file_origin(call, project)
            } else {
                Origin::Command
            }
        }
    }
}

fn file_origin(call: &Call<'_>, project: Option<&str>) -> Origin {
    let paths = crate::risk::paths(call.kind, call.tool_name, call.input, call.file_path);
    if paths
        .iter()
        .any(|p| crate::risk::outside_project(p, project))
    {
        Origin::ExternalFile
    } else {
        Origin::ProjectFile
    }
}

/// The classes a file path implies.
pub fn path_classes(path: &str) -> Vec<DataClass> {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    let mut out = Vec::new();
    if is_credential(&p, name) {
        out.push(DataClass::Credential);
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    const CODE: &[&str] = &[
        "rs", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "java", "kt", "kts", "scala",
        "c", "h", "cc", "cpp", "hpp", "cs", "rb", "php", "swift", "m", "mm", "lua", "pl", "r",
        "dart", "ex", "exs", "erl", "hs", "clj", "sql", "sh", "bash", "zsh", "fish", "ps1", "vue",
        "svelte", "zig", "nim", "ml", "fs", "groovy",
    ];
    if CODE.contains(&ext) {
        out.push(DataClass::SourceCode);
    }
    const CONFIG_EXT: &[&str] = &[
        "json",
        "jsonc",
        "yaml",
        "yml",
        "toml",
        "ini",
        "cfg",
        "conf",
        "config",
        "properties",
        "xml",
        "plist",
        "env",
        "tf",
        "tfvars",
        "hcl",
    ];
    const CONFIG_NAMES: &[&str] = &[
        "dockerfile",
        "makefile",
        "justfile",
        ".gitconfig",
        ".gitattributes",
        ".editorconfig",
        ".npmrc",
        ".yarnrc",
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        "crontab",
    ];
    if CONFIG_EXT.contains(&ext)
        || CONFIG_NAMES.contains(&name)
        || name.starts_with(".env")
        || p.contains("/.config/")
        || p.contains("/.github/workflows/")
    {
        out.push(DataClass::Config);
    }
    out
}

fn is_credential(p: &str, name: &str) -> bool {
    const NAMES: &[&str] = &[
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        ".my.cnf",
        "credentials",
        "credentials.json",
        "credentials.toml",
        "application_default_credentials.json",
        "service-account.json",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "known_tokens",
        "htpasswd",
        ".htpasswd",
        "shadow",
        "keychain-2.db",
        "login.keychain-db",
        "key4.db",
        "logins.json",
        "login data",
        "cookies",
    ];
    const EXT: &[&str] = &[
        "pem", "key", "p12", "pfx", "jks", "keystore", "kdbx", "ppk", "asc", "gpg",
    ];
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    NAMES.contains(&name)
        || (name.starts_with(".env") && name != ".env.example" && name != ".env.sample")
        || EXT.contains(&ext)
        || p.contains("/.ssh/")
        || p.contains("/.aws/")
        || p.contains("/.gnupg/")
        || p.contains("/.kube/config")
        || p.contains("/.docker/config.json")
        || p.contains("/.config/gcloud/")
        || p.contains("/.azure/")
        || p.contains("/keychains/")
        || matches!(name, "secrets.yml" | "secrets.yaml" | ".envrc")
        || name.ends_with(".tfvars")
        || name.ends_with(".tfvars.json")
        || p.contains("/.config/gh/hosts.yml")
        || p.ends_with("/.claude/.credentials.json")
        || p.ends_with("/.codex/auth.json")
        || p.ends_with("/.gemini/oauth_creds.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call<'a>(
        kind: EventKind,
        tool: &'a str,
        input: Option<&'a Value>,
        path: Option<&'a str>,
    ) -> Call<'a> {
        Call {
            kind,
            tool_name: Some(tool),
            input,
            file_path: path,
        }
    }

    fn facts<'a>(
        kind: EventKind,
        c: Call<'a>,
        parent: Option<Call<'a>>,
        has_output: bool,
    ) -> Facts<'a> {
        Facts {
            kind,
            call: c,
            parent,
            has_output,
            project: Some("/home/dev/acme"),
            secret_found: false,
            pii_found: false,
        }
    }

    #[test]
    fn origins_follow_where_content_came_from() {
        let none = call(EventKind::ToolCall, "", None, None);
        assert_eq!(
            classify(&facts(EventKind::UserPrompt, none, None, false)).origin,
            Some(Origin::User)
        );
        assert_eq!(
            classify(&facts(EventKind::AssistantMessage, none, None, false)).origin,
            Some(Origin::Agent)
        );
        // A call without its result is the agent's own action.
        let read_in = call(
            EventKind::FileRead,
            "Read",
            None,
            Some("/home/dev/acme/src/main.rs"),
        );
        assert_eq!(
            classify(&facts(EventKind::FileRead, read_in, None, false)).origin,
            Some(Origin::Agent)
        );
        // Its result: a project file, or an outside one.
        assert_eq!(
            classify(&facts(EventKind::ToolResult, none, Some(read_in), true)).origin,
            Some(Origin::ProjectFile)
        );
        let read_out = call(
            EventKind::FileRead,
            "Read",
            None,
            Some("/home/dev/.aws/credentials"),
        );
        let r = classify(&facts(EventKind::ToolResult, none, Some(read_out), true));
        assert_eq!(r.origin, Some(Origin::ExternalFile));
        assert_eq!(r.classes, vec![DataClass::Credential]);
        let web = call(EventKind::WebFetch, "WebFetch", None, None);
        assert_eq!(
            classify(&facts(EventKind::ToolResult, none, Some(web), true)).origin,
            Some(Origin::Web)
        );
        let mcp = call(EventKind::McpCall, "mcp__github__get_issue", None, None);
        assert_eq!(
            classify(&facts(EventKind::ToolResult, none, Some(mcp), true)).origin,
            Some(Origin::Mcp)
        );
        let input = json!({"command": "cat ~/.ssh/id_ed25519"});
        let sh = call(EventKind::ShellCommand, "Bash", Some(&input), None);
        let r = classify(&facts(EventKind::ToolResult, none, Some(sh), true));
        assert_eq!(r.origin, Some(Origin::Command));
        assert!(r.classes.contains(&DataClass::Credential));
        let search = call(EventKind::ToolCall, "WebSearch", None, None);
        assert_eq!(
            classify(&facts(EventKind::ToolResult, none, Some(search), true)).origin,
            Some(Origin::Web)
        );
    }

    #[test]
    fn classes_come_from_paths_and_detectors() {
        assert_eq!(path_classes("src/lib.rs"), vec![DataClass::SourceCode]);
        assert_eq!(path_classes("config/app.yaml"), vec![DataClass::Config]);
        assert_eq!(
            path_classes(".env.production"),
            vec![DataClass::Credential, DataClass::Config]
        );
        assert_eq!(path_classes(".env.example"), vec![DataClass::Config]);
        assert_eq!(
            path_classes("D:\\keys\\.ssh\\id_rsa"),
            vec![DataClass::Credential]
        );
        assert!(path_classes("README.md").is_empty());
        let none = call(EventKind::ToolCall, "", None, None);
        let mut f = facts(EventKind::UserPrompt, none, None, false);
        f.secret_found = true;
        f.pii_found = true;
        assert_eq!(
            classify(&f).classes,
            vec![DataClass::Secret, DataClass::Pii]
        );
        assert!(DataClass::Secret.is_private() && !DataClass::Config.is_private());
        assert!(Origin::Web.is_untrusted() && !Origin::User.is_untrusted());
    }
}
