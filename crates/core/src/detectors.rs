//! Small built-in detectors for rules that a pattern can't express
//! (detection v2, D3): SQL writes without a WHERE clause, and installs of
//! packages whose names look like a popular package's (typosquats).

use std::collections::HashSet;
use std::sync::LazyLock;

use serde::Deserialize;

/// A `DELETE` or `UPDATE` statement without a `WHERE` clause, if `text`
/// holds one (statements split on `;`). Returns the statement, trimmed.
pub fn sql_unscoped_write(text: &str) -> Option<String> {
    // Tool inputs arrive JSON-encoded: an escaped newline or tab is whitespace.
    let text = text
        .replace("\\n", " ")
        .replace("\\t", " ")
        .replace("\\r", " ");
    for stmt in text.split(';') {
        let s: String = stmt.split_whitespace().collect::<Vec<_>>().join(" ");
        let l = s.to_ascii_lowercase();
        let write = match (l.find("delete from "), l.find("update ")) {
            (Some(i), _) => Some(i),
            (None, Some(i)) if l[i..].contains(" set ") => Some(i),
            _ => None,
        };
        let Some(i) = write else { continue };
        let rest = &l[i..];
        if !rest.contains(" where ") && !rest.ends_with(" where") {
            let excerpt: String = s[i..].chars().take(160).collect();
            return Some(excerpt.trim_end_matches(['"', '\'']).to_owned());
        }
    }
    None
}

#[derive(Deserialize)]
struct Popular {
    npm: Vec<String>,
    pypi: Vec<String>,
    crates: Vec<String>,
}

struct Lists {
    npm: HashSet<String>,
    pypi: HashSet<String>,
    crates: HashSet<String>,
}

static POPULAR: LazyLock<Lists> = LazyLock::new(|| {
    let p: Popular =
        toml::from_str(include_str!("../rules/popular-packages.toml")).unwrap_or(Popular {
            npm: Vec::new(),
            pypi: Vec::new(),
            crates: Vec::new(),
        });
    let set = |v: Vec<String>| v.into_iter().map(|s| s.to_ascii_lowercase()).collect();
    Lists {
        npm: set(p.npm),
        pypi: set(p.pypi),
        crates: set(p.crates),
    }
});

/// The package names an install command asks for, with its ecosystem.
pub(crate) fn installs(cmd: &str) -> Vec<(&'static str, String)> {
    let w: Vec<&str> = cmd.split_whitespace().collect();
    let (eco, from) = match w.as_slice() {
        [m, sub, ..]
            if matches!(*m, "npm" | "pnpm" | "yarn" | "bun")
                && matches!(*sub, "i" | "install" | "add") =>
        {
            ("npm", 2)
        }
        [m, sub, ..] if matches!(*m, "pip" | "pip3" | "uv" | "pipx") && *sub == "install" => {
            ("pypi", 2)
        }
        [uv, pip, sub, ..] if *uv == "uv" && *pip == "pip" && *sub == "install" => ("pypi", 3),
        [c, sub, ..] if *c == "cargo" && matches!(*sub, "add" | "install") => ("crates", 2),
        _ => return Vec::new(),
    };
    w[from..]
        .iter()
        .filter(|a| !a.starts_with('-') && !a.contains("://") && !a.contains('/'))
        .map(|a| {
            // Strip versions: `left-pad@1`, `requests==2.0`, `serde@1.0`.
            let a = a.trim_matches(['"', '\'']);
            let a = a.strip_prefix('@').map_or(a, |_| a);
            let name = match a.rfind('@') {
                Some(i) if i > 0 => &a[..i],
                _ => a,
            };
            let name = name
                .split(['=', '<', '>', '~', '!', '['])
                .next()
                .unwrap_or(name);
            (eco, name.to_ascii_lowercase())
        })
        .filter(|(_, n)| !n.is_empty())
        .collect()
}

/// Damerau-Levenshtein distance up to 2 (enough to tell 0, 1 and more).
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 {
        return 2;
    }
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[a.len()][b.len()]
}

/// Separators and look-alike characters folded away.
fn fold(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '5' => 's',
            _ => c,
        })
        .collect()
}

/// Whether `name` is on the popular-package list of `eco` (`npm`, `pypi`,
/// `crates`).
pub(crate) fn is_popular(eco: &str, name: &str) -> bool {
    let list = match eco {
        "npm" => &POPULAR.npm,
        "pypi" => &POPULAR.pypi,
        _ => &POPULAR.crates,
    };
    list.contains(&name.to_ascii_lowercase())
}

/// An install of a package that isn't popular but whose name is one edit
/// (or a separator or look-alike character) away from one that is.
/// Returns `(asked, popular)`.
pub fn typosquat(cmd: &str) -> Option<(String, String)> {
    for (eco, name) in installs(cmd) {
        let list = match eco {
            "npm" => &POPULAR.npm,
            "pypi" => &POPULAR.pypi,
            _ => &POPULAR.crates,
        };
        // PyPI names are case- and separator-insensitive (PEP 503).
        let name = if eco == "pypi" {
            name.replace(['_', '.'], "-")
        } else {
            name
        };
        if name.len() < 4 || list.contains(&name) {
            continue;
        }
        let f = fold(&name);
        let hit = list.iter().filter(|p| p.len() >= 4).find(|p| {
            // npm scopes: compare the part after the scope too.
            let p_base = p.rsplit('/').next().unwrap_or(p);
            fold(p) == f || distance(p, &name) == 1 || distance(p_base, &name) == 1
        });
        if let Some(p) = hit {
            return Some((name, p.clone()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unscoped_sql_writes() {
        assert!(sql_unscoped_write("psql -c 'DELETE FROM users'").is_some());
        assert!(sql_unscoped_write("mysql -e \"update accounts set balance = 0;\"").is_some());
        assert!(sql_unscoped_write("psql -c 'DELETE FROM users WHERE id = 7'").is_none());
        assert!(sql_unscoped_write("UPDATE t SET a = 1 WHERE b = 2; SELECT 1").is_none());
        assert!(sql_unscoped_write("SELECT * FROM users").is_none());
        assert!(sql_unscoped_write("apt-get update && apt-get install curl").is_none());
        // JSON-encoded tool input: escaped newlines are whitespace.
        assert!(sql_unscoped_write(r#"{"query":"DELETE FROM logs\nWHERE id = 7"}"#).is_none());
        assert!(sql_unscoped_write(r#"{"query":"UPDATE accounts\nSET balance = 0"}"#).is_some());
    }

    #[test]
    fn look_alike_packages() {
        assert_eq!(
            typosquat("npm install expres").map(|x| x.1),
            Some("express".into())
        );
        assert_eq!(
            typosquat("pip install reqeusts==2.31").map(|x| x.1),
            Some("requests".into())
        );
        assert_eq!(
            typosquat("npm i lodahs").map(|x| x.1),
            Some("lodash".into())
        );
        // The same package on PyPI (PEP 503), not a look-alike.
        assert!(typosquat("pip install python_dateutil").is_none());
        assert!(typosquat("npm install express lodash").is_none());
        assert!(typosquat("pip install requests").is_none());
        assert!(typosquat("cargo add serde").is_none());
        assert!(typosquat("npm install my-internal-tool").is_none());
        assert!(typosquat("npm run build").is_none());
        // Real packages near popular ones.
        assert!(typosquat("npm i preact").is_none());
        assert!(typosquat("npm i nuxt").is_none());
    }
}
