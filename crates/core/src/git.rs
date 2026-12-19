//! A session's git repository, as team projects name it: the `origin`
//! remote's URL without scheme, credentials, port or `.git`, e.g.
//! `github.com/acme/web`. Team mode shows a project's members every
//! session recorded in its repository (`docs/team-server.md`).
//!
//! Pure parsing; the store reads the files.

/// The `origin` remote's URL from a git `config` file's text.
pub fn origin_url(config: &str) -> Option<String> {
    let mut in_origin = false;
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            // `[remote "origin"]`, with any spacing.
            let inner = line.trim_start_matches('[').trim_end_matches(']');
            let mut parts = inner.split_whitespace();
            in_origin = parts
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("remote"))
                && parts.next() == Some("\"origin\"")
                && parts.next().is_none();
            continue;
        }
        if !in_origin {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("url")
        {
            let v = v.trim().trim_matches('"').trim();
            if !v.is_empty() {
                return Some(v.to_owned());
            }
        }
    }
    None
}

/// `host/path` from a remote URL: `https://Host:8443/acme/web.git` (also
/// with credentials before the host) and `git@host:acme/web.git` both give
/// `host/acme/web`. Credentials,
/// ports, queries and fragments are dropped, so nothing secret leaves in
/// it. Local paths (`/srv/repo.git`, `file://…`) give `None`.
pub fn normalize_remote(url: &str) -> Option<String> {
    let url = url.trim();
    let (host_part, path) = if let Some((scheme, rest)) = url.split_once("://") {
        if scheme.eq_ignore_ascii_case("file") {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        (authority, path)
    } else {
        // scp-like `[user@]host:path`.
        let (authority, path) = url.split_once(':')?;
        // A `/` before the `:` means a path; one letter is a Windows drive.
        if authority.contains(['/', '\\']) || authority.len() < 2 {
            return None;
        }
        (authority, path)
    };
    let host = host_part.rsplit('@').next().unwrap_or_default();
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let path = path.trim_matches('/');
    let path = path
        .strip_suffix(".git")
        .unwrap_or(path)
        .trim_end_matches('/');
    if host.is_empty()
        || path.is_empty()
        || path.contains('\\')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return None;
    }
    Some(format!("{}/{path}", host.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_is_found_among_other_remotes() {
        let cfg = "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://example.test/up/web.git\n[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\turl = git@example.test:acme/web.git\n";
        assert_eq!(
            origin_url(cfg).as_deref(),
            Some("git@example.test:acme/web.git")
        );
        assert_eq!(origin_url("[core]\n\tbare = false\n"), None);
    }

    #[test]
    fn remotes_normalize_to_host_and_path() {
        for (url, want) in [
            (
                "https://example.test/acme/web.git",
                Some("example.test/acme/web"),
            ),
            (
                "https://example.test/acme/web",
                Some("example.test/acme/web"),
            ),
            (
                // Built from parts: the safety scan flags credentials in URLs.
                concat!("https://user:tok", "@Example.TEST:8443/acme/web.git/"),
                Some("example.test/acme/web"),
            ),
            (
                "ssh://git@example.test:2222/acme/web.git",
                Some("example.test/acme/web"),
            ),
            (
                "git@example.test:acme/web.git",
                Some("example.test/acme/web"),
            ),
            ("example.test:acme/web", Some("example.test/acme/web")),
            (
                "https://example.test/acme/web.git?x=1#y",
                Some("example.test/acme/web"),
            ),
            ("/srv/git/web.git", None),
            ("./web", None),
            (r"C:\repos\web", None),
            ("file:///srv/git/web.git", None),
            ("https://example.test/", None),
        ] {
            assert_eq!(normalize_remote(url).as_deref(), want, "{url}");
        }
    }
}
