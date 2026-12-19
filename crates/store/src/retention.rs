//! Local retention: `[retention] keep_days = N` in `config.toml` in the
//! data directory. Sessions whose last activity is older than that are
//! forgotten (`crate::forget`) when `helmlock up` starts and daily while it
//! runs. No setting (the default) keeps everything.

use std::path::Path;

use crate::{DataDir, Error, Store};

/// The data directory's settings file.
pub const CONFIG_FILE: &str = "config.toml";
/// Longest allowed retention (100 years).
pub const MAX_DAYS: u32 = 36_500;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Default, serde::Deserialize)]
struct Config {
    #[serde(default)]
    retention: Option<Section>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct Section {
    keep_days: Option<u32>,
}

/// The configured retention in days, `None` when sessions are kept
/// indefinitely. A malformed file is an error, so a typo never deletes
/// data.
pub fn keep_days(dir: &DataDir) -> Result<Option<u32>, Error> {
    let path = dir.root().join(CONFIG_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    parse(&text)
}

fn parse(text: &str) -> Result<Option<u32>, Error> {
    let cfg: Config =
        toml::from_str(text).map_err(|e| Error::Db(format!("{CONFIG_FILE}: {}", e.message())))?;
    match cfg.retention.and_then(|r| r.keep_days) {
        Some(d) if d == 0 || d > MAX_DAYS => Err(Error::Db(format!(
            "{CONFIG_FILE}: keep_days must be 1 to {MAX_DAYS}"
        ))),
        other => Ok(other),
    }
}

/// `text` with `keep_days` in its `[retention]` table set to `days`, or
/// removed for `None`. Other settings and comments are kept.
fn with_keep_days(text: &str, days: Option<u32>) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut found_section = false;
    let mut written = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            if in_section
                && !written
                && let Some(d) = days
            {
                out.push(format!("keep_days = {d}"));
                written = true;
            }
            in_section = t == "[retention]";
            found_section |= in_section;
        } else if in_section && t.split('=').next().map(str::trim) == Some("keep_days") {
            if let Some(d) = days
                && !written
            {
                out.push(format!("keep_days = {d}"));
                written = true;
            }
            continue;
        }
        out.push(line.to_owned());
    }
    if let Some(d) = days
        && !written
    {
        if !found_section {
            if out.last().is_some_and(|l| !l.trim().is_empty()) {
                out.push(String::new());
            }
            out.push("[retention]".to_owned());
        }
        out.push(format!("keep_days = {d}"));
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Set (or with `None`, remove) the retention in `config.toml`.
pub fn set_keep_days(dir: &DataDir, days: Option<u32>) -> Result<(), Error> {
    if let Some(d) = days
        && (d == 0 || d > MAX_DAYS)
    {
        return Err(Error::Db(format!("keep_days must be 1 to {MAX_DAYS}")));
    }
    dir.ensure()?;
    let path = dir.root().join(CONFIG_FILE);
    let old = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let new = with_keep_days(&old, days);
    parse(&new)?;
    write_private(&path, &new)
}

fn write_private(path: &Path, text: &str) -> Result<(), Error> {
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, text)?;
    crate::paths::restrict_file(&tmp)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// The cutoff for `days` at `now`: sessions last active before it go.
pub fn cutoff(days: u32, now: i64) -> i64 {
    now.saturating_sub(i64::from(days) * DAY_MS)
}

/// Apply the configured retention now. `Ok(None)` when none is set.
pub fn apply(
    store: &mut Store,
    dir: &DataDir,
    now: i64,
) -> Result<Option<crate::forget::ForgetReport>, Error> {
    let Some(days) = keep_days(dir)? else {
        return Ok(None);
    };
    let ids = store.sessions_before(cutoff(days, now))?;
    if ids.is_empty() {
        return Ok(Some(Default::default()));
    }
    store
        .forget_sessions(&ids, crate::forget::Reason::Retention, now)
        .map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() -> Result<(), Error> {
        assert_eq!(parse("")?, None);
        assert_eq!(parse("[retention]\nkeep_days = 90\n")?, Some(90));
        assert!(parse("[retention]\nkeep_days = 0\n").is_err());
        assert!(parse("[retention]\nkeep_days = \"90\"\n").is_err());
        assert!(parse("[retention\n").is_err());
        Ok(())
    }

    #[test]
    fn editing_keeps_other_settings() -> Result<(), Error> {
        let base = "# mine\n[other]\nx = 1\n";
        let set = with_keep_days(base, Some(30));
        assert_eq!(parse(&set)?, Some(30));
        assert!(set.starts_with("# mine\n[other]\nx = 1\n"));
        let changed = with_keep_days(&set, Some(7));
        assert_eq!(parse(&changed)?, Some(7));
        assert_eq!(changed.matches("keep_days").count(), 1);
        let off = with_keep_days(&changed, None);
        assert_eq!(parse(&off)?, None);
        assert!(off.contains("x = 1"));
        let mid = with_keep_days("[retention]\nkeep_days = 5\n[other]\ny = 2\n", Some(9));
        assert_eq!(parse(&mid)?, Some(9));
        assert!(mid.contains("y = 2"));
        Ok(())
    }

    #[test]
    fn cutoff_is_days_before_now() {
        assert_eq!(cutoff(1, DAY_MS * 3), DAY_MS * 2);
    }
}
