//! Agent extension files seen by `helmlock skills` (detection v2, D5): the
//! content hash of each, so a scan reports new and changed files.

use rusqlite::{OptionalExtension, params};

use crate::{Error, Store};

/// How a scanned file compares with the last scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    New,
    Changed,
    Unchanged,
}

/// A file as the last scan saw it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SkillFile {
    pub path: String,
    pub agent: String,
    pub what: String,
    pub hash: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub changed_at: Option<i64>,
    pub findings: serde_json::Value,
    pub max_severity: i64,
}

impl Store {
    /// Record one scanned file; returns how it compares with the last scan.
    #[allow(clippy::too_many_arguments)]
    pub fn record_skill_file(
        &self,
        path: &str,
        agent: &str,
        what: &str,
        hash: &str,
        findings: &serde_json::Value,
        max_severity: i64,
        now: i64,
    ) -> Result<FileStatus, Error> {
        let old: Option<String> = self
            .conn()
            .query_row(
                "SELECT hash FROM skill_files WHERE path = ?1",
                [path],
                |r| r.get(0),
            )
            .optional()?;
        let status = match old.as_deref() {
            None => FileStatus::New,
            Some(h) if h == hash => FileStatus::Unchanged,
            Some(_) => FileStatus::Changed,
        };
        self.conn().execute(
            "INSERT INTO skill_files (path, agent, what, hash, first_seen, last_seen, changed_at, findings, max_severity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, NULL, ?6, ?7)
             ON CONFLICT (path) DO UPDATE SET agent = excluded.agent, what = excluded.what,
               last_seen = excluded.last_seen, findings = excluded.findings,
               max_severity = excluded.max_severity,
               changed_at = CASE WHEN skill_files.hash <> excluded.hash THEN excluded.last_seen ELSE skill_files.changed_at END,
               hash = excluded.hash",
            params![path, agent, what, hash, now, findings.to_string(), max_severity],
        )?;
        Ok(status)
    }

    /// Every file seen, riskiest first.
    pub fn skill_files(&self) -> Result<Vec<SkillFile>, Error> {
        let mut stmt = self.conn().prepare(
            "SELECT path, agent, what, hash, first_seen, last_seen, changed_at, findings, max_severity
             FROM skill_files ORDER BY max_severity DESC, path",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let findings: String = r.get(7)?;
                Ok(SkillFile {
                    path: r.get(0)?,
                    agent: r.get(1)?,
                    what: r.get(2)?,
                    hash: r.get(3)?,
                    first_seen: r.get(4)?,
                    last_seen: r.get(5)?,
                    changed_at: r.get(6)?,
                    findings: serde_json::from_str(&findings).unwrap_or_default(),
                    max_severity: r.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
