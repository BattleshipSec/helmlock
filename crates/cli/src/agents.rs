//! The agents besides Claude Code whose transcripts helmlock reads: Codex CLI,
//! Gemini CLI and Cursor, each from its default location when that exists on
//! this machine. (Copilot CLI has no transcript reader: it is recorded through
//! its hooks after `helmlock install`.)

use std::path::PathBuf;

use helmlock_ingest::otlp::OtlpSpoolAdapter;
use helmlock_ingest::{
    CodexAdapter, CursorAdapter, GeminiAdapter, IngestError, ObservationSink, PollStats,
};

pub struct OtherAgents {
    codex: Option<CodexAdapter>,
    gemini: Option<GeminiAdapter>,
    cursor: Option<CursorAdapter>,
    /// OpenTelemetry data received by `helmlock up`.
    otlp: Option<OtlpSpoolAdapter>,
}

impl OtherAgents {
    /// Adapters for the agents found on this machine.
    pub fn detect() -> Self {
        Self {
            codex: CodexAdapter::from_env().filter(|a| a.root().is_dir()),
            gemini: GeminiAdapter::from_env().filter(|a| a.root().is_dir()),
            cursor: CursorAdapter::from_env().filter(|a| a.roots().iter().any(|r| r.exists())),
            otlp: None,
        }
    }

    /// Start reading agents that have appeared since [`detect`](Self::detect)
    /// (installed or first used while `helmlock up` runs). Returns their
    /// names. Cheap: a few `stat` calls.
    pub fn adopt_new(&mut self) -> Vec<&'static str> {
        let now = Self::detect();
        let mut v = Vec::new();
        if self.codex.is_none() && now.codex.is_some() {
            self.codex = now.codex;
            v.push("Codex CLI");
        }
        if self.gemini.is_none() && now.gemini.is_some() {
            self.gemini = now.gemini;
            v.push("Gemini CLI");
        }
        if self.cursor.is_none() && now.cursor.is_some() {
            self.cursor = now.cursor;
            v.push("Cursor");
        }
        v
    }

    /// None (for `import --path`, which reads one Claude Code location).
    pub fn none() -> Self {
        Self {
            codex: None,
            gemini: None,
            cursor: None,
            otlp: None,
        }
    }

    /// Also read the OTLP spool under the data dir's `spool` directory.
    pub fn with_otlp(mut self, spool: &std::path::Path) -> Self {
        self.otlp = Some(OtlpSpoolAdapter::new(helmlock_ingest::otlp::spool_dir(
            spool,
        )));
        self
    }

    /// Names of the agents found, for messages.
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.codex.is_some() {
            v.push("Codex CLI");
        }
        if self.gemini.is_some() {
            v.push("Gemini CLI");
        }
        if self.cursor.is_some() {
            v.push("Cursor");
        }
        v
    }

    /// Directories to watch for live updates.
    pub fn roots(&self) -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(a) = &self.codex {
            v.push(a.root().to_path_buf());
        }
        if let Some(a) = &self.gemini {
            v.push(a.root().to_path_buf());
        }
        if let Some(a) = &self.cursor {
            v.extend(a.roots().into_iter().filter(|r| r.exists()));
        }
        if let Some(a) = &self.otlp {
            v.push(a.dir().to_path_buf());
        }
        v
    }

    pub fn poll(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        let mut stats = self.poll_transcripts(sink)?;
        stats.add(self.poll_otlp(sink)?);
        Ok(stats)
    }

    /// The other agents' transcripts (what a history import reads).
    pub fn poll_transcripts(
        &mut self,
        sink: &mut dyn ObservationSink,
    ) -> Result<PollStats, IngestError> {
        let mut stats = PollStats::default();
        if let Some(a) = &mut self.codex {
            stats.add(a.poll(sink)?);
        }
        if let Some(a) = &mut self.gemini {
            stats.add(a.poll(sink)?);
        }
        if let Some(a) = &mut self.cursor {
            stats.add(a.poll(sink)?);
        }
        Ok(stats)
    }

    /// OpenTelemetry data `helmlock up` received (always live).
    pub fn poll_otlp(&mut self, sink: &mut dyn ObservationSink) -> Result<PollStats, IngestError> {
        match &mut self.otlp {
            Some(a) => a.poll(sink),
            None => Ok(PollStats::default()),
        }
    }
}
