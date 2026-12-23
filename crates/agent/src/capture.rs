//! A tracing subscriber that the tests read back: what the agent logs and audits.

use std::sync::{Arc, LazyLock, Mutex};

use tracing::Level;

use crate::log::AUDIT_TARGET;

/// What a test's subscriber writes.
#[derive(Clone, Default)]
pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

/// A dispatcher registered for the rest of the process, so that tracing-core never again counts one alone. With one
/// alone, a thread registering a callsite takes its interest from its own default; another test's thread, with none,
/// caches `never` there, even over what an install rebuilt meanwhile, and the capturing thread records nothing there
/// (tracing-core 0.1.36 `src/callsite.rs:319`, `:546`, `:556`, `:565`).
static OTHER: LazyLock<tracing::Dispatch> =
    LazyLock::new(|| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()));

impl Capture {
    /// Makes a subscriber writing the audit events as JSON here this thread's default, until the guard drops.
    pub(crate) fn install(&self) -> tracing::subscriber::DefaultGuard {
        LazyLock::force(&OTHER);
        let sink = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(Level::INFO)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    /// The fields of each audit event written.
    pub(crate) fn events(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.written(|event| event["target"] == AUDIT_TARGET)
    }

    /// The fields of each warning written.
    pub(crate) fn warnings(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.at("WARN")
    }

    /// The fields of each event written at `level`, such as `"ERROR"`.
    pub(crate) fn at(&self, level: &str) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.written(|event| event["level"] == level)
    }

    /// The fields of each event written that `kept` keeps.
    fn written(
        &self,
        kept: impl Fn(&serde_json::Value) -> bool,
    ) -> Vec<serde_json::Map<String, serde_json::Value>> {
        let written = self.0.lock().expect("no test panics holding the capture");
        String::from_utf8_lossy(&written)
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON event"))
            .filter(|event| kept(event))
            .map(|mut event| match event["fields"].take() {
                serde_json::Value::Object(fields) => fields,
                other => panic!("the fields are no object: {other}"),
            })
            .collect()
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("no test panics holding the capture")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
