// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test support: what a test's `tracing` subscriber writes, read back. Each test builds its own subscriber, with the
//! format and the level it reads, over a [`Capture`] as the writer.

use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use tracing::subscriber::{DefaultGuard, NoSubscriber};
use tracing::{Dispatch, Subscriber};
use tracing_subscriber::fmt::MakeWriter;

/// A dispatcher registered for the rest of the process, so that tracing-core never again counts one alone. With one
/// alone, a thread registering a callsite takes its interest from its own default; another test's thread, with none,
/// caches `never` there, even over what an install rebuilt meanwhile, and the capturing thread records nothing there
/// (tracing-core 0.1.36 `src/callsite.rs:319`, `:546`, `:556`, `:565`).
static OTHER: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(NoSubscriber::default()));

/// Makes `subscriber` this thread's default until the guard drops, whatever the process's other tests log meanwhile.
#[must_use]
pub fn install(subscriber: impl Subscriber + Send + Sync) -> DefaultGuard {
    LazyLock::force(&OTHER);
    tracing::subscriber::set_default(subscriber)
}

/// A writer that keeps what a subscriber writes; its clones share it.
#[derive(Clone, Debug, Default)]
pub struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    /// What was written so far.
    #[must_use]
    pub fn text(&self) -> String {
        let written = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&written).into_owned()
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Capture {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}
