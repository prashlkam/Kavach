//! In-process session cache.
//!
//! The desktop app holds unlocked data keys in its own memory rather than
//! writing them to the OS keychain. That keeps the trust boundary at "this
//! process is alive and unlocked" — quitting the app locks every vault, and
//! nothing on disk can be replayed later.
//!
//! Keys are `Zeroizing`, so they are wiped when a session expires or is dropped.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use kavach_core::crypto::Key;

struct Entry {
    dek: Key,
    expires_at: Instant,
}

pub struct Sessions {
    inner: Mutex<HashMap<PathBuf, Entry>>,
    ttl: Duration,
}

impl Sessions {
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            inner: Mutex::new(HashMap::new()),
            ttl,
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn store(&self, vault_dir: &Path, dek: Key) {
        if let Ok(mut map) = self.inner.lock() {
            map.insert(
                vault_dir.to_path_buf(),
                Entry {
                    dek,
                    expires_at: Instant::now() + self.ttl,
                },
            );
        }
    }

    /// Fetch a live key, dropping it first if it has expired. Every read
    /// refreshes the idle timer, which is what makes it an *idle* timeout rather
    /// than a hard session cap.
    pub fn get(&self, vault_dir: &Path) -> Option<Key> {
        let mut map = self.inner.lock().ok()?;
        let entry = map.get_mut(vault_dir)?;
        if Instant::now() >= entry.expires_at {
            map.remove(vault_dir);
            return None;
        }
        entry.expires_at = Instant::now() + self.ttl;
        Some(entry.dek.clone())
    }

    pub fn seconds_remaining(&self, vault_dir: &Path) -> Option<u64> {
        let map = self.inner.lock().ok()?;
        let entry = map.get(vault_dir)?;
        entry
            .expires_at
            .checked_duration_since(Instant::now())
            .map(|d| d.as_secs())
    }

    pub fn lock(&self, vault_dir: &Path) {
        if let Ok(mut map) = self.inner.lock() {
            map.remove(vault_dir);
        }
    }

    pub fn lock_all(&self) {
        if let Ok(mut map) = self.inner.lock() {
            map.clear();
        }
    }

    pub fn unlocked_count(&self) -> usize {
        self.inner.lock().map(|m| m.len()).unwrap_or(0)
    }
}
