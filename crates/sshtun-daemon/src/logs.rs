use std::collections::VecDeque;
use std::sync::RwLock;

use sshtun_ipc::LogEntry;

/// Bounded in-memory ring buffer storing recent daemon and tunnel logs for `sshtun logs` and TUI.
pub struct LogRingBuffer {
    capacity: usize,
    entries: RwLock<VecDeque<LogEntry>>,
}

impl LogRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            entries: RwLock::new(VecDeque::with_capacity(capacity.min(1024))),
        }
    }

    pub fn push(&self, entry: LogEntry) {
        let mut buf = self.entries.write().expect("log buffer lock poisoned");
        if buf.len() >= self.capacity {
            buf.pop_front();
        }
        buf.push_back(entry);
    }

    pub fn tail(&self, tunnel_id: Option<&str>, lines: usize) -> Vec<LogEntry> {
        let buf = self.entries.read().expect("log buffer lock poisoned");
        let filtered: Vec<LogEntry> = buf
            .iter()
            .filter(|e| match tunnel_id {
                Some(tid) => e.tunnel_id.as_deref() == Some(tid),
                None => true,
            })
            .cloned()
            .collect();
        let skip = filtered.len().saturating_sub(lines);
        filtered.into_iter().skip(skip).collect()
    }
}
