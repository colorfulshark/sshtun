use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use chrono::Utc;
use serde::Deserialize;

use crate::config::toml_io::DeclarativeConfig;
use crate::error::{CoreError, CoreResult};
use crate::models::{AuditEvent, HostConfig, TunnelConfig};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Options controlling pure-text TOML persistence, backup rolling, and JSONL audit rotation.
#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// Primary TOML configuration file (e.g. `/etc/sshtun/config.toml`).
    pub config_path: PathBuf,
    /// JSON Lines audit event log file (e.g. `/var/lib/sshtun/audit.jsonl`).
    pub audit_path: PathBuf,
    /// Number of rolling `.bak` backups to retain (`.bak`, `.bak.1`, ...).
    pub max_backups: usize,
    /// Rotate `audit.jsonl` when it exceeds this byte size (default 10 MiB).
    pub max_audit_bytes: u64,
    /// Remove rotated `audit.*.jsonl` files older than this many days (default 30).
    pub audit_retention_days: u64,
}

impl StoreOptions {
    pub fn from_config_path(config_path: PathBuf, audit_path: Option<PathBuf>) -> Self {
        let audit_path = audit_path.unwrap_or_else(|| {
            config_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("audit.jsonl")
        });
        Self {
            config_path,
            audit_path,
            max_backups: 3,
            max_audit_bytes: 10 * 1024 * 1024,
            audit_retention_days: 30,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct PartialTomlConfig {
    #[serde(default)]
    hosts: Vec<HostConfig>,
    #[serde(default)]
    tunnels: Vec<TunnelConfig>,
}

struct StoreInner {
    hosts: BTreeMap<String, HostConfig>,
    tunnels: BTreeMap<String, TunnelConfig>,
    /// In-memory audit buffer used only for `Store::open_in_memory()`.
    memory_audit: Vec<AuditEvent>,
    next_audit_id: i64,
}

/// Pure-text TOML + JSONL persistence engine with cross-platform file locking,
/// atomic `temp -> fsync -> rename` commits, rolling `.bak` backups, `conf.d/*.toml`
/// fragment loading, and size/age-rotated `.jsonl` audit logging.
///
/// Zero relational database or C library dependencies.
pub struct Store {
    options: Option<StoreOptions>,
    inner: Mutex<StoreInner>,
}

impl Store {
    /// Open or initialize a pure-text TOML store at `config_path` (with sibling `audit.jsonl`).
    pub fn open<P: AsRef<Path>>(config_path: P) -> CoreResult<Self> {
        let opts = StoreOptions::from_config_path(config_path.as_ref().to_path_buf(), None);
        Self::open_with_options(opts)
    }

    /// Open or initialize a pure-text TOML + JSONL store with explicit paths and rotation policy.
    pub fn open_with_options(options: StoreOptions) -> CoreResult<Self> {
        if let Some(parent) = options.config_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if let Some(parent) = options.audit_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let initial_cfg = Self::load_merged_toml(&options.config_path)?;
        let mut hosts = BTreeMap::new();
        let mut tunnels = BTreeMap::new();
        for h in initial_cfg.hosts {
            hosts.insert(h.id.clone(), h);
        }
        for t in initial_cfg.tunnels {
            tunnels.insert(t.id.clone(), t);
        }

        let next_audit_id = Self::count_existing_audit_lines(&options.audit_path) + 1;

        Ok(Self {
            options: Some(options),
            inner: Mutex::new(StoreInner {
                hosts,
                tunnels,
                memory_audit: Vec::new(),
                next_audit_id,
            }),
        })
    }

    /// Create an ephemeral in-memory store (useful for unit tests without disk I/O).
    pub fn open_in_memory() -> CoreResult<Self> {
        Ok(Self {
            options: None,
            inner: Mutex::new(StoreInner {
                hosts: BTreeMap::new(),
                tunnels: BTreeMap::new(),
                memory_audit: Vec::new(),
                next_audit_id: 1,
            }),
        })
    }

    /// Return the primary TOML configuration file path (if disk-backed).
    pub fn config_path(&self) -> Option<&Path> {
        self.options.as_ref().map(|o| o.config_path.as_path())
    }

    /// Return the JSONL audit log file path (if disk-backed).
    pub fn audit_path(&self) -> Option<&Path> {
        self.options.as_ref().map(|o| o.audit_path.as_path())
    }

    /// Reload and validate TOML files (`config.toml`, optional sibling `hosts.toml`,
    /// `tunnels.toml`, and `conf.d/*.toml`) from disk.
    ///
    /// Pre-validates syntax, uniqueness, references, and `ProxyJump` acyclicity BEFORE
    /// mutating in-memory state so invalid edits never disrupt running tunnels.
    pub fn reload_from_disk(&self) -> CoreResult<DeclarativeConfig> {
        let Some(opts) = &self.options else {
            return self.export_declarative();
        };

        let _flock = Self::acquire_file_lock(&opts.config_path)?;
        let loaded = Self::load_merged_toml(&opts.config_path)?;

        let mut inner = self.inner.lock().expect("store mutex poisoned");
        inner.hosts.clear();
        inner.tunnels.clear();
        for h in &loaded.hosts {
            inner.hosts.insert(h.id.clone(), h.clone());
        }
        for t in &loaded.tunnels {
            inner.tunnels.insert(t.id.clone(), t.clone());
        }
        Self::append_audit_locked(
            &opts.audit_path,
            opts.max_audit_bytes,
            opts.audit_retention_days,
            &mut inner,
            "config",
            "toml",
            "reload",
            &format!("hosts={}, tunnels={}", loaded.hosts.len(), loaded.tunnels.len()),
        )?;
        Ok(loaded)
    }

    /// Load and merge `config.toml` + optional sibling `hosts.toml`, `tunnels.toml`,
    /// and sorted `conf.d/*.toml` fragments, then validate the combined result.
    fn load_merged_toml(config_path: &Path) -> CoreResult<DeclarativeConfig> {
        let mut combined = DeclarativeConfig {
            version: 1,
            hosts: Vec::new(),
            tunnels: Vec::new(),
        };

        if config_path.exists() {
            let raw = fs::read_to_string(config_path)?;
            if !raw.trim().is_empty() {
                let main_cfg: DeclarativeConfig = toml::from_str(&raw)?;
                combined.version = main_cfg.version;
                combined.hosts.extend(main_cfg.hosts);
                combined.tunnels.extend(main_cfg.tunnels);
            }
        }

        if let Some(dir) = config_path.parent() {
            // Optional split files `hosts.toml` and `tunnels.toml`
            for split_name in ["hosts.toml", "tunnels.toml"] {
                let split_path = dir.join(split_name);
                if split_path != config_path && split_path.exists() {
                    let raw = fs::read_to_string(&split_path)?;
                    if !raw.trim().is_empty() {
                        let partial: PartialTomlConfig = toml::from_str(&raw)?;
                        combined.hosts.extend(partial.hosts);
                        combined.tunnels.extend(partial.tunnels);
                    }
                }
            }

            // Optional `conf.d/*.toml` fragments loaded in sorted lexical order
            let conf_d = dir.join("conf.d");
            if conf_d.is_dir() {
                let mut entries: Vec<PathBuf> = fs::read_dir(&conf_d)?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| {
                        p.is_file()
                            && p.extension()
                                .and_then(|ext| ext.to_str())
                                .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
                    })
                    .collect();
                entries.sort();
                for frag_path in entries {
                    let raw = fs::read_to_string(&frag_path)?;
                    if !raw.trim().is_empty() {
                        let partial: PartialTomlConfig = toml::from_str(&raw)?;
                        combined.hosts.extend(partial.hosts);
                        combined.tunnels.extend(partial.tunnels);
                    }
                }
            }
        }

        combined.validate()?;
        Ok(combined)
    }

    /// Acquire a cross-platform exclusive OS advisory file lock in the config directory.
    fn acquire_file_lock(config_path: &Path) -> CoreResult<File> {
        let dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
        let lock_path = dir.join(".sshtun.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file.lock()?;
        Ok(lock_file)
    }

    /// Atomically persist `DeclarativeConfig` to `config_path`:
    /// write temp file in same directory -> `sync_all()` (`fsync`) -> roll `.bak` -> atomic `rename()`.
    fn persist_atomic(opts: &StoreOptions, cfg: &DeclarativeConfig) -> CoreResult<()> {
        cfg.validate()?;
        let body = cfg.to_toml_string()?;

        let dir = opts
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir)?;

        let file_name = opts
            .config_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml");
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        {
            let mut tmp_file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)?;
            tmp_file.write_all(body.as_bytes())?;
            tmp_file.sync_all()?;
        }

        // Preserve existing permissions on Unix when overwriting.
        #[cfg(unix)]
        if let Ok(meta) = fs::metadata(&opts.config_path) {
            let _ = fs::set_permissions(&tmp_path, meta.permissions());
        }

        // Roll rolling `.bak` backups before atomic rename.
        if opts.config_path.exists() && opts.max_backups > 0 {
            Self::roll_backups(&opts.config_path, opts.max_backups);
        }

        if let Err(e) = fs::rename(&tmp_path, &opts.config_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Io(e));
        }

        // Best-effort directory fsync so the directory entry update is durable.
        if let Ok(dir_handle) = File::open(dir) {
            let _ = dir_handle.sync_all();
        }

        Ok(())
    }

    fn roll_backups(config_path: &Path, max_backups: usize) {
        let base = config_path.to_string_lossy();
        for idx in (1..max_backups).rev() {
            let src = if idx == 1 {
                PathBuf::from(format!("{base}.bak"))
            } else {
                PathBuf::from(format!("{base}.bak.{}", idx - 1))
            };
            let dst = PathBuf::from(format!("{base}.bak.{idx}"));
            if src.exists() {
                let _ = fs::rename(&src, &dst);
            }
        }
        let first_bak = PathBuf::from(format!("{base}.bak"));
        let _ = fs::copy(config_path, &first_bak);
    }

    fn snapshot_locked(inner: &StoreInner) -> DeclarativeConfig {
        DeclarativeConfig {
            version: 1,
            hosts: inner.hosts.values().cloned().collect(),
            tunnels: inner.tunnels.values().cloned().collect(),
        }
    }

    pub fn upsert_host(&self, host: &HostConfig) -> CoreResult<()> {
        host.validate()?;
        let _flock = match &self.options {
            Some(opts) => Some(Self::acquire_file_lock(&opts.config_path)?),
            None => None,
        };
        let mut inner = self.inner.lock().expect("store mutex poisoned");
        let prev = inner.hosts.insert(host.id.clone(), host.clone());
        let cfg = Self::snapshot_locked(&inner);
        if let Err(e) = cfg.validate() {
            // Roll back in-memory mutation if validation (e.g. ProxyJump cycle) fails.
            match prev {
                Some(old) => {
                    inner.hosts.insert(old.id.clone(), old);
                }
                None => {
                    inner.hosts.remove(&host.id);
                }
            }
            return Err(e);
        }
        if let Some(opts) = &self.options {
            Self::persist_atomic(opts, &cfg)?;
            Self::append_audit_locked(
                &opts.audit_path,
                opts.max_audit_bytes,
                opts.audit_retention_days,
                &mut inner,
                "host",
                &host.id,
                "upsert",
                &host.hostname,
            )?;
        } else {
            Self::push_memory_audit(&mut inner, "host", &host.id, "upsert", &host.hostname);
        }
        Ok(())
    }

    pub fn get_host(&self, id: &str) -> CoreResult<Option<HostConfig>> {
        let inner = self.inner.lock().expect("store mutex poisoned");
        Ok(inner.hosts.get(id).cloned())
    }

    pub fn list_hosts(&self) -> CoreResult<Vec<HostConfig>> {
        let inner = self.inner.lock().expect("store mutex poisoned");
        Ok(inner.hosts.values().cloned().collect())
    }

    pub fn delete_host(&self, id: &str) -> CoreResult<bool> {
        let _flock = match &self.options {
            Some(opts) => Some(Self::acquire_file_lock(&opts.config_path)?),
            None => None,
        };
        let mut inner = self.inner.lock().expect("store mutex poisoned");
        let removed = inner.hosts.remove(id).is_some();
        if removed {
            // Cascade-delete tunnels referencing this host, matching foreign-key semantics.
            inner.tunnels.retain(|_, t| t.host_id != id);
            // Clear proxy_jump references pointing to deleted host.
            for h in inner.hosts.values_mut() {
                if h.proxy_jump.as_deref() == Some(id) {
                    h.proxy_jump = None;
                }
            }
            let cfg = Self::snapshot_locked(&inner);
            if let Some(opts) = &self.options {
                Self::persist_atomic(opts, &cfg)?;
                Self::append_audit_locked(
                    &opts.audit_path,
                    opts.max_audit_bytes,
                    opts.audit_retention_days,
                    &mut inner,
                    "host",
                    id,
                    "delete",
                    "",
                )?;
            } else {
                Self::push_memory_audit(&mut inner, "host", id, "delete", "");
            }
        }
        Ok(removed)
    }

    pub fn upsert_tunnel(&self, tunnel: &TunnelConfig) -> CoreResult<()> {
        tunnel.validate()?;
        let _flock = match &self.options {
            Some(opts) => Some(Self::acquire_file_lock(&opts.config_path)?),
            None => None,
        };
        let mut inner = self.inner.lock().expect("store mutex poisoned");
        if !inner.hosts.contains_key(&tunnel.host_id) {
            return Err(CoreError::HostNotFound(tunnel.host_id.clone()));
        }
        inner.tunnels.insert(tunnel.id.clone(), tunnel.clone());
        let cfg = Self::snapshot_locked(&inner);
        if let Some(opts) = &self.options {
            Self::persist_atomic(opts, &cfg)?;
            Self::append_audit_locked(
                &opts.audit_path,
                opts.max_audit_bytes,
                opts.audit_retention_days,
                &mut inner,
                "tunnel",
                &tunnel.id,
                "upsert",
                tunnel.mode.short_label(),
            )?;
        } else {
            Self::push_memory_audit(
                &mut inner,
                "tunnel",
                &tunnel.id,
                "upsert",
                tunnel.mode.short_label(),
            );
        }
        Ok(())
    }

    pub fn get_tunnel(&self, id: &str) -> CoreResult<Option<TunnelConfig>> {
        let inner = self.inner.lock().expect("store mutex poisoned");
        Ok(inner.tunnels.get(id).cloned())
    }

    pub fn list_tunnels(&self) -> CoreResult<Vec<TunnelConfig>> {
        let inner = self.inner.lock().expect("store mutex poisoned");
        Ok(inner.tunnels.values().cloned().collect())
    }

    pub fn delete_tunnel(&self, id: &str) -> CoreResult<bool> {
        let _flock = match &self.options {
            Some(opts) => Some(Self::acquire_file_lock(&opts.config_path)?),
            None => None,
        };
        let mut inner = self.inner.lock().expect("store mutex poisoned");
        let removed = inner.tunnels.remove(id).is_some();
        if removed {
            let cfg = Self::snapshot_locked(&inner);
            if let Some(opts) = &self.options {
                Self::persist_atomic(opts, &cfg)?;
                Self::append_audit_locked(
                    &opts.audit_path,
                    opts.max_audit_bytes,
                    opts.audit_retention_days,
                    &mut inner,
                    "tunnel",
                    id,
                    "delete",
                    "",
                )?;
            } else {
                Self::push_memory_audit(&mut inner, "tunnel", id, "delete", "");
            }
        }
        Ok(removed)
    }

    pub fn record_audit(
        &self,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: &str,
    ) -> CoreResult<()> {
        let mut inner = self.inner.lock().expect("store mutex poisoned");
        if let Some(opts) = &self.options {
            Self::append_audit_locked(
                &opts.audit_path,
                opts.max_audit_bytes,
                opts.audit_retention_days,
                &mut inner,
                entity_type,
                entity_id,
                action,
                details,
            )?;
        } else {
            Self::push_memory_audit(&mut inner, entity_type, entity_id, action, details);
        }
        Ok(())
    }

    /// Return the most recent `limit` audit events (newest first).
    pub fn list_audit_events(&self, limit: usize) -> CoreResult<Vec<AuditEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let inner = self.inner.lock().expect("store mutex poisoned");
        if let Some(opts) = &self.options {
            if !opts.audit_path.exists() {
                return Ok(Vec::new());
            }
            let file = File::open(&opts.audit_path)?;
            let reader = BufReader::new(file);
            let mut events = Vec::new();
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(&line) {
                    events.push(ev);
                }
            }
            events.reverse();
            events.truncate(limit);
            Ok(events)
        } else {
            Ok(inner
                .memory_audit
                .iter()
                .rev()
                .take(limit)
                .cloned()
                .collect())
        }
    }

    /// Apply a declarative TOML configuration atomically.
    /// If `prune` is true, hosts/tunnels absent from `cfg` are removed.
    pub fn apply_declarative(&self, cfg: &DeclarativeConfig, prune: bool) -> CoreResult<()> {
        cfg.validate()?;
        let _flock = match &self.options {
            Some(opts) => Some(Self::acquire_file_lock(&opts.config_path)?),
            None => None,
        };
        let mut inner = self.inner.lock().expect("store mutex poisoned");

        let mut next_hosts = if prune {
            BTreeMap::new()
        } else {
            inner.hosts.clone()
        };
        for h in &cfg.hosts {
            next_hosts.insert(h.id.clone(), h.clone());
        }

        let mut next_tunnels = if prune {
            BTreeMap::new()
        } else {
            inner.tunnels.clone()
        };
        for t in &cfg.tunnels {
            next_tunnels.insert(t.id.clone(), t.clone());
        }
        if prune {
            let valid_hosts: HashSet<&str> = next_hosts.keys().map(String::as_str).collect();
            next_tunnels.retain(|_, t| valid_hosts.contains(t.host_id.as_str()));
        }

        let next_cfg = DeclarativeConfig {
            version: cfg.version.max(1),
            hosts: next_hosts.values().cloned().collect(),
            tunnels: next_tunnels.values().cloned().collect(),
        };
        next_cfg.validate()?;

        if let Some(opts) = &self.options {
            Self::persist_atomic(opts, &next_cfg)?;
        }

        inner.hosts = next_hosts;
        inner.tunnels = next_tunnels;

        let details = format!(
            "hosts={}, tunnels={}, prune={}",
            cfg.hosts.len(),
            cfg.tunnels.len(),
            prune
        );
        if let Some(opts) = &self.options {
            Self::append_audit_locked(
                &opts.audit_path,
                opts.max_audit_bytes,
                opts.audit_retention_days,
                &mut inner,
                "config",
                "declarative",
                "apply",
                &details,
            )?;
        } else {
            Self::push_memory_audit(&mut inner, "config", "declarative", "apply", &details);
        }
        Ok(())
    }

    /// Export all persisted hosts and tunnels as a `DeclarativeConfig`.
    pub fn export_declarative(&self) -> CoreResult<DeclarativeConfig> {
        let inner = self.inner.lock().expect("store mutex poisoned");
        Ok(Self::snapshot_locked(&inner))
    }

    fn push_memory_audit(
        inner: &mut StoreInner,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: &str,
    ) {
        let id = inner.next_audit_id;
        inner.next_audit_id += 1;
        inner.memory_audit.push(AuditEvent {
            id,
            timestamp: Utc::now(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            action: action.to_string(),
            details: details.to_string(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit_locked(
        audit_path: &Path,
        max_bytes: u64,
        retention_days: u64,
        inner: &mut StoreInner,
        entity_type: &str,
        entity_id: &str,
        action: &str,
        details: &str,
    ) -> CoreResult<()> {
        if let Some(parent) = audit_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        // Size-based rotation before appending if the current file exceeds max_bytes.
        if max_bytes > 0
            && let Ok(meta) = fs::metadata(audit_path)
            && meta.len() >= max_bytes
        {
            Self::rotate_audit_file(audit_path, retention_days);
        }

        let id = inner.next_audit_id;
        inner.next_audit_id += 1;
        let event = AuditEvent {
            id,
            timestamp: Utc::now(),
            entity_type: entity_type.to_string(),
            entity_id: entity_id.to_string(),
            action: action.to_string(),
            details: details.to_string(),
        };

        let mut line = serde_json::to_string(&event)?;
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        Ok(())
    }

    fn rotate_audit_file(audit_path: &Path, retention_days: u64) {
        let stem = audit_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("audit");
        let ext = audit_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("jsonl");
        let dir = audit_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let stamp = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let rotated = dir.join(format!("{stem}.{stamp}.{ext}"));
        let _ = fs::rename(audit_path, &rotated);

        // Age-based retention pruning of rotated JSONL files.
        if retention_days > 0 {
            let max_age = Duration::from_secs(retention_days.saturating_mul(86_400));
            let now = SystemTime::now();
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path == audit_path || !path.is_file() {
                        continue;
                    }
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    if name.starts_with(&format!("{stem}."))
                        && name.ends_with(&format!(".{ext}"))
                        && let Ok(meta) = entry.metadata()
                        && let Ok(modified) = meta.modified()
                        && let Ok(age) = now.duration_since(modified)
                        && age > max_age
                    {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }
    }

    fn count_existing_audit_lines(audit_path: &Path) -> i64 {
        let Ok(file) = File::open(audit_path) else {
            return 0;
        };
        BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .count() as i64
    }
}
