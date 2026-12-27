use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::models::{HostConfig, TunnelConfig};

/// Declarative TOML configuration format for import/export and IaC deployments.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DeclarativeConfig {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub hosts: Vec<HostConfig>,
    #[serde(default)]
    pub tunnels: Vec<TunnelConfig>,
}

fn default_schema_version() -> u32 {
    1
}

impl DeclarativeConfig {
    /// Parse and validate a declarative TOML string.
    pub fn from_toml_str(input: &str) -> CoreResult<Self> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate a declarative TOML file from disk.
    pub fn from_toml_file<P: AsRef<Path>>(path: P) -> CoreResult<Self> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    /// Render this configuration as pretty TOML.
    pub fn to_toml_string(&self) -> CoreResult<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Write this configuration to disk as pretty TOML.
    pub fn to_toml_file<P: AsRef<Path>>(&self, path: P) -> CoreResult<()> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let body = self.to_toml_string()?;
        std::fs::write(path, body)?;
        Ok(())
    }

    /// Validate uniqueness, referential integrity, and ProxyJump acyclicity.
    pub fn validate(&self) -> CoreResult<()> {
        let mut host_ids = HashSet::new();
        for host in &self.hosts {
            host.validate()?;
            if !host_ids.insert(host.id.as_str()) {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate host id '{}'",
                    host.id
                )));
            }
        }

        // Validate ProxyJump references and check for cycles.
        for host in &self.hosts {
            let mut visited = HashSet::new();
            visited.insert(host.id.as_str());
            let mut current = host.proxy_jump.as_deref();
            while let Some(jump_id) = current {
                if !host_ids.contains(jump_id) {
                    return Err(CoreError::InvalidConfig(format!(
                        "host '{}' references unknown proxy_jump '{}'",
                        host.id, jump_id
                    )));
                }
                if !visited.insert(jump_id) {
                    return Err(CoreError::ProxyJumpCycle(format!(
                        "cycle involving host '{}' and '{}'",
                        host.id, jump_id
                    )));
                }
                current = self
                    .hosts
                    .iter()
                    .find(|h| h.id == jump_id)
                    .and_then(|h| h.proxy_jump.as_deref());
            }
        }

        let mut tunnel_ids = HashSet::new();
        for tunnel in &self.tunnels {
            tunnel.validate()?;
            if !tunnel_ids.insert(tunnel.id.as_str()) {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate tunnel id '{}'",
                    tunnel.id
                )));
            }
            if !host_ids.contains(tunnel.host_id.as_str()) {
                return Err(CoreError::InvalidConfig(format!(
                    "tunnel '{}' references unknown host '{}'",
                    tunnel.id, tunnel.host_id
                )));
            }
        }

        Ok(())
    }
}
