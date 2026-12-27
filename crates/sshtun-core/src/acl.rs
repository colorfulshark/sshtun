use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;

use crate::error::{CoreError, CoreResult};

/// Target destination parsed from a SOCKS5 `CONNECT` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socks5Target {
    Ip(IpAddr, u16),
    Domain(String, u16),
}

impl Socks5Target {
    pub fn host_string(&self) -> String {
        match self {
            Socks5Target::Ip(ip, _) => ip.to_string(),
            Socks5Target::Domain(domain, _) => domain.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Socks5Target::Ip(_, port) | Socks5Target::Domain(_, port) => *port,
        }
    }
}

impl std::fmt::Display for Socks5Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Socks5Target::Ip(IpAddr::V6(v6), port) => write!(f, "[{v6}]:{port}"),
            Socks5Target::Ip(IpAddr::V4(v4), port) => write!(f, "{v4}:{port}"),
            Socks5Target::Domain(d, port) => write!(f, "{d}:{port}"),
        }
    }
}

/// Outbound CIDR allowlist ACL enforced on the local side for `-R` (Remote Dynamic SOCKS5).
/// Fail-closed by default: when `allow_nets` is empty, connections are denied unless `allow_all` is true.
#[derive(Debug, Clone)]
pub struct CidrAcl {
    allow_nets: Vec<IpNet>,
    allow_all: bool,
}

impl CidrAcl {
    pub fn from_config(cidrs: &[String], allow_all: bool) -> CoreResult<Self> {
        let mut allow_nets = Vec::with_capacity(cidrs.len());
        for cidr in cidrs {
            let net = cidr.parse::<IpNet>().map_err(|e| CoreError::InvalidCidr {
                cidr: cidr.clone(),
                reason: e.to_string(),
            })?;
            allow_nets.push(net);
        }
        Ok(Self {
            allow_nets,
            allow_all,
        })
    }

    /// Check whether an IP address (including IPv4-mapped IPv6 addresses) is permitted by this ACL.
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.allow_nets.is_empty() {
            return self.allow_all;
        }
        let canonical = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            IpAddr::V4(v4) => IpAddr::V4(v4),
        };
        self.allow_nets
            .iter()
            .any(|net| net.contains(&ip) || net.contains(&canonical))
    }

    /// Resolve a `Socks5Target` locally (for domains) and return ONLY the `SocketAddr`s
    /// permitted by the CIDR allowlist. Prevents DNS-rebinding bypasses by returning concrete IPs.
    pub async fn resolve_and_authorize(&self, target: &Socks5Target) -> CoreResult<Vec<SocketAddr>> {
        match target {
            Socks5Target::Ip(ip, port) => {
                if self.is_ip_allowed(*ip) {
                    Ok(vec![SocketAddr::new(*ip, *port)])
                } else {
                    Err(CoreError::AclDenied {
                        target: target.to_string(),
                        reason: format!("IP {ip} is not permitted by local CIDR allowlist"),
                    })
                }
            }
            Socks5Target::Domain(domain, port) => {
                // Fast fail-closed check when ACL rejects everything.
                if self.allow_nets.is_empty() && !self.allow_all {
                    return Err(CoreError::AclDenied {
                        target: target.to_string(),
                        reason: "local CIDR allowlist is empty and allow_all is false".into(),
                    });
                }

                let resolved: Vec<SocketAddr> = tokio::net::lookup_host((domain.as_str(), *port))
                    .await
                    .map_err(|e| {
                        CoreError::Io(std::io::Error::new(
                            e.kind(),
                            format!("DNS lookup failed for {domain}:{port}: {e}"),
                        ))
                    })?
                    .collect();

                if resolved.is_empty() {
                    return Err(CoreError::Io(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        format!("DNS lookup returned no addresses for {domain}"),
                    )));
                }

                let allowed: Vec<SocketAddr> = resolved
                    .into_iter()
                    .filter(|addr| self.is_ip_allowed(addr.ip()))
                    .collect();

                if allowed.is_empty() {
                    Err(CoreError::AclDenied {
                        target: target.to_string(),
                        reason: format!(
                            "none of the resolved IP addresses for '{domain}' matched the local CIDR allowlist"
                        ),
                    })
                } else {
                    Ok(allowed)
                }
            }
        }
    }
}
