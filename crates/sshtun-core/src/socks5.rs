use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};

use crate::acl::Socks5Target;
use crate::error::{CoreError, CoreResult};
use crate::models::Socks5Auth;
use crate::tunnel::{TunnelMetrics, pump_bidirectional};

const SOCKS_VERSION_5: u8 = 0x05;
const AUTH_METHOD_NO_AUTH: u8 = 0x00;
const AUTH_METHOD_USERPASS: u8 = 0x02;
const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;
const USERPASS_SUBNEG_VERSION: u8 = 0x01;

const CMD_CONNECT: u8 = 0x01;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// RFC 1928 SOCKS5 reply codes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Socks5ReplyCode {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    ConnectionNotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

pub type Socks5ConnectFuture<'a, O> =
    Pin<Box<dyn Future<Output = CoreResult<(O, SocketAddr)>> + Send + 'a>>;

/// Abstract outbound dialer used by the SOCKS5 engine:
/// - In `-D` (LocalDynamic), connects by opening an SSH `direct-tcpip` channel (remote DNS).
/// - In `-R` (RemoteDynamic), checks the local CIDR ACL and connects via local outbound TCP.
pub trait Socks5Connector: Send + Sync {
    type Outbound: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn connect(&self, target: Socks5Target) -> Socks5ConnectFuture<'_, Self::Outbound>;
}

/// Execute the RFC 1928 / RFC 1929 SOCKS5 server handshake on `client_stream`, connect to the
/// requested destination via `connector`, and pump bidirectional traffic with byte accounting.
pub async fn serve_socks5_connection<S, C>(
    mut client_stream: S,
    auth: Option<&Socks5Auth>,
    connector: &C,
    metrics: Arc<TunnelMetrics>,
) -> CoreResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Socks5Connector,
{
    let _conn_guard = metrics.track_connection();

    // 1. Greeting: [VER, NMETHODS, METHODS...]
    let mut header = [0u8; 2];
    client_stream.read_exact(&mut header).await?;
    if header[0] != SOCKS_VERSION_5 {
        return Err(CoreError::Socks5(format!(
            "unsupported SOCKS version: {}",
            header[0]
        )));
    }
    let nmethods = usize::from(header[1]);
    if nmethods == 0 {
        return Err(CoreError::Socks5("client offered 0 auth methods".into()));
    }
    let mut methods = vec![0u8; nmethods];
    client_stream.read_exact(&mut methods).await?;

    // 2. Method selection & optional RFC 1929 username/password subnegotiation
    match auth {
        Some(expected) => {
            if !methods.contains(&AUTH_METHOD_USERPASS) {
                client_stream
                    .write_all(&[SOCKS_VERSION_5, AUTH_METHOD_NO_ACCEPTABLE])
                    .await?;
                client_stream.flush().await?;
                return Err(CoreError::Socks5(
                    "SOCKS5 client does not support username/password auth".into(),
                ));
            }
            client_stream
                .write_all(&[SOCKS_VERSION_5, AUTH_METHOD_USERPASS])
                .await?;
            client_stream.flush().await?;

            // RFC 1929: [VER=0x01, ULEN, UNAME, PLEN, PASSWD]
            let mut auth_hdr = [0u8; 2];
            client_stream.read_exact(&mut auth_hdr).await?;
            if auth_hdr[0] != USERPASS_SUBNEG_VERSION {
                client_stream
                    .write_all(&[USERPASS_SUBNEG_VERSION, 0x01])
                    .await?;
                client_stream.flush().await?;
                return Err(CoreError::Socks5(format!(
                    "unsupported RFC 1929 subnegotiation version: {}",
                    auth_hdr[0]
                )));
            }
            let ulen = usize::from(auth_hdr[1]);
            let mut uname_buf = vec![0u8; ulen];
            client_stream.read_exact(&mut uname_buf).await?;

            let plen = usize::from(client_stream.read_u8().await?);
            let mut passwd_buf = vec![0u8; plen];
            client_stream.read_exact(&mut passwd_buf).await?;

            let ok = uname_buf == expected.username.as_bytes()
                && passwd_buf == expected.password.as_bytes();
            if !ok {
                client_stream
                    .write_all(&[USERPASS_SUBNEG_VERSION, 0x01])
                    .await?;
                client_stream.flush().await?;
                return Err(CoreError::Socks5("SOCKS5 authentication failed".into()));
            }
            client_stream
                .write_all(&[USERPASS_SUBNEG_VERSION, 0x00])
                .await?;
            client_stream.flush().await?;
        }
        None => {
            if !methods.contains(&AUTH_METHOD_NO_AUTH) {
                client_stream
                    .write_all(&[SOCKS_VERSION_5, AUTH_METHOD_NO_ACCEPTABLE])
                    .await?;
                client_stream.flush().await?;
                return Err(CoreError::Socks5(
                    "SOCKS5 client does not support NO_AUTH".into(),
                ));
            }
            client_stream
                .write_all(&[SOCKS_VERSION_5, AUTH_METHOD_NO_AUTH])
                .await?;
            client_stream.flush().await?;
        }
    }

    // 3. Request: [VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT]
    let mut req_hdr = [0u8; 4];
    client_stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != SOCKS_VERSION_5 {
        return Err(CoreError::Socks5(format!(
            "invalid SOCKS5 request version: {}",
            req_hdr[0]
        )));
    }
    if req_hdr[1] != CMD_CONNECT {
        send_socks5_reply(
            &mut client_stream,
            Socks5ReplyCode::CommandNotSupported,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        )
        .await?;
        return Err(CoreError::Socks5(format!(
            "unsupported SOCKS5 command: 0x{:02x}",
            req_hdr[1]
        )));
    }

    let target = match req_hdr[3] {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            client_stream.read_exact(&mut ip).await?;
            let port = client_stream.read_u16().await?;
            Socks5Target::Ip(IpAddr::V4(Ipv4Addr::from(ip)), port)
        }
        ATYP_DOMAIN => {
            let len = usize::from(client_stream.read_u8().await?);
            if len == 0 {
                send_socks5_reply(
                    &mut client_stream,
                    Socks5ReplyCode::GeneralFailure,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                )
                .await?;
                return Err(CoreError::Socks5("empty SOCKS5 domain target".into()));
            }
            let mut domain_bytes = vec![0u8; len];
            client_stream.read_exact(&mut domain_bytes).await?;
            let domain = String::from_utf8(domain_bytes)
                .map_err(|_| CoreError::Socks5("invalid UTF-8 domain in SOCKS5 request".into()))?;
            let port = client_stream.read_u16().await?;
            Socks5Target::Domain(domain, port)
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            client_stream.read_exact(&mut ip).await?;
            let port = client_stream.read_u16().await?;
            Socks5Target::Ip(IpAddr::V6(Ipv6Addr::from(ip)), port)
        }
        other => {
            send_socks5_reply(
                &mut client_stream,
                Socks5ReplyCode::AddressTypeNotSupported,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await?;
            return Err(CoreError::Socks5(format!(
                "unsupported SOCKS5 address type: 0x{other:02x}"
            )));
        }
    };

    debug!(%target, "SOCKS5 CONNECT request received");

    // 4. Dial target via connector
    match connector.connect(target.clone()).await {
        Ok((outbound, bound_addr)) => {
            send_socks5_reply(&mut client_stream, Socks5ReplyCode::Succeeded, bound_addr).await?;
            pump_bidirectional(client_stream, outbound, metrics).await?;
            Ok(())
        }
        Err(err) => {
            let code = map_error_to_reply_code(&err);
            warn!(%target, ?code, error = %err, "SOCKS5 CONNECT failed");
            let _ = send_socks5_reply(
                &mut client_stream,
                code,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
            .await;
            Err(err)
        }
    }
}

fn map_error_to_reply_code(err: &CoreError) -> Socks5ReplyCode {
    match err {
        CoreError::AclDenied { .. } => Socks5ReplyCode::ConnectionNotAllowed,
        CoreError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::ConnectionRefused => Socks5ReplyCode::ConnectionRefused,
            std::io::ErrorKind::NetworkUnreachable => Socks5ReplyCode::NetworkUnreachable,
            std::io::ErrorKind::HostUnreachable => Socks5ReplyCode::HostUnreachable,
            std::io::ErrorKind::TimedOut => Socks5ReplyCode::TtlExpired,
            std::io::ErrorKind::PermissionDenied => Socks5ReplyCode::ConnectionNotAllowed,
            _ => Socks5ReplyCode::GeneralFailure,
        },
        _ => Socks5ReplyCode::GeneralFailure,
    }
}

async fn send_socks5_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: Socks5ReplyCode,
    bound: SocketAddr,
) -> CoreResult<()> {
    let mut buf = Vec::with_capacity(22);
    buf.push(SOCKS_VERSION_5);
    buf.push(code as u8);
    buf.push(0x00); // RSV
    match bound {
        SocketAddr::V4(v4) => {
            buf.push(ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}
