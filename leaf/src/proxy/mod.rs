#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::TryFutureExt;
use futures::future::select_ok;
use futures::stream::Stream;
use socket2::{Domain, SockRef, Socket, Type};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::{debug, trace};

#[cfg(unix)]
use std::os::unix::io::AsFd;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::{AsRawSocket, AsSocket};
#[cfg(target_os = "android")]
use {
    std::os::unix::io::{AsRawFd, RawFd},
    tokio::io::AsyncWriteExt,
    tokio::net::UnixStream,
};

use crate::{
    app::SyncDnsClient,
    common::resolver::Resolver,
    option,
    session::{DatagramSource, Network, Session, SocksAddr},
};

pub mod datagram;
pub mod inbound;
pub mod outbound;

#[cfg(any(feature = "inbound-amux", feature = "outbound-amux"))]
pub mod amux;
#[cfg(any(feature = "inbound-chain", feature = "outbound-chain"))]
pub mod chain;
#[cfg(feature = "outbound-direct")]
pub mod direct;
#[cfg(feature = "outbound-drop")]
pub mod drop;
#[cfg(feature = "outbound-failover")]
pub mod failover;
#[cfg(feature = "inbound-hc")]
pub mod hc;
#[cfg(feature = "inbound-http")]
pub mod http;
#[cfg(feature = "outbound-mptp")]
pub mod mptp;
#[cfg(all(feature = "inbound-nf", windows))]
pub mod nf;
#[cfg(feature = "outbound-obfs")]
pub mod obfs;
#[cfg(any(feature = "inbound-quic", feature = "outbound-quic"))]
pub mod quic;
#[cfg(feature = "outbound-reality")]
pub mod reality;
#[cfg(feature = "outbound-redirect")]
pub mod redirect;
#[cfg(feature = "outbound-select")]
pub mod select;
#[cfg(any(feature = "inbound-shadowsocks", feature = "outbound-shadowsocks"))]
pub mod shadowsocks;
#[cfg(any(feature = "inbound-socks", feature = "outbound-socks"))]
pub mod socks;
#[cfg(feature = "outbound-static")]
pub mod r#static;
#[cfg(feature = "outbound-tls")]
pub mod tls;
#[cfg(any(feature = "inbound-trojan", feature = "outbound-trojan"))]
pub mod trojan;
#[cfg(feature = "outbound-tryall")]
pub mod tryall;
#[cfg(feature = "inbound-tun")]
pub mod tun;
#[cfg(feature = "outbound-vless")]
pub mod vless;
#[cfg(feature = "outbound-vmess")]
pub mod vmess;
#[cfg(any(feature = "inbound-ws", feature = "outbound-ws"))]
pub mod ws;

pub use datagram::*;

#[derive(Error, Debug)]
pub enum ProxyError {
    #[error(transparent)]
    DatagramWarn(anyhow::Error),
    #[error(transparent)]
    DatagramFatal(anyhow::Error),
}

pub type ProxyResult<T> = std::result::Result<T, ProxyError>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DatagramTransportType {
    Reliable,
    Unreliable,
    Unknown,
}

pub trait Tag {
    fn tag(&self) -> &String;
}

#[derive(Debug)]
pub enum OutboundBind {
    Ip(SocketAddr),
    Interface(String),
}

#[cfg(target_os = "android")]
async fn protect_socket(fd: RawFd) -> io::Result<()> {
    if crate::mobile::callback::android::is_protect_socket_callback_set() {
        let start = std::time::Instant::now();
        crate::mobile::callback::android::protect_socket(fd).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("failed to protect outbound socket {}: {:?}", fd, e),
            )
        })?;
        trace!(
            "protected socket {} in {} µs",
            fd,
            start.elapsed().as_micros()
        );
        return Ok(());
    }
    if let Some(addr) = &*option::SOCKET_PROTECT_SERVER {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_i32(fd as i32).await?;
        if stream.read_i32().await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("failed to protect outbound socket {}", fd),
            ));
        }
        return Ok(());
    }
    if !option::SOCKET_PROTECT_PATH.is_empty() {
        let mut stream = UnixStream::connect(&*option::SOCKET_PROTECT_PATH).await?;
        stream.write_i32(fd as i32).await?;
        if stream.read_i32().await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("failed to protect outbound socket {}", fd),
            ));
        }
        return Ok(());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
trait BindSocket: AsFd {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()>;
}

#[cfg(windows)]
trait BindSocket: AsSocket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()>;
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
trait BindSocket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()>;
}

impl BindSocket for TcpSocket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()> {
        self.bind(bind_addr.to_owned())
    }
}

impl BindSocket for socket2::Socket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()> {
        self.bind(&bind_addr.to_owned().into())
    }
}

pub struct TcpListener {
    inner: tokio::net::TcpListener,
}

impl TcpListener {
    pub async fn bind(addr: &SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: tokio::net::TcpListener::bind(addr).await?,
        })
    }

    pub fn io(&self) -> &tokio::net::TcpListener {
        &self.inner
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, addr) = self.inner.accept().await?;
        apply_socket_opts(&stream)?;
        SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
        Ok((stream, addr))
    }
}

async fn bind_socket<T: BindSocket>(socket: &T, indicator: &SocketAddr) -> io::Result<()> {
    match indicator.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => {
            socket.bind(&SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0).into())?;
            debug!("socket bind loopback v4");
            return Ok(());
        }
        IpAddr::V6(v6) if v6.is_loopback() => {
            socket.bind(&SocketAddrV6::new("::1".parse().unwrap(), 0, 0, 0).into())?;
            debug!("socket bind loopback v6");
            return Ok(());
        }
        _ => {}
    }
    if option::OUTBOUND_BINDS.is_empty() {
        return Ok(());
    }
    let mut last_err = None;
    for bind in option::OUTBOUND_BINDS.iter() {
        match bind {
            OutboundBind::Interface(iface) => {
                #[cfg(windows)]
                {
                    let indices = windows_interface_indices()?
                        .iter()
                        .find(|indices| {
                            indices.friendly_name.eq_ignore_ascii_case(iface)
                                || indices.adapter_name.eq_ignore_ascii_case(iface)
                        })
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::NotFound,
                                format!("outbound interface {iface:?} was not found"),
                            )
                        })?;
                    bind_windows_interface(socket, indicator, indices)?;
                    debug!("socket bind {}", iface);
                    return Ok(());
                }
                #[cfg(target_os = "macos")]
                unsafe {
                    let ifa = CString::new(iface.as_bytes()).unwrap();
                    let ifidx: libc::c_uint = libc::if_nametoindex(ifa.as_ptr());
                    if ifidx == 0 {
                        last_err = Some(io::Error::last_os_error());
                        continue;
                    }

                    let ret = match indicator {
                        SocketAddr::V4(..) => libc::setsockopt(
                            socket.as_fd().as_raw_fd(),
                            libc::IPPROTO_IP,
                            libc::IP_BOUND_IF,
                            &ifidx as *const _ as *const libc::c_void,
                            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                        ),
                        SocketAddr::V6(..) => libc::setsockopt(
                            socket.as_fd().as_raw_fd(),
                            libc::IPPROTO_IPV6,
                            libc::IPV6_BOUND_IF,
                            &ifidx as *const _ as *const libc::c_void,
                            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                        ),
                    };
                    if ret == -1 {
                        last_err = Some(io::Error::last_os_error());
                        continue;
                    }
                    debug!("socket bind {}", iface);
                    return Ok(());
                }
                #[cfg(target_os = "linux")]
                unsafe {
                    let ifa = CString::new(iface.as_bytes()).unwrap();
                    let ret = libc::setsockopt(
                        socket.as_fd().as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        ifa.as_ptr() as *const libc::c_void,
                        ifa.as_bytes().len() as libc::socklen_t,
                    );
                    if ret == -1 {
                        last_err = Some(io::Error::last_os_error());
                        continue;
                    }
                    debug!("socket bind {}", iface);
                    return Ok(());
                }
                #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
                {
                    let _ = iface;
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        "binding to interface is not supported on this platform",
                    ));
                }
            }
            OutboundBind::Ip(addr) => {
                if (addr.is_ipv4() && indicator.is_ipv4())
                    || (addr.is_ipv6() && indicator.is_ipv6())
                {
                    if let Err(e) = socket.bind(addr) {
                        last_err = Some(e);
                        continue;
                    }
                    debug!("socket bind {}", addr);
                    return Ok(());
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not bind to any address or interface",
        )
    }))
}

#[cfg(windows)]
struct WindowsInterfaceIndices {
    friendly_name: String,
    adapter_name: String,
    index: u32,
}

#[cfg(windows)]
fn windows_interface_indices() -> io::Result<&'static [WindowsInterfaceIndices]> {
    static INDICES: std::sync::OnceLock<Result<Vec<WindowsInterfaceIndices>, String>> =
        std::sync::OnceLock::new();
    match INDICES.get_or_init(|| {
        ipconfig::get_adapters()
            .map_err(|error| error.to_string())
            .and_then(|adapters| {
                adapters
                    .iter()
                    .map(|adapter| {
                        Ok(WindowsInterfaceIndices {
                            friendly_name: adapter.friendly_name().to_owned(),
                            adapter_name: adapter.adapter_name().to_owned(),
                            index: windows_interface_index(adapter.friendly_name())
                                .map_err(|error| error.to_string())?,
                        })
                    })
                    .collect()
            })
    }) {
        Ok(indices) => Ok(indices),
        Err(error) => Err(io::Error::other(error.clone())),
    }
}

#[cfg(windows)]
fn windows_interface_index(alias: &str) -> io::Result<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
    };

    let alias = alias
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut row = unsafe { std::mem::zeroed::<MIB_IF_ROW2>() };
    let result = unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let result = unsafe { GetIfEntry2(&mut row) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if row.InterfaceIndex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "outbound interface has no interface index",
        ));
    }
    Ok(row.InterfaceIndex)
}

#[cfg(windows)]
fn bind_windows_interface<T: AsSocket>(
    socket: &T,
    indicator: &SocketAddr,
    indices: &WindowsInterfaceIndices,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_IP, IPPROTO_IPV6, SOCKET, SOCKET_ERROR, setsockopt,
    };

    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    let (level, option, index) = if indicator.is_ipv4() {
        // Windows expects IP_UNICAST_IF's interface index in network byte order.
        (IPPROTO_IP, IP_UNICAST_IF, indices.index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, indices.index)
    };
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "outbound interface has no index for the requested address family",
        ));
    }
    let result = unsafe {
        setsockopt(
            socket.as_socket().as_raw_socket() as SOCKET,
            level,
            option,
            (&index as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn socket_binding_uses_one_interface_index_with_family_byte_order() {
        let indices = WindowsInterfaceIndices {
            friendly_name: "test".to_owned(),
            adapter_name: "test".to_owned(),
            index: 0x0102_0304,
        };
        assert_eq!(indices.index.to_be(), u32::from_ne_bytes([1, 2, 3, 4]));
        assert_eq!(indices.index, 0x0102_0304);
    }
}

// New UDP socket.
pub async fn new_udp_socket(indicator: &SocketAddr) -> io::Result<UdpSocket> {
    let socket = match indicator {
        SocketAddr::V4(..) => Socket::new(Domain::IPV4, Type::DGRAM, None)?,
        SocketAddr::V6(..) => Socket::new(Domain::IPV6, Type::DGRAM, None)?,
    };

    socket.set_nonblocking(true)?;

    bind_socket(&socket, indicator).await?;

    if option::OUTBOUND_BINDS.is_empty() && indicator.ip().is_unspecified() {
        BindSocket::bind(&socket, indicator)?;
    }

    #[cfg(target_os = "android")]
    protect_socket(socket.as_raw_fd()).await?;

    UdpSocket::from_std(socket.into())
}

fn apply_socket_opts_internal(s: SockRef) -> io::Result<()> {
    s.set_keepalive(true)?;
    s.set_nodelay(true)
}

#[cfg(unix)]
fn apply_socket_opts<S: AsFd>(socket: &S) -> io::Result<()> {
    let sock_ref = SockRef::from(socket);
    apply_socket_opts_internal(sock_ref)
}
#[cfg(windows)]
fn apply_socket_opts<S: AsSocket>(socket: &S) -> io::Result<()> {
    let sock_ref = SockRef::from(socket);
    apply_socket_opts_internal(sock_ref)
}

// TCP dial order.
#[derive(PartialEq)]
pub enum DialOrder {
    // Leave the order of IPs untouched.
    Ordered,
    // Randomize the IPs.
    Random,
    // Randomize the IPs except the first one. We have a little optimization in
    // the DNS client that moves the previously connected IP to the head, we want
    // that IP always tried first.
    PartialRandom,
}

// A single TCP dial.
async fn tcp_dial_task(dial_addr: SocketAddr) -> io::Result<DialResult> {
    let socket = match dial_addr {
        SocketAddr::V4(..) => TcpSocket::new_v4()?,
        SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };

    bind_socket(&socket, &dial_addr).await?;

    #[cfg(target_os = "android")]
    protect_socket(socket.as_raw_fd()).await?;

    debug!("tcp dialing {}", &dial_addr);
    let start = tokio::time::Instant::now();
    let stream = timeout(
        Duration::from_secs(*option::OUTBOUND_DIAL_TIMEOUT),
        socket.connect(dial_addr),
    )
    .await??;
    let elapsed = tokio::time::Instant::now().duration_since(start);

    apply_socket_opts(&stream)?;

    debug!(
        "tcp {} <-> {} connected in {}ms",
        stream.local_addr()?,
        &dial_addr,
        elapsed.as_millis()
    );
    Ok(DialResult {
        stream: Box::new(stream),
        addr: dial_addr,
    })
}

pub async fn connect_stream_outbound(
    sess: &Session,
    dns_client: SyncDnsClient,
    handler: &AnyOutboundHandler,
) -> io::Result<Option<AnyStream>> {
    match handler.stream()?.connect_addr() {
        OutboundConnect::Proxy(Network::Tcp, addr, port) => {
            trace!("connect stream proxy outbound addr={} port={}", &addr, port);
            Ok(Some(new_tcp_stream(dns_client, &addr, &port).await?))
        }
        OutboundConnect::Direct => {
            let dest = &sess.destination;
            trace!("connect stream direct dst={}", &dest);
            Ok(Some(
                new_direct_tcp_stream(dns_client, &dest.host(), &dest.port()).await?,
            ))
        }
        _ => {
            trace!("connect stream None");
            Ok(None)
        }
    }
}

pub async fn connect_datagram_outbound(
    sess: &Session,
    dns_client: SyncDnsClient,
    handler: &AnyOutboundHandler,
) -> io::Result<Option<AnyOutboundTransport>> {
    match handler.datagram()?.connect_addr() {
        OutboundConnect::Proxy(network, addr, port) => match network {
            Network::Udp => {
                let resolved_ip = match addr.parse::<IpAddr>() {
                    Ok(ip) => ip,
                    Err(_) => dns_client
                        .read()
                        .await
                        .proxy_server_lookup(&addr)
                        .map_err(|e| {
                            io::Error::other(format!("resolve proxy server {} failed: {}", addr, e))
                        })
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(|| io::Error::other("proxy server has no address"))?,
                };
                let bind_ip = if resolved_ip.is_loopback() {
                    resolved_ip
                } else if resolved_ip.is_ipv4() {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                };
                let socket = new_udp_socket(&SocketAddr::new(bind_ip, 0)).await?;
                Ok(Some(OutboundTransport::Datagram(Box::new(
                    DomainResolveOutboundDatagram::new(socket, dns_client.clone()),
                ))))
            }
            Network::Tcp => {
                let stream = new_tcp_stream(dns_client.clone(), &addr, &port).await?;
                Ok(Some(OutboundTransport::Stream(stream)))
            }
        },
        OutboundConnect::Direct => match &sess.destination {
            SocksAddr::Domain(domain, port) => {
                let socket = new_udp_socket(&crate::option::UNSPECIFIED_BIND_ADDR).await?;
                Ok(Some(OutboundTransport::Datagram(Box::new(
                    DomainAssociatedOutboundDatagram::new(
                        socket,
                        sess.source,
                        SocksAddr::Domain(domain.to_owned(), *port),
                        dns_client.clone(),
                    ),
                ))))
            }
            SocksAddr::Ip(addr) => {
                let socket = new_udp_socket(addr).await?;
                Ok(Some(OutboundTransport::Datagram(Box::new(
                    StdOutboundDatagram::new(socket),
                ))))
            }
        },
        _ => Ok(None),
    }
}

struct DialResult {
    stream: AnyStream,
    addr: SocketAddr,
}

// Dials a TCP stream.
pub async fn new_tcp_stream(
    dns_client: SyncDnsClient,
    address: &String,
    port: &u16,
) -> io::Result<AnyStream> {
    new_tcp_stream_with_role(dns_client, address, port, true).await
}

async fn new_direct_tcp_stream(
    dns_client: SyncDnsClient,
    address: &String,
    port: &u16,
) -> io::Result<AnyStream> {
    new_tcp_stream_with_role(dns_client, address, port, false).await
}

async fn new_tcp_stream_with_role(
    dns_client: SyncDnsClient,
    address: &String,
    port: &u16,
    proxy_server: bool,
) -> io::Result<AnyStream> {
    let resolver = if proxy_server {
        Resolver::new(dns_client.clone(), address, port).await
    } else {
        Resolver::new_direct(dns_client.clone(), address, port).await
    };
    let mut resolver =
        resolver.map_err(|e| io::Error::other(format!("resolve address failed: {}", e)))?;

    let mut last_err = None;

    let mut done = false;

    while !done {
        let mut tasks = Vec::new();
        let dial_concurrency = if proxy_server {
            (*option::OUTBOUND_DIAL_CONCURRENCY).max(2)
        } else {
            *option::OUTBOUND_DIAL_CONCURRENCY
        };
        for attempt_index in 0..dial_concurrency {
            let dial_addr = match resolver.next() {
                Some(a) => a,
                None => {
                    done = true; // run out
                    break; // break and execute tasks if there're any
                }
            };
            let t = async move {
                if proxy_server && attempt_index > 0 {
                    // Give the configured/default preferred family a small head
                    // start, then race the alternate family instead of waiting for
                    // the full connect timeout. This is scoped to proxy endpoints.
                    tokio::time::sleep(Duration::from_millis(
                        (*option::DNS_DUALSTACK_DELAY_MS).saturating_mul(attempt_index as u64),
                    ))
                    .await;
                }
                tcp_dial_task(dial_addr).await
            };
            tasks.push(Box::pin(t));
        }
        if !tasks.is_empty() {
            match select_ok(tasks.into_iter()).await {
                Ok(v) => {
                    dns_client
                        .read()
                        .await
                        .optimize_cache(address.to_owned(), v.0.addr.ip())
                        .await;
                    return Ok(v.0.stream);
                }
                Err(e) => {
                    last_err = Some(io::Error::other(format!(
                        "all attempts failed, last error: {}",
                        e
                    )));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}

/// An interface with the ability to dial TCP connections.
#[async_trait]
pub trait TcpConnector: Send + Sync + Unpin {
    /// Dials a TCP connection.
    async fn new_tcp_stream(
        &self,
        dns_client: SyncDnsClient,
        address: &String,
        port: &u16,
    ) -> io::Result<AnyStream> {
        new_tcp_stream(dns_client, address, port).await
    }
}

/// An interface with the ability to create UDP sockets.
#[async_trait]
pub trait UdpConnector: Send + Sync + Unpin {
    /// Creates a UDP socket.
    async fn new_udp_socket(&self, indicator: &SocketAddr) -> io::Result<UdpSocket> {
        new_udp_socket(indicator).await
    }
}

/// A reliable transport for both inbound and outbound handlers.
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

impl<S> ProxyStream for S where S: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

pub type AnyStream = Box<dyn ProxyStream>;

pub trait BaseHandler: Tag + Send + Sync + Unpin {}

/// An outbound handler for both UDP and TCP outgoing connections.
pub trait OutboundHandler: BaseHandler {
    fn stream(&self) -> io::Result<&AnyOutboundStreamHandler>;
    fn datagram(&self) -> io::Result<&AnyOutboundDatagramHandler>;
    fn is_direct(&self) -> bool {
        false
    }
}

pub type AnyOutboundHandler = Arc<dyn OutboundHandler>;

#[derive(Debug, Clone)]
pub enum OutboundConnect {
    Proxy(Network, String, u16),
    Direct,
    Next,
    Unknown,
}

/// An outbound handler for outgoing TCP conections.
#[async_trait]
pub trait OutboundStreamHandler: Send + Sync + Unpin {
    /// Returns the address which the underlying transport should
    /// communicate with.
    fn connect_addr(&self) -> OutboundConnect;

    /// Handles a session with the given stream. On success, returns a
    /// stream wraps the incoming stream.
    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        lhs: Option<&mut AnyStream>,
        stream: Option<AnyStream>,
    ) -> io::Result<AnyStream>;
}

pub type AnyOutboundStreamHandler = Arc<dyn OutboundStreamHandler>;

/// An unreliable transport for outbound handlers.
pub trait OutboundDatagram: Send + Unpin {
    /// Splits the datagram.
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn OutboundDatagramRecvHalf>,
        Box<dyn OutboundDatagramSendHalf>,
    );
}

pub type AnyOutboundDatagram = Box<dyn OutboundDatagram>;

/// The receive half.
#[async_trait]
pub trait OutboundDatagramRecvHalf: Sync + Send + Unpin {
    /// Receives a message on the socket. On success, returns the number of
    /// bytes read and the origin of the message.
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocksAddr)>;
}

/// The send half.
#[async_trait]
pub trait OutboundDatagramSendHalf: Sync + Send + Unpin {
    /// Sends a message on the socket to `dst_addr`. On success, returns the
    /// number of bytes sent.
    async fn send_to(&mut self, buf: &[u8], dst_addr: &SocksAddr) -> io::Result<usize>;

    /// Close the soccket gracefully.
    async fn close(&mut self) -> io::Result<()>;
}

/// An outbound handler for outgoing UDP connections.
#[async_trait]
pub trait OutboundDatagramHandler: Send + Sync + Unpin {
    /// Returns the address which the underlying transport should
    /// communicate with.
    fn connect_addr(&self) -> OutboundConnect;

    /// Returns the transport type of this handler.
    fn transport_type(&self) -> DatagramTransportType;

    /// Handles a session with the transport. On success, returns an outbound
    /// datagram wraps the incoming transport.
    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        transport: Option<AnyOutboundTransport>,
    ) -> io::Result<AnyOutboundDatagram>;
}

pub type AnyOutboundDatagramHandler = Arc<dyn OutboundDatagramHandler>;

/// An outbound transport represents either a reliable or unreliable transport.
pub enum OutboundTransport<S, D> {
    /// The reliable transport.
    Stream(S),
    /// The unreliable transport.
    Datagram(D),
}

pub type AnyOutboundTransport = OutboundTransport<AnyStream, AnyOutboundDatagram>;

pub trait InboundHandler: BaseHandler {
    fn stream(&self) -> io::Result<&AnyInboundStreamHandler>;
    fn datagram(&self) -> io::Result<&AnyInboundDatagramHandler>;
}

pub type AnyInboundHandler = Arc<dyn InboundHandler>;

/// An inbound handler for incoming TCP connections.
#[async_trait]
pub trait InboundStreamHandler: Send + Sync + Unpin {
    async fn handle<'a>(
        &'a self,
        sess: Session,
        stream: AnyStream,
    ) -> std::io::Result<AnyInboundTransport>;
}

pub type AnyInboundStreamHandler = Arc<dyn InboundStreamHandler>;

/// An inbound handler for incoming UDP connections.
#[async_trait]
pub trait InboundDatagramHandler: Send + Sync + Unpin {
    async fn handle<'a>(&'a self, socket: AnyInboundDatagram) -> io::Result<AnyInboundTransport>;
}

pub type AnyInboundDatagramHandler = Arc<dyn InboundDatagramHandler>;

/// An unreliable transport for inbound handlers.
pub trait InboundDatagram: Send + Sync + Unpin {
    /// Splits the datagram.
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn InboundDatagramRecvHalf>,
        Box<dyn InboundDatagramSendHalf>,
    );

    /// Turns the datagram into a [`std::net::UdpSocket`].
    fn into_std(self: Box<Self>) -> io::Result<std::net::UdpSocket>;
}

pub type AnyInboundDatagram = Box<dyn InboundDatagram>;

/// The receive half.
#[async_trait]
pub trait InboundDatagramRecvHalf: Sync + Send + Unpin {
    /// Receives a single datagram message on the socket. On success, returns
    /// the number of bytes read, the source where this message
    /// originated and the destination this message shall be sent to.
    async fn recv_from(
        &mut self,
        buf: &mut [u8],
    ) -> ProxyResult<(usize, DatagramSource, SocksAddr)>;
}

/// The send half.
#[async_trait]
pub trait InboundDatagramSendHalf: Sync + Send + Unpin {
    /// Sends a datagram message on the socket to `dst_addr`, the `src_addr`
    /// specifies the origin of the message. On success, returns the number
    /// of bytes sent.
    async fn send_to(
        &mut self,
        buf: &[u8],
        src_addr: &SocksAddr,
        dst_addr: &SocketAddr,
    ) -> io::Result<usize>;

    /// Close the socket gracefully.
    async fn close(&mut self) -> io::Result<()>;
}

pub enum BaseInboundTransport<S, D> {
    /// The reliable transport.
    Stream(S, Session),
    /// The unreliable transport.
    Datagram(D, Option<Session>),
    /// None.
    Empty,
}

pub type AnyBaseInboundTransport = BaseInboundTransport<AnyStream, AnyInboundDatagram>;

pub type IncomingTransport<S, D> =
    Box<dyn Stream<Item = BaseInboundTransport<S, D>> + Send + Unpin>;

pub type AnyIncomingTransport = IncomingTransport<AnyStream, AnyInboundDatagram>;

/// An inbound transport represents either a reliable or unreliable transport.
pub enum InboundTransport<S, D> {
    /// The reliable transport.
    Stream(S, Session),
    /// The unreliable transport.
    Datagram(D, Option<Session>),
    /// Incoming transports can be either reliable or unreliable.
    Incoming(IncomingTransport<S, D>),
    /// None.
    Empty,
}

pub type AnyInboundTransport = InboundTransport<AnyStream, AnyInboundDatagram>;

/// Peeks data from the local side of a stream.
pub async fn peek_tcp_one_off(lhs: Option<&mut AnyStream>) -> Vec<u8> {
    if let Some(lhs) = lhs {
        let mut read_buf = Vec::with_capacity(2 * 1024);
        match timeout(Duration::from_millis(10), lhs.read_buf(&mut read_buf)).await {
            Ok(Ok(_)) => return read_buf,
            _ => return Vec::new(),
        }
    }
    Vec::new()
}
