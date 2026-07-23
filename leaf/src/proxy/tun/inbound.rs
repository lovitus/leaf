use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{anyhow, Result};
use futures::{sink::SinkExt, stream::StreamExt, FutureExt};
use protobuf::Message;
use tokio::sync::mpsc::channel as tokio_channel;
use tokio::sync::mpsc::{Receiver as TokioReceiver, Sender as TokioSender};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::{
    app::dispatcher::Dispatcher,
    app::fake_dns::{FakeDns, FakeDnsMode},
    app::nat_manager::NatManager,
    app::nat_manager::UdpPacket,
    config::{Inbound, TunInboundSettings},
    option,
    session::{DatagramSource, Network, Session, SocksAddr},
    Runner,
};

#[cfg(all(
    feature = "netstack-smoltcp",
    target_os = "linux",
    not(target_env = "ohos")
))]
use super::linux_tun_offload::LinuxTunOffload;
#[cfg(feature = "netstack-lwip")]
use super::netstack_lwip as lwip;
#[cfg(feature = "netstack-smoltcp")]
use super::netstack_smoltcp as smoltcp;

#[cfg(feature = "netstack-smoltcp")]
enum SmoltcpTun {
    Generic(tun::AsyncDevice),
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    LinuxOffload(LinuxTunOffload),
}

#[cfg(feature = "netstack-lwip")]
async fn handle_inbound_stream_lwip(
    stream: Pin<Box<lwip::TcpStream>>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    inbound_tag: String,
    dispatcher: Arc<Dispatcher>,
    fakedns: Option<Arc<FakeDns>>,
) {
    let mut sess = Session {
        network: Network::Tcp,
        source: local_addr,
        local_addr: remote_addr,
        destination: SocksAddr::Ip(remote_addr),
        inbound_tag,
        ..Default::default()
    };
    // Whether to override the destination according to Fake DNS.
    if let Some(fakedns) = fakedns {
        if fakedns.is_fake_ip(&remote_addr.ip()).await {
            if let Some(domain) = fakedns.query_domain(&remote_addr.ip()).await {
                sess.destination = SocksAddr::Domain(domain, remote_addr.port());
            } else {
                // Although requests targeting fake IPs are assumed
                // never happen in real network traffic, which are
                // likely caused by poisoned DNS cache records, we
                // still have a chance to sniff the request domain
                // for TLS traffic in dispatcher.
                if remote_addr.port() != 443 && remote_addr.port() != 80 {
                    debug!(
                        "No paired domain found for this fake IP: {}, connection is rejected.",
                        &remote_addr.ip()
                    );
                    return;
                }
            }
        }
    }
    dispatcher.dispatch_stream(sess, stream).await;
}

#[cfg(feature = "netstack-smoltcp")]
async fn handle_inbound_stream_smoltcp(
    stream: Pin<Box<smoltcp::TcpStream>>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    inbound_tag: String,
    dispatcher: Arc<Dispatcher>,
    fakedns: Option<Arc<FakeDns>>,
) {
    let mut sess = Session {
        network: Network::Tcp,
        source: local_addr,
        local_addr: remote_addr,
        destination: SocksAddr::Ip(remote_addr),
        inbound_tag,
        ..Default::default()
    };
    // Whether to override the destination according to Fake DNS.
    if let Some(fakedns) = fakedns {
        if fakedns.is_fake_ip(&remote_addr.ip()).await {
            if let Some(domain) = fakedns.query_domain(&remote_addr.ip()).await {
                sess.destination = SocksAddr::Domain(domain, remote_addr.port());
            } else {
                // Although requests targeting fake IPs are assumed
                // never happen in real network traffic, which are
                // likely caused by poisoned DNS cache records, we
                // still have a chance to sniff the request domain
                // for TLS traffic in dispatcher.
                if remote_addr.port() != 443 && remote_addr.port() != 80 {
                    debug!(
                        "No paired domain found for this fake IP: {}, connection is rejected.",
                        &remote_addr.ip()
                    );
                    return;
                }
            }
        }
    }
    dispatcher.dispatch_stream(sess, stream).await;
}

#[cfg(feature = "netstack-lwip")]
async fn handle_inbound_datagram_lwip(
    socket: Pin<Box<lwip::UdpSocket>>,
    inbound_tag: String,
    nat_manager: Arc<NatManager>,
    fakedns: Option<Arc<FakeDns>>,
) {
    // The socket to receive/send packets from/to the netstack.
    let (ls, mut lr) = socket.split();
    let ls = Arc::new(ls);

    // The channel for sending back datagrams from NAT manager to netstack.
    let (l_tx, mut l_rx): (TokioSender<UdpPacket>, TokioReceiver<UdpPacket>) =
        tokio_channel(*crate::option::UDP_DOWNLINK_CHANNEL_SIZE);

    // Receive datagrams from NAT manager and send back to netstack.
    let fakedns_cloned = fakedns.clone();
    let ls_cloned = ls.clone();
    tokio::spawn(async move {
        while let Some(pkt) = l_rx.recv().await {
            let src_addr = match pkt.src_addr {
                SocksAddr::Ip(a) => a,
                SocksAddr::Domain(domain, port) => {
                    if let Some(fakedns) = &fakedns_cloned {
                        if let Some(ip) = fakedns
                            .query_fake_ip_for_family(&domain, pkt.dst_addr.must_ip().is_ipv6())
                            .await
                        {
                            SocketAddr::new(ip, port)
                        } else {
                            warn!(
                                "Received datagram with source address {}:{} without paired fake IP found.",
                                &domain, &port
                            );
                            continue;
                        }
                    } else {
                        warn!(
                            "Received datagram with source address {}:{} but fake DNS is disabled.",
                            &domain, &port
                        );
                        continue;
                    }
                }
            };
            if let Err(e) = ls_cloned.send_to(&pkt.data[..], &src_addr, pkt.dst_addr.must_ip()) {
                warn!("A packet failed to send to the netstack: {}", e);
            }
        }
    });

    // Accept datagrams from netstack and send to NAT manager.
    loop {
        match lr.recv_from().await {
            Err(e) => {
                warn!("Failed to accept a datagram from netstack: {}", e);
            }
            Ok((data, src_addr, dst_addr)) => {
                // Fake DNS logic.
                if dst_addr.port() == 53 {
                    if let Some(fakedns) = &fakedns {
                        match fakedns.generate_fake_response(&data).await {
                            Ok(resp) => {
                                if let Err(e) = ls.send_to(resp.as_ref(), &dst_addr, &src_addr) {
                                    warn!("A packet failed to send to the netstack: {}", e);
                                }
                                continue;
                            }
                            Err(err) => {
                                debug!("generate fake ip failed: {}", err);
                            }
                        }
                    }
                }

                // Whether to override the destination according to Fake DNS.
                //
                // WARNING
                //
                // This allows datagram to have a domain name as destination,
                // but real UDP traffic are sent with IP address only. If the
                // outbound for this datagram is a direct one, the outbound
                // would resolve the domain to IP address before sending out
                // the datagram. If the outbound is a proxy one, it would
                // require a proxy server with the ability to handle datagrams
                // with domain name destination, leaf itself of course supports
                // this feature very well.
                let dst_addr = if let Some(fakedns) = &fakedns {
                    if fakedns.is_fake_ip(&dst_addr.ip()).await {
                        if let Some(domain) = fakedns.query_domain(&dst_addr.ip()).await {
                            SocksAddr::Domain(domain, dst_addr.port())
                        } else {
                            debug!(
                                "No paired domain found for this fake IP: {}, datagram is rejected.",
                                &dst_addr.ip()
                            );
                            continue;
                        }
                    } else {
                        SocksAddr::Ip(dst_addr)
                    }
                } else {
                    SocksAddr::Ip(dst_addr)
                };

                let dgram_src = DatagramSource::new(src_addr, None);
                let pkt = UdpPacket::new(data, SocksAddr::Ip(src_addr), dst_addr);
                nat_manager
                    .send(None, &dgram_src, &inbound_tag, &l_tx, pkt)
                    .await;
            }
        }
    }
}

#[cfg(feature = "netstack-smoltcp")]
async fn handle_inbound_datagram_smoltcp(
    socket: smoltcp::UdpSocket,
    inbound_tag: String,
    nat_manager: Arc<NatManager>,
    fakedns: Option<Arc<FakeDns>>,
) {
    // The socket to receive/send packets from/to the netstack.
    let (mut lr, ls) = socket.split();
    let ls = Arc::new(Mutex::new(ls));

    // The channel for sending back datagrams from NAT manager to netstack.
    let (l_tx, mut l_rx): (TokioSender<UdpPacket>, TokioReceiver<UdpPacket>) =
        tokio_channel(*crate::option::UDP_DOWNLINK_CHANNEL_SIZE);

    // Receive datagrams from NAT manager and send back to netstack.
    let fakedns_cloned = fakedns.clone();
    let ls_cloned = ls.clone();
    tokio::spawn(async move {
        while let Some(pkt) = l_rx.recv().await {
            let src_addr = match pkt.src_addr {
                SocksAddr::Ip(a) => a,
                SocksAddr::Domain(domain, port) => {
                    if let Some(fakedns) = &fakedns_cloned {
                        if let Some(ip) = fakedns
                            .query_fake_ip_for_family(&domain, pkt.dst_addr.must_ip().is_ipv6())
                            .await
                        {
                            SocketAddr::new(ip, port)
                        } else {
                            warn!(
                                "Received datagram with source address {}:{} without paired fake IP found.",
                                &domain, &port
                            );
                            continue;
                        }
                    } else {
                        warn!(
                            "Received datagram with source address {}:{} but fake DNS is disabled.",
                            &domain, &port
                        );
                        continue;
                    }
                }
            };
            if let Err(e) = ls_cloned
                .lock()
                .await
                .send((pkt.data, src_addr, *pkt.dst_addr.must_ip()))
                .await
            {
                warn!("A packet failed to send to the netstack: {}", e);
            }
        }
    });

    // Accept datagrams from netstack and send to NAT manager.
    while let Some(item) = lr.next().await {
        let (data, src_addr, dst_addr) = item;
        // Fake DNS logic.
        if dst_addr.port() == 53 {
            if let Some(fakedns) = &fakedns {
                match fakedns.generate_fake_response(&data).await {
                    Ok(resp) => {
                        if let Err(e) = ls.lock().await.send((resp, dst_addr, src_addr)).await {
                            warn!("A packet failed to send to the netstack: {}", e);
                        }
                        continue;
                    }
                    Err(err) => {
                        debug!("generate fake ip failed: {}", err);
                    }
                }
            }
        }

        // Whether to override the destination according to Fake DNS.
        //
        // WARNING
        //
        // This allows datagram to have a domain name as destination,
        // but real UDP traffic are sent with IP address only. If the
        // outbound for this datagram is a direct one, the outbound
        // would resolve the domain to IP address before sending out
        // the datagram. If the outbound is a proxy one, it would
        // require a proxy server with the ability to handle datagrams
        // with domain name destination, leaf itself of course supports
        // this feature very well.
        let dst_addr = if let Some(fakedns) = &fakedns {
            if fakedns.is_fake_ip(&dst_addr.ip()).await {
                if let Some(domain) = fakedns.query_domain(&dst_addr.ip()).await {
                    SocksAddr::Domain(domain, dst_addr.port())
                } else {
                    debug!(
                        "No paired domain found for this fake IP: {}, datagram is rejected.",
                        &dst_addr.ip()
                    );
                    continue;
                }
            } else {
                SocksAddr::Ip(dst_addr)
            }
        } else {
            SocksAddr::Ip(dst_addr)
        };

        let dgram_src = DatagramSource::new(src_addr, None);
        let pkt = UdpPacket::new(data, SocksAddr::Ip(src_addr), dst_addr);
        nat_manager
            .send(None, &dgram_src, &inbound_tag, &l_tx, pkt)
            .await;
    }
}

#[cfg(feature = "netstack-lwip")]
fn new_lwip(
    inbound: Inbound,
    dispatcher: Arc<Dispatcher>,
    nat_manager: Arc<NatManager>,
    fakedns: Option<Arc<FakeDns>>,
    tun: tun::AsyncDevice,
) -> Result<Runner> {
    let (stack, mut tcp_listener, udp_socket) = lwip::NetStack::with_buffer_size(
        *crate::option::NETSTACK_OUTPUT_CHANNEL_SIZE,
        *crate::option::NETSTACK_UDP_UPLINK_CHANNEL_SIZE,
    )?;

    Ok(Box::pin(async move {
        let inbound_tag = inbound.tag.clone();
        let framed = tun.into_framed();
        let (mut tun_sink, mut tun_stream) = framed.split();
        let (mut stack_sink, mut stack_stream) = stack.split();

        let mut futs: Vec<Runner> = Vec::new();

        // Reads packet from stack and sends to TUN.
        futs.push(Box::pin(async move {
            while let Some(pkt) = stack_stream.next().await {
                match pkt {
                    Ok(pkt) => {
                        if let Err(e) = tun_sink.send(pkt).await {
                            // TODO Return the error
                            error!("Sending packet to TUN failed: {}", e);
                            return;
                        }
                    }
                    Err(e) => {
                        error!("Net stack erorr: {}", e);
                        return;
                    }
                }
            }
        }));

        // Reads packet from TUN and sends to stack.
        futs.push(Box::pin(async move {
            while let Some(pkt) = tun_stream.next().await {
                match pkt {
                    Ok(pkt) => {
                        if let Err(e) = stack_sink.send(pkt).await {
                            error!("Sending packet to NetStack failed: {}", e);
                            return;
                        }
                    }
                    Err(e) => {
                        error!("TUN error: {}", e);
                        return;
                    }
                }
            }
        }));

        // Extracts TCP connections from stack and sends them to the dispatcher.
        let inbound_tag_cloned = inbound_tag.clone();
        let fakedns_cloned = fakedns.clone();
        futs.push(Box::pin(async move {
            while let Some((stream, local_addr, remote_addr)) = tcp_listener.next().await {
                tokio::spawn(handle_inbound_stream_lwip(
                    stream,
                    local_addr,
                    remote_addr,
                    inbound_tag_cloned.clone(),
                    dispatcher.clone(),
                    fakedns_cloned.clone(),
                ));
            }
        }));

        // Receive and send UDP packets between netstack and NAT manager. The NAT
        // manager would maintain UDP sessions and send them to the dispatcher.
        futs.push(Box::pin(async move {
            handle_inbound_datagram_lwip(udp_socket, inbound_tag, nat_manager, fakedns.clone())
                .await;
        }));

        info!("start tun inbound (lwip)");
        futures::future::select_all(futs).await;
    }))
}

#[cfg(feature = "netstack-smoltcp")]
fn new_smoltcp(
    inbound: Inbound,
    dispatcher: Arc<Dispatcher>,
    nat_manager: Arc<NatManager>,
    fakedns: Option<Arc<FakeDns>>,
    tun: SmoltcpTun,
) -> Result<Runner> {
    let (stack, runner, udp_socket, tcp_listener) = smoltcp::StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .stack_buffer_size(*crate::option::NETSTACK_OUTPUT_CHANNEL_SIZE)
        .udp_buffer_size(*crate::option::NETSTACK_UDP_UPLINK_CHANNEL_SIZE)
        .tcp_buffer_size(*crate::option::NETSTACK_UDP_UPLINK_CHANNEL_SIZE)
        .build()
        .map_err(|e| anyhow!("stack build failed: {}", e))?;

    if let Some(runner) = runner {
        tokio::spawn(runner);
    }

    let mut tcp_listener = tcp_listener.ok_or_else(|| anyhow!("no tcp listener"))?;
    let udp_socket = udp_socket.ok_or_else(|| anyhow!("no udp socket"))?;

    Ok(Box::pin(async move {
        let inbound_tag = inbound.tag.clone();
        let (mut stack_sink, mut stack_stream) = stack.split();

        let mut futs: Vec<Runner> = Vec::new();

        match tun {
            SmoltcpTun::Generic(tun) => {
                let framed = tun.into_framed();
                let (mut tun_sink, mut tun_stream) = framed.split();

                // Reads packet from stack and sends to TUN.
                futs.push(Box::pin(async move {
                    while let Some(pkt) = stack_stream.next().await {
                        match pkt {
                            Ok(pkt) => {
                                if let Err(e) = tun_sink.send(pkt).await {
                                    error!("Sending packet to TUN failed: {}", e);
                                    return;
                                }
                            }
                            Err(e) => {
                                error!("Net stack erorr: {}", e);
                                return;
                            }
                        }
                    }
                }));

                // Reads packet from TUN and sends to stack.
                futs.push(Box::pin(async move {
                    while let Some(pkt) = tun_stream.next().await {
                        match pkt {
                            Ok(pkt) => {
                                if let Err(e) = stack_sink.send(pkt).await {
                                    error!("Sending packet to NetStack failed: {}", e);
                                    return;
                                }
                            }
                            Err(e) => {
                                error!("TUN error: {}", e);
                                return;
                            }
                        }
                    }
                }));
            }
            #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
            SmoltcpTun::LinuxOffload(tun) => {
                let tun_reader = tun.clone();
                futs.push(Box::pin(async move {
                    let mut batch = tun_reader.read_batch();
                    loop {
                        let count = match tun_reader.recv_multiple(&mut batch).await {
                            Ok(count) => count,
                            Err(e) => {
                                error!("TUN GSO receive failed: {}", e);
                                return;
                            }
                        };
                        for index in 0..count {
                            let size = batch.sizes[index];
                            if size == 0 || size > batch.packets[index].len() {
                                error!("TUN GSO receive returned invalid packet size: {}", size);
                                return;
                            }
                            if let Err(e) =
                                stack_sink.send(batch.packets[index][..size].to_vec()).await
                            {
                                error!("Sending packet to NetStack failed: {}", e);
                                return;
                            }
                        }
                    }
                }));

                futs.push(Box::pin(async move {
                    let mut batch = tun.write_batch();
                    loop {
                        let Some(first) = stack_stream.next().await else {
                            return;
                        };
                        let first = match first {
                            Ok(packet) => packet,
                            Err(e) => {
                                error!("Net stack erorr: {}", e);
                                return;
                            }
                        };
                        batch.push(first);

                        let mut stream_closed = false;
                        while !batch.is_full() {
                            match stack_stream.next().now_or_never() {
                                Some(Some(Ok(packet))) => batch.push(packet),
                                Some(Some(Err(e))) => {
                                    error!("Net stack erorr: {}", e);
                                    return;
                                }
                                Some(None) => {
                                    stream_closed = true;
                                    break;
                                }
                                None => break,
                            }
                        }
                        if let Err(e) = tun.send_multiple(&mut batch).await {
                            error!("Sending packet batch to TUN failed: {}", e);
                            return;
                        }
                        batch.clear();
                        if stream_closed {
                            return;
                        }
                    }
                }));
            }
        }

        // Extracts TCP connections from stack and sends them to the dispatcher.
        let inbound_tag_cloned = inbound_tag.clone();
        let fakedns_cloned = fakedns.clone();
        futs.push(Box::pin(async move {
            while let Some((stream, local_addr, remote_addr)) = tcp_listener.next().await {
                tokio::spawn(handle_inbound_stream_smoltcp(
                    Box::pin(stream),
                    local_addr,
                    remote_addr,
                    inbound_tag_cloned.clone(),
                    dispatcher.clone(),
                    fakedns_cloned.clone(),
                ));
            }
        }));

        // Receive and send UDP packets between netstack and NAT manager. The NAT
        // manager would maintain UDP sessions and send them to the dispatcher.
        futs.push(Box::pin(async move {
            handle_inbound_datagram_smoltcp(udp_socket, inbound_tag, nat_manager, fakedns.clone())
                .await;
        }));

        info!("start tun inbound (smoltcp)");
        futures::future::select_all(futs).await;
    }))
}

pub fn new(
    inbound: Inbound,
    dispatcher: Arc<Dispatcher>,
    nat_manager: Arc<NatManager>,
) -> Result<Runner> {
    tracing::debug!("Create TUN inbound");

    #[cfg(target_os = "windows")]
    {
        // Before the creation of WinTun adapter, determine the bind address
        // for traffic from leaf to escape the WinTun adapter.
        use std::net::UdpSocket;
        let s = UdpSocket::bind("0.0.0.0:0")?;
        s.connect("1.1.1.1:53")?;
        let bind_addr = s.local_addr()?.ip().to_string();
        std::env::set_var("OUTBOUND_INTERFACE", &bind_addr);
        tracing::info!("set OUTBOUND_INTERFACE={}", bind_addr);
    }

    let settings = TunInboundSettings::parse_from_bytes(&inbound.settings)?;

    let mut cfg = tun::Configuration::default();
    if settings.fd >= 0 {
        cfg.raw_fd(settings.fd);
        #[cfg(target_os = "macos")]
        if let Some(packet_information) = settings.packet_information {
            // A native Darwin utun carries a four-byte AF header, while callers
            // such as EasyTier may pass a packet-preserving AF_UNIX raw-IP
            // bridge. Preserve the tun crate's utun default unless the external
            // FD contract explicitly says otherwise.
            cfg.platform_config(|platform| {
                platform.packet_information(packet_information);
            });
        }
    } else if settings.auto {
        cfg.tun_name(&*option::DEFAULT_TUN_NAME)
            .address(&*option::DEFAULT_TUN_IPV4_ADDR)
            .destination(&*option::DEFAULT_TUN_IPV4_GW)
            .mtu(1500);

        #[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
        {
            cfg.netmask(&*option::DEFAULT_TUN_IPV4_MASK);
        }

        cfg.up();
    } else {
        cfg.tun_name(settings.name.clone())
            .address(settings.address.clone())
            .destination(settings.gateway.clone())
            .mtu(settings.mtu as u16);

        #[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
        {
            cfg.netmask(settings.netmask.clone());
        }

        cfg.up();
    }

    #[cfg(all(
        feature = "netstack-smoltcp",
        target_os = "linux",
        not(target_env = "ohos")
    ))]
    let linux_offload = if settings.fd < 0 && !settings.auto && settings.tun2socks == "smoltcp" {
        match LinuxTunOffload::create(&settings) {
            Ok(tun) => Some(tun),
            Err(e) => {
                warn!(
                    "Linux TUN offload unavailable; falling back to fast-generic device: {}",
                    e
                );
                None
            }
        }
    } else {
        None
    };

    // FIXME it's a bad design to have 2 lists in config while we need only one
    let fake_dns_exclude = settings.fake_dns_exclude;
    let fake_dns_include = settings.fake_dns_include;
    let fake_dns_ipv6 = settings.fake_dns_ipv6;
    let fake_dns_range = if settings.fake_dns_range.is_empty() {
        crate::app::fake_dns::DEFAULT_FAKE_DNS_IPV4_RANGE.to_owned()
    } else {
        settings.fake_dns_range
    };
    let fake_dns_ipv6_range = if settings.fake_dns_ipv6_range.is_empty() {
        crate::app::fake_dns::DEFAULT_FAKE_DNS_IPV6_RANGE.to_owned()
    } else {
        settings.fake_dns_ipv6_range
    };
    if !fake_dns_exclude.is_empty() && !fake_dns_include.is_empty() {
        return Err(anyhow!(
            "fake DNS run in either include mode or exclude mode"
        ));
    }
    let fakedns = if !fake_dns_include.is_empty() {
        Some(Arc::new(FakeDns::new_with_ranges(
            FakeDnsMode::Include,
            fake_dns_include,
            &fake_dns_range,
            fake_dns_ipv6,
            &fake_dns_ipv6_range,
        )?))
    } else if !fake_dns_exclude.is_empty() {
        Some(Arc::new(FakeDns::new_with_ranges(
            FakeDnsMode::Exclude,
            fake_dns_exclude,
            &fake_dns_range,
            fake_dns_ipv6,
            &fake_dns_ipv6_range,
        )?))
    } else {
        None
    };

    #[cfg(target_os = "windows")]
    {
        use rand::Rng;
        use std::net::IpAddr;
        let mut rng = rand::thread_rng();
        let dns_servers: Vec<IpAddr> = settings
            .dns_servers
            .iter()
            .filter_map(|x| x.parse().ok())
            .collect();
        cfg.metric(0);
        cfg.platform_config(|x| {
            x.device_guid(rng.gen());
            if !dns_servers.is_empty() {
                x.dns_servers(&dns_servers);
            }
            if let Some(f) = &settings.wintun {
                x.wintun_file(f.clone());
            }
        });
    }

    if settings.auto {
        assert!(settings.fd == -1, "tun-auto is not compatible with tun-fd");
    }

    #[cfg(all(
        feature = "netstack-smoltcp",
        target_os = "linux",
        not(target_env = "ohos")
    ))]
    if let Some(tun) = linux_offload {
        info!("start tun inbound with fast-gso Linux device");
        return new_smoltcp(
            inbound,
            dispatcher,
            nat_manager,
            fakedns,
            SmoltcpTun::LinuxOffload(tun),
        );
    }

    let tun = tun::create_as_async(&cfg).map_err(|e| anyhow!("create tun failed: {}", e))?;

    match settings.tun2socks.as_str() {
        "smoltcp" => {
            #[cfg(feature = "netstack-smoltcp")]
            return new_smoltcp(
                inbound,
                dispatcher,
                nat_manager,
                fakedns,
                SmoltcpTun::Generic(tun),
            );
            #[cfg(not(feature = "netstack-smoltcp"))]
            return Err(anyhow!("netstack-smoltcp feature is not enabled"));
        }
        _ => {
            #[cfg(feature = "netstack-lwip")]
            return new_lwip(inbound, dispatcher, nat_manager, fakedns, tun);
            #[cfg(not(feature = "netstack-lwip"))]
            return Err(anyhow!("netstack-lwip feature is not enabled"));
        }
    }
}
