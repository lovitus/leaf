use leaf::{
    ExternalPacketEndpoint, PacketBatch, MAX_PACKET_BATCH_BYTES, MAX_PACKET_BATCH_PACKETS,
    PACKET_BATCH_CHANNEL_CAPACITY,
};

#[test]
fn public_packet_batch_contract_is_bounded_and_ordered() {
    let packets = vec![vec![1, 2], vec![3], vec![4, 5, 6]];
    let batch = PacketBatch::try_new(packets.clone()).unwrap();
    assert_eq!(batch.payload_bytes(), 6);
    assert_eq!(batch.into_packets(), packets);

    assert!(PacketBatch::try_new(vec![vec![1]; MAX_PACKET_BATCH_PACKETS + 1]).is_err());
    assert!(PacketBatch::try_new(vec![vec![0; MAX_PACKET_BATCH_BYTES + 1]]).is_err());
}

#[tokio::test]
async fn external_endpoint_preserves_bounded_channel_ownership() {
    let (ingress_tx, ingress_rx) = tokio::sync::mpsc::channel(PACKET_BATCH_CHANNEL_CAPACITY);
    let (egress_tx, mut egress_rx) = tokio::sync::mpsc::channel(PACKET_BATCH_CHANNEL_CAPACITY);
    let endpoint = ExternalPacketEndpoint::new(ingress_rx, egress_tx);
    let (mut ingress_rx, egress_tx) = endpoint.into_parts();

    ingress_tx
        .send(PacketBatch::try_new(vec![vec![1], vec![2, 3]]).unwrap())
        .await
        .unwrap();
    assert_eq!(
        ingress_rx.recv().await.unwrap().into_packets(),
        vec![vec![1], vec![2, 3]]
    );

    egress_tx
        .send(PacketBatch::try_new(vec![vec![4, 5]]).unwrap())
        .await
        .unwrap();
    assert_eq!(
        egress_rx.recv().await.unwrap().into_packets(),
        vec![vec![4, 5]]
    );
}

#[test]
fn external_endpoint_without_tun_inbound_is_rejected() {
    let (_ingress_tx, ingress_rx) = tokio::sync::mpsc::channel(PACKET_BATCH_CHANNEL_CAPACITY);
    let (egress_tx, _egress_rx) = tokio::sync::mpsc::channel(PACKET_BATCH_CHANNEL_CAPACITY);
    let endpoint = ExternalPacketEndpoint::new(ingress_rx, egress_tx);
    let config = r#"
[General]
loglevel = error
dns-server = 1.1.1.1

[Proxy]
Direct = direct
"#;
    let result = leaf::start_with_external_packet_endpoint(
        9_001,
        leaf::StartOptions {
            config: leaf::Config::Str(config.to_owned()),
            runtime_opt: leaf::RuntimeOption::SingleThread,
        },
        endpoint,
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("external packet endpoint requires a TUN inbound"));
}

#[test]
fn external_tun_endpoint_does_not_require_os_tun_addresses() {
    let (_ingress_tx, ingress_rx) = tokio::sync::mpsc::channel(PACKET_BATCH_CHANNEL_CAPACITY);
    let (egress_tx, _egress_rx) = tokio::sync::mpsc::channel(PACKET_BATCH_CHANNEL_CAPACITY);
    let endpoint = ExternalPacketEndpoint::new(ingress_rx, egress_tx);
    let config = r#"
{
  "log": { "level": "error" },
  "dns": { "servers": ["1.1.1.1"] },
  "inbounds": [{
    "tag": "tun",
    "protocol": "tun",
    "settings": {
      "fd": -1,
      "fakeDnsInclude": ["*"],
      "fakeDnsRange": "198.19.0.0/16",
      "tun2socks": "smoltcp"
    }
  }],
  "outbounds": [{ "tag": "DIRECT", "protocol": "direct" }]
}
"#;
    let runtime_id = 9_002;
    let runner = std::thread::spawn(move || {
        leaf::start_with_external_packet_endpoint(
            runtime_id,
            leaf::StartOptions {
                config: leaf::Config::Str(config.to_owned()),
                runtime_opt: leaf::RuntimeOption::SingleThread,
            },
            endpoint,
        )
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !leaf::is_running(runtime_id) {
        assert!(
            !runner.is_finished(),
            "external TUN runtime exited during initialization"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "external TUN runtime did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    assert!(leaf::shutdown(runtime_id));
    assert!(runner.join().unwrap().is_ok());
}
