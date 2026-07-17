use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use leaf::app::fake_dns::{FakeDns, FakeDnsMode, DEFAULT_FAKE_DNS_IPV6_RANGE};

fn query(name: &str, record_type: RecordType) -> Vec<u8> {
    let mut request = Message::new();
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
    request.to_vec().unwrap()
}

#[tokio::test]
async fn ipv4_range_is_masked_bounded_and_reversible() {
    let fake_dns = FakeDns::new_with_ranges(
        FakeDnsMode::Include,
        vec!["*".to_owned()],
        "198.19.64.1/22",
        false,
        DEFAULT_FAKE_DNS_IPV6_RANGE,
    )
    .unwrap();

    let mut first = None;
    for index in 0..=1000 {
        let domain = format!("domain-{index}.example.");
        let response = fake_dns
            .generate_fake_response(&query(&domain, RecordType::A))
            .await
            .unwrap();
        let response = Message::from_vec(&response).unwrap();
        let address = match response.answers()[0].data() {
            Some(RData::A(address)) => address.0,
            answer => panic!("unexpected A answer: {answer:?}"),
        };
        if index == 0 {
            first = Some(address);
        } else if index == 1000 {
            assert_eq!(Some(address), first);
        }
    }

    assert_eq!(first, Some(Ipv4Addr::new(198, 19, 64, 4)));
    assert_eq!(fake_dns.query_fake_ip("domain-0.example").await, None);
    assert_eq!(
        fake_dns
            .query_domain(&IpAddr::V4(first.unwrap()))
            .await
            .as_deref(),
        Some("domain-1000.example")
    );
}

#[tokio::test]
async fn ipv6_range_obeys_opt_in_and_is_reversible() {
    let disabled = FakeDns::new_with_ranges(
        FakeDnsMode::Include,
        vec!["*".to_owned()],
        "198.19.0.0/16",
        false,
        "fd12:3456:789a::1/112",
    )
    .unwrap();
    let disabled_response = disabled
        .generate_fake_response(&query("disabled.example.", RecordType::AAAA))
        .await
        .unwrap();
    assert!(Message::from_vec(&disabled_response)
        .unwrap()
        .answers()
        .is_empty());

    let enabled = FakeDns::new_with_ranges(
        FakeDnsMode::Include,
        vec!["*".to_owned()],
        "198.19.0.0/16",
        true,
        "fd12:3456:789a::1/112",
    )
    .unwrap();
    let response = enabled
        .generate_fake_response(&query("enabled.example.", RecordType::AAAA))
        .await
        .unwrap();
    let response = Message::from_vec(&response).unwrap();
    let address = match response.answers()[0].data() {
        Some(RData::AAAA(address)) => address.0,
        answer => panic!("unexpected AAAA answer: {answer:?}"),
    };
    assert_eq!(address, "fd12:3456:789a::4".parse::<Ipv6Addr>().unwrap());
    assert_eq!(
        enabled
            .query_fake_ip_for_family("enabled.example", true)
            .await,
        Some(IpAddr::V6(address))
    );
    assert_eq!(
        enabled.query_domain(&IpAddr::V6(address)).await.as_deref(),
        Some("enabled.example")
    );
}

#[test]
fn ranges_reject_the_wrong_family_and_small_pools() {
    for (ipv4, ipv6) in [
        ("fd12::/64", "fd12::/64"),
        ("198.19.0.0/24", "fd12::/64"),
        ("198.19.0.0/16", "198.19.0.0/16"),
        ("198.19.0.0/16", "fd12::/120"),
    ] {
        assert!(FakeDns::new_with_ranges(
            FakeDnsMode::Include,
            vec!["*".to_owned()],
            ipv4,
            true,
            ipv6,
        )
        .is_err());
    }
}
