use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{anyhow, Result};
use hickory_proto::op::{
    header::MessageType, op_code::OpCode, response_code::ResponseCode, Message,
};
use hickory_proto::rr::{
    dns_class::DNSClass, rdata, record_data::RData, record_type::RecordType, resource::Record,
};
use tokio::sync::RwLock;
use tracing::debug;

pub const DEFAULT_FAKE_DNS_IPV6_RANGE: &str = "fd65:6173:7974::/64";
pub const DEFAULT_FAKE_DNS_IPV4_RANGE: &str = "198.19.0.0/16";
const IPV4_FAKE_IP_POOL_CAPACITY: u32 = 1000;
const RESERVED_IPV4_ADDRESSES: u32 = 4;
const IPV6_FAKE_IP_POOL_CAPACITY: u128 = 1000;
const RESERVED_IPV6_ADDRESSES: u128 = 4;

pub enum FakeDnsMode {
    Include,
    Exclude,
}

pub struct FakeDns(RwLock<FakeDnsImpl>);

impl FakeDns {
    pub fn new(mode: FakeDnsMode, filters: Vec<String>) -> Self {
        Self(RwLock::new(FakeDnsImpl::new(mode, filters, false)))
    }

    pub fn new_with_ipv6_range(
        mode: FakeDnsMode,
        filters: Vec<String>,
        ipv6: bool,
        ipv6_range: &str,
    ) -> Result<Self> {
        Self::new_with_ranges(mode, filters, DEFAULT_FAKE_DNS_IPV4_RANGE, ipv6, ipv6_range)
    }

    pub fn new_with_ranges(
        mode: FakeDnsMode,
        filters: Vec<String>,
        ipv4_range: &str,
        ipv6: bool,
        ipv6_range: &str,
    ) -> Result<Self> {
        Ok(Self(RwLock::new(FakeDnsImpl::new_with_ranges(
            mode, filters, ipv4_range, ipv6, ipv6_range,
        )?)))
    }

    pub async fn query_domain(&self, ip: &IpAddr) -> Option<String> {
        self.0.read().await.query_domain(ip)
    }

    pub async fn query_fake_ip(&self, domain: &str) -> Option<IpAddr> {
        self.query_fake_ip_for_family(domain, false).await
    }

    pub async fn query_fake_ip_for_family(&self, domain: &str, ipv6: bool) -> Option<IpAddr> {
        self.0.read().await.query_fake_ip(domain, ipv6)
    }

    pub async fn generate_fake_response(&self, request: &[u8]) -> Result<Vec<u8>> {
        self.0.write().await.generate_fake_response(request)
    }

    pub async fn is_fake_ip(&self, ip: &IpAddr) -> bool {
        self.0.read().await.is_fake_ip(ip)
    }
}

struct FakeDnsImpl {
    ip_to_domain: HashMap<u32, String>,
    domain_to_ip: HashMap<String, u32>,
    ipv6_to_domain: HashMap<u128, String>,
    domain_to_ipv6: HashMap<String, u128>,
    cursor: u32,
    min_cursor: u32,
    max_cursor: u32,
    ipv6_cursor: u128,
    min_ipv6_cursor: u128,
    max_ipv6_cursor: u128,
    ipv6: bool,
    ttl: u32,
    filters: Vec<String>,
    mode: FakeDnsMode,
}

impl FakeDnsImpl {
    pub(self) fn new(mode: FakeDnsMode, filters: Vec<String>, ipv6: bool) -> Self {
        Self::new_with_ipv6_range(mode, filters, ipv6, DEFAULT_FAKE_DNS_IPV6_RANGE)
            .expect("the built-in IPv6 FakeDNS range is valid")
    }

    pub(self) fn new_with_ipv6_range(
        mode: FakeDnsMode,
        filters: Vec<String>,
        ipv6: bool,
        ipv6_range: &str,
    ) -> Result<Self> {
        Self::new_with_ranges(mode, filters, DEFAULT_FAKE_DNS_IPV4_RANGE, ipv6, ipv6_range)
    }

    pub(self) fn new_with_ranges(
        mode: FakeDnsMode,
        filters: Vec<String>,
        ipv4_range: &str,
        ipv6: bool,
        ipv6_range: &str,
    ) -> Result<Self> {
        let (min_cursor, max_cursor) = ipv4_pool_bounds(ipv4_range)?;
        // Parity reference: Mihomo dns/middleware.go::withFakeIP and
        // dns/enhancer.go::NewEnhancer keep independent IPv4 and IPv6 pools;
        // config/config.go::parseIPV6 removes pool6 when global IPv6 is off.
        // Mihomo config/config.go::parseDNS uses a 1000-entry memory store and
        // component/fakeip/pool.go::New masks the prefix and reserves its first
        // addresses. Keep the advertised CIDR independent from bounded storage.
        let (min_ipv6_cursor, max_ipv6_cursor) = ipv6_pool_bounds(ipv6_range)?;
        Ok(Self {
            ip_to_domain: HashMap::new(),
            domain_to_ip: HashMap::new(),
            ipv6_to_domain: HashMap::new(),
            domain_to_ipv6: HashMap::new(),
            cursor: min_cursor,
            min_cursor,
            max_cursor,
            ipv6_cursor: min_ipv6_cursor,
            min_ipv6_cursor,
            max_ipv6_cursor,
            ipv6,
            ttl: 1,
            filters,
            mode,
        })
    }

    pub(self) fn query_domain(&self, ip: &IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(ip) => self.ip_to_domain.get(&Self::ip_to_u32(ip)).cloned(),
            IpAddr::V6(ip) if self.ipv6 => self.ipv6_to_domain.get(&u128::from(*ip)).cloned(),
            IpAddr::V6(_) => None,
        }
    }

    pub(self) fn query_fake_ip(&self, domain: &str, ipv6: bool) -> Option<IpAddr> {
        if ipv6 {
            if !self.ipv6 {
                return None;
            }
            self.domain_to_ipv6
                .get(domain)
                .map(|value| IpAddr::V6(Ipv6Addr::from(*value)))
        } else {
            self.domain_to_ip
                .get(domain)
                .map(|value| IpAddr::V4(Self::u32_to_ip(*value)))
        }
    }

    pub(self) fn generate_fake_response(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let req = Message::from_vec(request)?;

        if req.queries().is_empty() {
            return Err(anyhow!("no queries in this DNS request"));
        }

        let query = &req.queries()[0];
        if query.query_class() != DNSClass::IN {
            return Err(anyhow!("unsupported query class {}", query.query_class()));
        }

        let t = query.query_type();
        if t != RecordType::A && t != RecordType::AAAA && t != RecordType::HTTPS {
            return Err(anyhow!(
                "unsupported query record type {:?}",
                query.query_type()
            ));
        }

        let raw_name = query.name();

        // TODO check if a valid domain
        let domain = if raw_name.is_fqdn() {
            let fqdn = raw_name.to_ascii();
            fqdn[..fqdn.len() - 1].to_string()
        } else {
            raw_name.to_ascii()
        };

        if !self.accept(&domain) {
            return Err(anyhow!("domain {} not accepted", domain));
        }

        let mut resp = Message::new();

        // sets the response according to request
        // https://github.com/miekg/dns/blob/f515aa579d28efa1af67d9a62cc57f2dfe59da76/defaults.go#L15
        resp.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code());

        if resp.op_code() == OpCode::Query {
            resp.set_recursion_desired(req.recursion_desired())
                .set_checking_disabled(req.checking_disabled());
        }
        resp.set_response_code(ResponseCode::NoError);
        if !req.queries().is_empty() {
            resp.add_query(query.clone());
        }

        match query.query_type() {
            RecordType::A => {
                let ip = match self.query_fake_ip(&domain, false) {
                    Some(IpAddr::V4(ip)) => ip,
                    Some(IpAddr::V6(_)) => return Err(anyhow!("unexpected IPv6 fake IP")),
                    None => self.allocate_ip(&domain)?,
                };
                debug!("use {} for {}", &ip, &domain);
                let mut ans = Record::new();
                ans.set_name(raw_name.clone())
                    .set_rr_type(RecordType::A)
                    .set_ttl(self.ttl)
                    .set_dns_class(DNSClass::IN)
                    .set_data(Some(RData::A(rdata::A(ip))));
                resp.add_answer(ans);
            }
            RecordType::AAAA if self.ipv6 => {
                let ip = match self.query_fake_ip(&domain, true) {
                    Some(IpAddr::V6(ip)) => ip,
                    Some(IpAddr::V4(_)) => return Err(anyhow!("unexpected IPv4 fake IP")),
                    None => self.allocate_ipv6(&domain),
                };
                debug!("use {} for {}", &ip, &domain);
                let mut ans = Record::new();
                ans.set_name(raw_name.clone())
                    .set_rr_type(RecordType::AAAA)
                    .set_ttl(self.ttl)
                    .set_dns_class(DNSClass::IN)
                    .set_data(Some(RData::AAAA(rdata::AAAA(ip))));
                resp.add_answer(ans);
            }
            RecordType::AAAA | RecordType::HTTPS => {}
            _ => unreachable!("record type was validated above"),
        }

        Ok(resp.to_vec()?)
    }

    pub(self) fn is_fake_ip(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                let ip = Self::ip_to_u32(ip);
                ip >= self.min_cursor && ip <= self.max_cursor
            }
            IpAddr::V6(ip) if self.ipv6 => {
                let ip = u128::from(*ip);
                ip >= self.min_ipv6_cursor && ip <= self.max_ipv6_cursor
            }
            IpAddr::V6(_) => false,
        }
    }

    fn allocate_ip(&mut self, domain: &str) -> Result<Ipv4Addr> {
        if let Some(prev_domain) = self.ip_to_domain.insert(self.cursor, domain.to_owned()) {
            // Remove the entry in the reverse map to make sure we won't have
            // multiple domains point to a same IP.
            self.domain_to_ip.remove(&prev_domain);
        }
        self.domain_to_ip.insert(domain.to_owned(), self.cursor);
        let ip = Self::u32_to_ip(self.cursor);
        self.prepare_next_cursor()?;
        Ok(ip)
    }

    fn allocate_ipv6(&mut self, domain: &str) -> Ipv6Addr {
        if let Some(previous_domain) = self
            .ipv6_to_domain
            .insert(self.ipv6_cursor, domain.to_owned())
        {
            self.domain_to_ipv6.remove(&previous_domain);
        }
        self.domain_to_ipv6
            .insert(domain.to_owned(), self.ipv6_cursor);
        let ip = Ipv6Addr::from(self.ipv6_cursor);
        self.ipv6_cursor = if self.ipv6_cursor >= self.max_ipv6_cursor {
            self.min_ipv6_cursor
        } else {
            self.ipv6_cursor + 1
        };
        ip
    }

    fn prepare_next_cursor(&mut self) -> Result<()> {
        self.cursor = if self.cursor >= self.max_cursor {
            self.min_cursor
        } else {
            self.cursor + 1
        };
        Ok(())
    }

    fn accept(&self, domain: &str) -> bool {
        match self.mode {
            FakeDnsMode::Exclude => {
                for d in &self.filters {
                    if domain.contains(d) || d == "*" {
                        return false;
                    }
                }
                true
            }
            FakeDnsMode::Include => {
                for d in &self.filters {
                    if domain.contains(d) || d == "*" {
                        return true;
                    }
                }
                false
            }
        }
    }

    fn u32_to_ip(ip: u32) -> Ipv4Addr {
        Ipv4Addr::from(ip)
    }

    fn ip_to_u32(ip: &Ipv4Addr) -> u32 {
        u32::from_be_bytes(ip.octets())
    }
}

fn ipv4_pool_bounds(range: &str) -> Result<(u32, u32)> {
    let (address, prefix) = range
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid IPv4 FakeDNS range {range}: expected CIDR"))?;
    let address = address
        .parse::<Ipv4Addr>()
        .map_err(|_| anyhow!("invalid IPv4 FakeDNS range {range}: address is not IPv4"))?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| anyhow!("invalid IPv4 FakeDNS range {range}: invalid prefix length"))?;
    if prefix > 22 {
        return Err(anyhow!(
            "invalid IPv4 FakeDNS range {range}: /22 or larger address space is required"
        ));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(address) & mask;
    let first = network + RESERVED_IPV4_ADDRESSES;
    let last = first + IPV4_FAKE_IP_POOL_CAPACITY - 1;
    Ok((first, last))
}

fn ipv6_pool_bounds(range: &str) -> Result<(u128, u128)> {
    let (address, prefix) = range
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid IPv6 FakeDNS range {range}: expected CIDR"))?;
    let address = address
        .parse::<Ipv6Addr>()
        .map_err(|_| anyhow!("invalid IPv6 FakeDNS range {range}: address is not IPv6"))?;
    let prefix = prefix
        .parse::<u8>()
        .map_err(|_| anyhow!("invalid IPv6 FakeDNS range {range}: invalid prefix length"))?;
    if prefix > 118 {
        return Err(anyhow!(
            "invalid IPv6 FakeDNS range {range}: /118 or larger address space is required"
        ));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    let network = u128::from(address) & mask;
    let first = network + RESERVED_IPV6_ADDRESSES;
    let last = first + IPV6_FAKE_IP_POOL_CAPACITY - 1;
    Ok((first, last))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{op::Query, rr::Name};
    use std::net::Ipv4Addr;

    #[test]
    fn test_u32_to_ip() {
        let ip1 = Ipv4Addr::new(127, 0, 0, 1);
        let ip2 = FakeDnsImpl::u32_to_ip(2130706433u32);
        assert_eq!(ip1, ip2);
    }

    #[test]
    fn test_ip_to_u32() {
        let ip = Ipv4Addr::new(127, 0, 0, 1);
        let ip1 = FakeDnsImpl::ip_to_u32(&ip);
        let ip2 = 2130706433u32;
        assert_eq!(ip1, ip2);
    }

    #[test]
    fn ipv6_fake_dns_is_opt_in_and_reversible() {
        let mut disabled = FakeDnsImpl::new(FakeDnsMode::Include, vec!["*".to_owned()], false);
        let mut enabled = FakeDnsImpl::new(FakeDnsMode::Include, vec!["*".to_owned()], true);
        let mut request = Message::new();
        request.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::AAAA,
        ));
        let request = request.to_vec().unwrap();

        let disabled_response =
            Message::from_vec(&disabled.generate_fake_response(&request).unwrap()).unwrap();
        assert!(disabled_response.answers().is_empty());

        let enabled_response =
            Message::from_vec(&enabled.generate_fake_response(&request).unwrap()).unwrap();
        let fake_ip = match enabled_response.answers()[0].data() {
            Some(RData::AAAA(address)) => IpAddr::V6(address.0),
            answer => panic!("unexpected AAAA answer: {answer:?}"),
        };
        assert!(fake_ip.is_ipv6());
        assert!(enabled.is_fake_ip(&fake_ip));
        assert_eq!(
            enabled.query_domain(&fake_ip).as_deref(),
            Some("example.com")
        );
        assert_eq!(enabled.query_fake_ip("example.com", true), Some(fake_ip));
    }

    #[test]
    fn ipv6_fake_dns_range_is_configurable_and_bounded() {
        let mut fake_dns = FakeDnsImpl::new_with_ipv6_range(
            FakeDnsMode::Include,
            vec!["*".to_owned()],
            true,
            "fd12:3456:789a::1/112",
        )
        .unwrap();
        let first = fake_dns.allocate_ipv6("first.example");
        for index in 1..IPV6_FAKE_IP_POOL_CAPACITY {
            fake_dns.allocate_ipv6(&format!("domain-{index}.example"));
        }
        assert_eq!(fake_dns.ipv6_to_domain.len(), 1000);
        assert_eq!(fake_dns.domain_to_ipv6.len(), 1000);
        assert_eq!(first, "fd12:3456:789a::4".parse::<Ipv6Addr>().unwrap());

        let recycled = fake_dns.allocate_ipv6("recycled.example");
        assert_eq!(recycled, first);
        assert_eq!(fake_dns.ipv6_to_domain.len(), 1000);
        assert_eq!(fake_dns.domain_to_ipv6.len(), 1000);
        assert!(!fake_dns.domain_to_ipv6.contains_key("first.example"));
        assert_eq!(
            fake_dns.query_domain(&IpAddr::V6(recycled)).as_deref(),
            Some("recycled.example")
        );
    }

    #[test]
    fn ipv4_fake_dns_range_is_configurable_and_bounded() {
        let mut fake_dns = FakeDnsImpl::new_with_ranges(
            FakeDnsMode::Include,
            vec!["*".to_owned()],
            "198.19.64.1/22",
            false,
            DEFAULT_FAKE_DNS_IPV6_RANGE,
        )
        .unwrap();
        let first = fake_dns.allocate_ip("first.example").unwrap();
        for index in 1..IPV4_FAKE_IP_POOL_CAPACITY {
            fake_dns
                .allocate_ip(&format!("domain-{index}.example"))
                .unwrap();
        }
        assert_eq!(fake_dns.ip_to_domain.len(), 1000);
        assert_eq!(fake_dns.domain_to_ip.len(), 1000);
        assert_eq!(first, Ipv4Addr::new(198, 19, 64, 4));

        let recycled = fake_dns.allocate_ip("recycled.example").unwrap();
        assert_eq!(recycled, first);
        assert_eq!(fake_dns.ip_to_domain.len(), 1000);
        assert_eq!(fake_dns.domain_to_ip.len(), 1000);
        assert!(!fake_dns.domain_to_ip.contains_key("first.example"));
        assert_eq!(
            fake_dns.query_domain(&IpAddr::V4(recycled)).as_deref(),
            Some("recycled.example")
        );
    }
}
