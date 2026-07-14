use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::anyhow;
use anyhow::Result;
use async_recursion::async_recursion;
use cidr::IpCidr;
use futures::TryFutureExt;
use maxminddb::geoip2::Country;
use maxminddb::Mmap;
#[cfg(feature = "rule-process-name")]
use regex::Regex;
#[cfg(feature = "regex")]
use regex::{RegexSet, RegexSetBuilder};
use tracing::{debug, warn};

use crate::app::SyncDnsClient;
use crate::config;
use crate::session::{Network, Session, SocksAddr};

pub trait Condition: Send + Sync + Unpin {
    fn apply(&self, sess: &Session) -> bool;
}

struct Rule {
    target: String,
    condition: Box<dyn Condition>,
}

impl Rule {
    fn new(target: String, condition: Box<dyn Condition>) -> Self {
        Rule { target, condition }
    }
}

impl Condition for Rule {
    fn apply(&self, sess: &Session) -> bool {
        self.condition.apply(sess)
    }
}

struct MmdbMatcher {
    reader: Arc<maxminddb::Reader<Mmap>>,
    country_code: String,
}

impl MmdbMatcher {
    fn new(reader: Arc<maxminddb::Reader<Mmap>>, country_code: String) -> Self {
        MmdbMatcher {
            reader,
            country_code,
        }
    }
}

impl Condition for MmdbMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if !destination.is_domain() {
            if let Some(ip) = destination.ip() {
                if let Ok(country) = self.reader.lookup::<Country>(ip) {
                    if let Some(country) = country.country {
                        if let Some(iso_code) = country.iso_code {
                            if iso_code.to_lowercase() == self.country_code.to_lowercase() {
                                debug!("[{}] matches geoip code [{}]", ip, &self.country_code);
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }
}

struct IpCidrMatcher {
    ipv4_ranges: Vec<(u32, u32)>,
    ipv6_ranges: Vec<(u128, u128)>,
}

impl IpCidrMatcher {
    fn new(ips: &mut [String]) -> Self {
        let mut ipv4_ranges = Vec::new();
        let mut ipv6_ranges = Vec::new();
        for ip in ips.iter_mut() {
            let ip = std::mem::take(ip);
            match ip.parse::<IpCidr>() {
                Ok(cidr) => match (cidr.first_address(), cidr.last_address()) {
                    (IpAddr::V4(first), IpAddr::V4(last)) => {
                        ipv4_ranges.push((u32::from(first), u32::from(last)));
                    }
                    (IpAddr::V6(first), IpAddr::V6(last)) => {
                        ipv6_ranges.push((u128::from(first), u128::from(last)));
                    }
                    _ => unreachable!("CIDR address families must match"),
                },
                Err(err) => {
                    debug!("parsing cidr {} failed: {}", ip, err);
                }
            }
            drop(ip);
        }
        merge_overlapping_ranges(&mut ipv4_ranges);
        merge_overlapping_ranges(&mut ipv6_ranges);
        IpCidrMatcher {
            ipv4_ranges,
            ipv6_ranges,
        }
    }
}

fn merge_overlapping_ranges<T: Copy + Ord>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable_by_key(|range| range.0);
    let mut merged = Vec::with_capacity(ranges.len());
    for (start, end) in ranges.drain(..) {
        if let Some((_, previous_end)) = merged.last_mut() {
            if start <= *previous_end {
                *previous_end = (*previous_end).max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    *ranges = merged;
}

fn range_contains<T: Copy + Ord>(ranges: &[(T, T)], value: T) -> bool {
    let index = ranges.partition_point(|(start, _)| *start <= value);
    index > 0 && value <= ranges[index - 1].1
}

impl Condition for IpCidrMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        if !destination.is_domain() {
            let matched = match destination.ip() {
                Some(IpAddr::V4(ip)) => range_contains(&self.ipv4_ranges, u32::from(ip)),
                Some(IpAddr::V6(ip)) => range_contains(&self.ipv6_ranges, u128::from(ip)),
                None => false,
            };
            if matched {
                debug!("[{}] matches ip-cidr set", destination);
                return true;
            }
        }
        false
    }
}

struct InboundTagMatcher {
    values: Vec<String>,
}

impl InboundTagMatcher {
    fn new(tags: &mut [String]) -> Self {
        let mut values = Vec::new();
        for t in tags.iter_mut() {
            values.push(std::mem::take(t));
        }
        Self { values }
    }
}

impl Condition for InboundTagMatcher {
    fn apply(&self, sess: &Session) -> bool {
        for v in &self.values {
            if v == &sess.inbound_tag {
                debug!("[{}] matches inbound tag [{}]", &sess.inbound_tag, v);
                return true;
            }
        }
        false
    }
}

struct NetworkMatcher {
    values: Vec<Network>,
}

impl NetworkMatcher {
    fn new(networks: &mut [String]) -> Self {
        let mut values = Vec::new();
        for net in networks.iter_mut() {
            match std::mem::take(net).to_uppercase().as_str() {
                "TCP" => values.push(Network::Tcp),
                "UDP" => values.push(Network::Udp),
                _ => (),
            }
        }
        Self { values }
    }
}

impl Condition for NetworkMatcher {
    fn apply(&self, sess: &Session) -> bool {
        for v in &self.values {
            if v == &sess.network {
                debug!("[{}] matches network [{}]", &sess.network, v);
                return true;
            }
        }
        false
    }
}

struct PortMatcher {
    condition: Box<dyn Condition>,
}

impl PortMatcher {
    fn new(port_ranges: &[String]) -> Self {
        let mut cond_or = ConditionOr::new();
        for pr in port_ranges.iter() {
            match PortRangeMatcher::new(pr) {
                Ok(m) => cond_or.add(Box::new(m)),
                Err(e) => warn!("failed to add port range matcher: {}", e),
            }
        }
        PortMatcher {
            condition: Box::new(cond_or),
        }
    }
}

impl Condition for PortMatcher {
    fn apply(&self, sess: &Session) -> bool {
        self.condition.apply(sess)
    }
}

struct PortRangeMatcher {
    start: u16,
    end: u16,
}

impl PortRangeMatcher {
    fn new(port_range: &str) -> Result<Self> {
        let parts: Vec<&str> = port_range.split('-').collect();
        if parts.len() != 2 {
            return Err(anyhow!("invalid port range"));
        }
        let start = if let Ok(v) = parts[0].parse::<u16>() {
            v
        } else {
            return Err(anyhow!("invalid port range"));
        };
        let end = if let Ok(v) = parts[1].parse::<u16>() {
            v
        } else {
            return Err(anyhow!("invalid port range"));
        };
        if start > end {
            return Err(anyhow!("invalid port range"));
        }
        Ok(PortRangeMatcher { start, end })
    }
}

impl Condition for PortRangeMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let port = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination))
            .port();
        if port >= self.start && port <= self.end {
            debug!(
                "[{}] matches port range [{}-{}]",
                port, self.start, self.end
            );
            true
        } else {
            false
        }
    }
}

struct DomainMatcher {
    #[cfg(not(feature = "regex"))]
    keywords: Vec<String>,
    suffixes: HashSet<String>,
    full: HashSet<String>,
    #[cfg(feature = "regex")]
    regexes: Option<RegexSet>,
}

impl DomainMatcher {
    fn new(domains: &mut [config::router::rule::Domain]) -> Self {
        let mut keywords = HashSet::new();
        let mut suffixes = HashSet::new();
        let mut full = HashSet::new();
        #[cfg(feature = "regex")]
        let mut regex_patterns = Vec::new();
        for rr_domain in domains.iter_mut() {
            let filter = std::mem::take(&mut rr_domain.value);
            match rr_domain.type_.unwrap() {
                config::router::rule::domain::Type::PLAIN => {
                    keywords.insert(filter.to_ascii_lowercase());
                }
                config::router::rule::domain::Type::DOMAIN => {
                    suffixes.insert(filter.to_ascii_lowercase());
                }
                config::router::rule::domain::Type::FULL => {
                    full.insert(filter.to_ascii_lowercase());
                }
                config::router::rule::domain::Type::REGEX => {
                    #[cfg(feature = "regex")]
                    regex_patterns.push(filter);
                    #[cfg(not(feature = "regex"))]
                    warn!("regex domain matcher is unavailable in this build");
                }
            }
        }
        #[cfg(feature = "regex")]
        let regexes = if regex_patterns.is_empty() && keywords.is_empty() {
            None
        } else {
            regex_patterns.extend(keywords.into_iter().map(|keyword| regex::escape(&keyword)));
            match build_domain_regex_set(&regex_patterns) {
                Ok(regexes) => Some(regexes),
                Err(error) => {
                    warn!("invalid regex domain matcher set: {}", error);
                    let valid = regex_patterns
                        .into_iter()
                        .filter(|pattern| {
                            match regex::RegexBuilder::new(pattern)
                                .case_insensitive(true)
                                .build()
                            {
                                Ok(_) => true,
                                Err(error) => {
                                    warn!("invalid regex domain matcher [{}]: {}", pattern, error);
                                    false
                                }
                            }
                        })
                        .collect::<Vec<_>>();
                    (!valid.is_empty()).then(|| {
                        build_domain_regex_set(&valid).expect("individually valid regex set")
                    })
                }
            }
        };
        DomainMatcher {
            #[cfg(not(feature = "regex"))]
            keywords: keywords.into_iter().collect(),
            keywords,
            suffixes,
            full,
            #[cfg(feature = "regex")]
            regexes,
        }
    }

    fn matches_domain(&self, domain: &str) -> bool {
        let domain = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(domain.to_ascii_lowercase())
        } else {
            Cow::Borrowed(domain)
        };
        let domain = domain.as_ref();

        if self.full.contains(domain) {
            return true;
        }

        let mut suffix = domain;
        loop {
            if self.suffixes.contains(suffix) {
                return true;
            }
            let Some(separator) = suffix.find('.') else {
                break;
            };
            suffix = &suffix[separator + 1..];
        }

        #[cfg(feature = "regex")]
        if self
            .regexes
            .as_ref()
            .is_some_and(|regexes| regexes.is_match(domain))
        {
            return true;
        }

        #[cfg(not(feature = "regex"))]
        return self.keywords.iter().any(|keyword| domain.contains(keyword));

        #[cfg(feature = "regex")]
        false
    }
}

#[cfg(feature = "regex")]
fn build_domain_regex_set(patterns: &[String]) -> Result<RegexSet, regex::Error> {
    RegexSetBuilder::new(patterns)
        .case_insensitive(true)
        .build()
}

impl Condition for DomainMatcher {
    fn apply(&self, sess: &Session) -> bool {
        let destination = sess
            .destination_for_routing()
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(&sess.destination));
        let Some(domain) = destination.domain() else {
            return false;
        };
        let matched = self.matches_domain(domain);
        if matched {
            debug!("[{}] matches domain set", domain);
        }
        matched
    }
}

#[cfg(feature = "rule-process-name")]
pub struct ProcessNameMatcher {
    regexes: Vec<Regex>,
}

#[cfg(feature = "rule-process-name")]
impl ProcessNameMatcher {
    pub fn new(patterns: Vec<String>) -> Self {
        let mut regexes = Vec::new();
        for pattern in patterns {
            if let Ok(regex) = Regex::new(&pattern) {
                regexes.push(regex);
            } else {
                warn!("Invalid regex pattern: {}", pattern);
            }
        }
        Self { regexes }
    }
}

#[cfg(feature = "rule-process-name")]
impl Condition for ProcessNameMatcher {
    fn apply(&self, sess: &Session) -> bool {
        if let Some(process_name) = sess.process_name.as_ref() {
            for regex in &self.regexes {
                if regex.is_match(process_name) {
                    debug!("Matched process_name={} with regex", process_name);
                    return true;
                }
            }
        }
        false
    }
}

struct ConditionAnd {
    conditions: Vec<Box<dyn Condition>>,
}

impl ConditionAnd {
    fn new() -> Self {
        ConditionAnd {
            conditions: Vec::new(),
        }
    }

    fn add(&mut self, cond: Box<dyn Condition>) {
        self.conditions.push(cond)
    }

    fn is_empty(&self) -> bool {
        self.conditions.len() == 0
    }
}

impl Condition for ConditionAnd {
    fn apply(&self, sess: &Session) -> bool {
        for cond in &self.conditions {
            if !cond.apply(sess) {
                return false;
            }
        }
        true
    }
}

struct ConditionOr {
    conditions: Vec<Box<dyn Condition>>,
}

impl ConditionOr {
    fn new() -> Self {
        ConditionOr {
            conditions: Vec::new(),
        }
    }

    fn add(&mut self, cond: Box<dyn Condition>) {
        self.conditions.push(cond)
    }
}

impl Condition for ConditionOr {
    fn apply(&self, sess: &Session) -> bool {
        for cond in &self.conditions {
            if cond.apply(sess) {
                return true;
            }
        }
        false
    }
}

pub struct Router {
    rules: Vec<Rule>,
    domain_resolve: bool,
    dns_client: SyncDnsClient,
}

impl Router {
    fn load_rules(rules: &mut Vec<Rule>, routing_rules: &mut [config::router::Rule]) {
        let mut mmdb_readers: HashMap<String, Arc<maxminddb::Reader<Mmap>>> = HashMap::new();
        for rr in routing_rules.iter_mut() {
            let mut cond_and = ConditionAnd::new();

            if !rr.domains.is_empty() {
                cond_and.add(Box::new(DomainMatcher::new(&mut rr.domains)));
            }

            if !rr.ip_cidrs.is_empty() {
                cond_and.add(Box::new(IpCidrMatcher::new(&mut rr.ip_cidrs)));
            }

            if !rr.mmdbs.is_empty() {
                for mmdb in rr.mmdbs.iter() {
                    let reader = match mmdb_readers.get(&mmdb.file) {
                        Some(r) => r.clone(),
                        None => match maxminddb::Reader::open_mmap(&mmdb.file) {
                            Ok(r) => {
                                let r = Arc::new(r);
                                mmdb_readers.insert(mmdb.file.to_owned(), r.clone());
                                r
                            }
                            Err(e) => {
                                warn!("open mmdb file {} failed: {:?}", mmdb.file, e);
                                continue;
                            }
                        },
                    };
                    cond_and.add(Box::new(MmdbMatcher::new(
                        reader,
                        mmdb.country_code.clone(),
                    )));
                }
            }

            if !rr.port_ranges.is_empty() {
                cond_and.add(Box::new(PortMatcher::new(&rr.port_ranges)));
            }

            if !rr.networks.is_empty() {
                cond_and.add(Box::new(NetworkMatcher::new(&mut rr.networks)));
            }

            if !rr.inbound_tags.is_empty() {
                cond_and.add(Box::new(InboundTagMatcher::new(&mut rr.inbound_tags)));
            }

            #[cfg(feature = "rule-process-name")]
            if !rr.process_names.is_empty() {
                cond_and.add(Box::new(ProcessNameMatcher::new(rr.process_names.clone())));
            }

            if cond_and.is_empty() {
                warn!("empty rule at target {}", rr.target_tag);
                continue;
            }

            let tag = std::mem::take(&mut rr.target_tag);
            rules.push(Rule::new(tag, Box::new(cond_and)));
        }
    }

    pub fn new(
        router: &mut protobuf::MessageField<config::Router>,
        dns_client: SyncDnsClient,
    ) -> Self {
        let mut rules: Vec<Rule> = Vec::new();
        let mut domain_resolve = false;
        if let Some(router) = router.as_mut() {
            Self::load_rules(&mut rules, &mut router.rules);
            domain_resolve = router.domain_resolve;
        }
        Router {
            rules,
            domain_resolve,
            dns_client,
        }
    }

    pub fn reload(&mut self, router: &mut protobuf::MessageField<config::Router>) -> Result<()> {
        self.rules.clear();
        if let Some(router) = router.as_mut() {
            Self::load_rules(&mut self.rules, &mut router.rules);
            self.domain_resolve = router.domain_resolve;
        }
        Ok(())
    }

    #[async_recursion]
    pub async fn pick_route<'a>(&'a self, sess: &'a Session) -> Result<Option<&'a String>> {
        let effective_dest = &sess.destination;
        for rule in &self.rules {
            if rule.apply(sess) {
                return Ok(Some(&rule.target));
            }
        }
        if effective_dest.is_domain() && self.domain_resolve && !sess.skip_resolve {
            debug!("resolve routing domain={:?}", effective_dest.domain());
            let ips = {
                self.dns_client
                    .read()
                    .await
                    .lookup(
                        effective_dest
                            .domain()
                            .ok_or_else(|| anyhow!("illegal domain name"))?,
                    )
                    .map_err(|e| anyhow!("lookup failed: {}", e))
                    .await?
            };
            if !ips.is_empty() {
                let mut new_sess = sess.clone();
                new_sess.destination = SocksAddr::from((ips[0], effective_dest.port()));
                new_sess.dns_sniffed_domain = None;
                new_sess.tls_sniffed_domain = None;
                new_sess.http_sniffed_domain = None;
                debug!("re-matching with resolved ip={}", ips[0]);
                for rule in &self.rules {
                    if rule.apply(&new_sess) {
                        return Ok(Some(&rule.target));
                    }
                }
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use crate::session::SocksAddr;

    use super::*;

    fn domain_rule(
        value: &str,
        rule_type: config::router::rule::domain::Type,
    ) -> config::router::rule::Domain {
        let mut rule = config::router::rule::Domain::new();
        rule.value = value.to_owned();
        rule.type_ = protobuf::EnumOrUnknown::new(rule_type);
        rule
    }

    #[test]
    fn test_port_matcher() {
        let mut sess = Session {
            destination: SocksAddr::Domain("www.google.com".to_string(), 22),
            ..Default::default()
        };

        // test port range
        let m = PortMatcher::new(&vec!["1024-5000".to_string(), "6000-7000".to_string()]);
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 2000);
        assert!(m.apply(&sess));
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 5001);
        assert!(!m.apply(&sess));
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 6001);
        assert!(m.apply(&sess));

        // test single port range
        let m = PortMatcher::new(&vec!["22-22".to_string()]);
        sess.destination = SocksAddr::Domain("www.google.com".to_string(), 22);
        assert!(m.apply(&sess));

        // test invalid port ranges
        let m = PortRangeMatcher::new("22-21");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22-");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("-22");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22-abc");
        assert!(m.is_err());
        let m = PortRangeMatcher::new("22-23-24");
        assert!(m.is_err());
    }

    #[test]
    fn test_domain_matchers() {
        let mut rules = vec![
            domain_rule("keyword", config::router::rule::domain::Type::PLAIN),
            domain_rule("google.com", config::router::rule::domain::Type::DOMAIN),
            domain_rule(
                "exact.example.net",
                config::router::rule::domain::Type::FULL,
            ),
            domain_rule(
                r"^api-[0-9]+\.regex\.example$",
                config::router::rule::domain::Type::REGEX,
            ),
        ];
        let matcher = DomainMatcher::new(&mut rules);

        assert!(matcher.matches_domain("google.com"));
        assert!(matcher.matches_domain("www.google.com"));
        assert!(matcher.matches_domain("WWW.GOOGLE.COM"));
        assert!(!matcher.matches_domain("notgoogle.com"));
        assert!(!matcher.matches_domain("google.com.example"));
        assert!(matcher.matches_domain("exact.example.net"));
        assert!(!matcher.matches_domain("www.exact.example.net"));
        assert!(matcher.matches_domain("contains-keyword.example"));
        #[cfg(feature = "regex")]
        assert!(matcher.matches_domain("api-42.regex.example"));
        assert!(!matcher.matches_domain("api-x.regex.example"));
        assert!(!matcher.matches_domain("ordinary.example"));
    }

    #[test]
    fn test_ip_cidr_matcher() {
        let mut sess = Session::default();

        let mut ips = vec![
            "192.168.1.0/24".to_string(),
            "192.168.1.128/25".to_string(),
            "10.0.0.1/32".to_string(),
            "2001:db8::/32".to_string(),
        ];
        let m = IpCidrMatcher::new(&mut ips);

        sess.destination = SocksAddr::from(("192.168.1.100".parse::<IpAddr>().unwrap(), 80));
        assert!(m.apply(&sess));

        sess.destination = SocksAddr::from(("192.168.2.1".parse::<IpAddr>().unwrap(), 80));
        assert!(!m.apply(&sess));

        sess.destination = SocksAddr::from(("10.0.0.1".parse::<IpAddr>().unwrap(), 80));
        assert!(m.apply(&sess));

        sess.destination = SocksAddr::from(("10.0.0.2".parse::<IpAddr>().unwrap(), 80));
        assert!(!m.apply(&sess));

        sess.destination = SocksAddr::from(("2001:db8::ffff".parse::<IpAddr>().unwrap(), 80));
        assert!(m.apply(&sess));

        sess.destination = SocksAddr::from(("2001:db9::1".parse::<IpAddr>().unwrap(), 80));
        assert!(!m.apply(&sess));
    }
}
