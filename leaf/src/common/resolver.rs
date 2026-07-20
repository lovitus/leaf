use std::net::SocketAddr;

use anyhow::{anyhow, Result};
use rand::prelude::SliceRandom;
use rand::rngs::StdRng;
use rand::SeedableRng;

use crate::app::SyncDnsClient;
use crate::proxy::DialOrder;

pub struct Resolver {
    addrs: Vec<SocketAddr>,
}

impl Resolver {
    pub async fn new<'a>(
        dns_client: SyncDnsClient,
        address: &'a String,
        port: &'a u16,
    ) -> Result<Self> {
        Self::new_with_role(dns_client, address, port, true).await
    }

    pub async fn new_direct<'a>(
        dns_client: SyncDnsClient,
        address: &'a String,
        port: &'a u16,
    ) -> Result<Self> {
        Self::new_with_role(dns_client, address, port, false).await
    }

    async fn new_with_role(
        dns_client: SyncDnsClient,
        address: &String,
        port: &u16,
        proxy_server: bool,
    ) -> Result<Self> {
        let mut ips = {
            let client = dns_client.read().await;
            let result = if proxy_server {
                client.proxy_server_lookup(address).await
            } else {
                client.direct_lookup(address).await
            };
            result.map_err(|e| anyhow!("lookup {} failed: {}", address, e))?
        };
        match *crate::option::OUTBOUND_DIAL_ORDER {
            DialOrder::Ordered => ips.reverse(),
            DialOrder::Random => ips.shuffle(&mut StdRng::from_entropy()),
            DialOrder::PartialRandom => {
                let head = ips.remove(0);
                ips.shuffle(&mut StdRng::from_entropy());
                ips.push(head);
            }
        }
        Ok(Resolver {
            addrs: ips.into_iter().map(|x| SocketAddr::new(x, *port)).collect(),
        })
    }
}

impl Iterator for Resolver {
    type Item = SocketAddr;

    fn next(&mut self) -> Option<Self::Item> {
        self.addrs.pop()
    }
}
