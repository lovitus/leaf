use std::sync::Arc;

use anyhow::Result;

use crate::app::dispatcher::Dispatcher;
use crate::app::nat_manager::NatManager;
use crate::config::Inbound;
use crate::proxy::tun;
use crate::Runner;

pub struct TunInboundListener {
    pub inbound: Inbound,
    pub dispatcher: Arc<Dispatcher>,
    pub nat_manager: Arc<NatManager>,
    pub external_packet_endpoint: std::sync::Mutex<Option<crate::ExternalPacketEndpoint>>,
}

impl TunInboundListener {
    pub fn listen(&self) -> Result<Runner> {
        let external_packet_endpoint = self
            .external_packet_endpoint
            .lock()
            .map_err(|_| anyhow::anyhow!("external packet endpoint lock poisoned"))?
            .take();
        tun::inbound::new(
            self.inbound.clone(),
            self.dispatcher.clone(),
            self.nat_manager.clone(),
            external_packet_endpoint,
        )
    }
}
