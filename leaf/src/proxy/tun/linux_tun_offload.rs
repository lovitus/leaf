use std::{io, sync::Arc};

use tun_rs::{AsyncDevice, DeviceBuilder, GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use crate::config::TunInboundSettings;

const MAX_GSO_FRAME_SIZE: usize = VIRTIO_NET_HDR_LEN + 65_535;

#[derive(Clone)]
pub(super) struct LinuxTunOffload {
    device: Arc<AsyncDevice>,
    mtu: usize,
}

pub(super) struct ReadBatch {
    original: Vec<u8>,
    pub(super) packets: Vec<Vec<u8>>,
    pub(super) sizes: Vec<usize>,
}

impl LinuxTunOffload {
    pub(super) fn create(settings: &TunInboundSettings) -> io::Result<Self> {
        let mtu = u16::try_from(settings.mtu)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU exceeds u16"))?;
        let device = DeviceBuilder::new()
            .name(&settings.name)
            .ipv4(
                settings.address.as_str(),
                settings.netmask.as_str(),
                Some(settings.gateway.as_str()),
            )
            .mtu(mtu)
            .enable(true)
            .offload(true)
            .build_async()?;
        if !device.tcp_gso() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Linux TUN TCP GSO was not enabled",
            ));
        }
        Ok(Self {
            device: Arc::new(device),
            mtu: usize::from(mtu),
        })
    }

    pub(super) fn read_batch(&self) -> ReadBatch {
        ReadBatch {
            original: vec![0; MAX_GSO_FRAME_SIZE],
            packets: (0..IDEAL_BATCH_SIZE).map(|_| vec![0; self.mtu]).collect(),
            sizes: vec![0; IDEAL_BATCH_SIZE],
        }
    }

    pub(super) async fn recv_multiple(&self, batch: &mut ReadBatch) -> io::Result<usize> {
        self.device
            .recv_multiple(&mut batch.original, &mut batch.packets, &mut batch.sizes, 0)
            .await
    }

    pub(super) fn write_batch(&self) -> LinuxTunWriteBatch {
        LinuxTunWriteBatch {
            packets: Vec::with_capacity(IDEAL_BATCH_SIZE),
            gro: GROTable::new(),
        }
    }

    pub(super) async fn send_multiple(&self, batch: &mut LinuxTunWriteBatch) -> io::Result<usize> {
        self.device
            .send_multiple(&mut batch.gro, &mut batch.packets, VIRTIO_NET_HDR_LEN)
            .await
    }
}

pub(super) struct LinuxTunWriteBatch {
    pub(super) packets: Vec<Vec<u8>>,
    gro: GROTable,
}

impl LinuxTunWriteBatch {
    pub(super) fn is_full(&self) -> bool {
        self.packets.len() == IDEAL_BATCH_SIZE
    }

    pub(super) fn push(&mut self, packet: Vec<u8>) {
        let mut framed = Vec::with_capacity(VIRTIO_NET_HDR_LEN + packet.len());
        framed.resize(VIRTIO_NET_HDR_LEN, 0);
        framed.extend_from_slice(&packet);
        self.packets.push(framed);
    }

    pub(super) fn clear(&mut self) {
        self.packets.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_batch_has_bounded_virtio_headroom() {
        let mut batch = LinuxTunWriteBatch {
            packets: Vec::with_capacity(IDEAL_BATCH_SIZE),
            gro: GROTable::new(),
        };
        batch.push(vec![0x45, 0, 0, 20]);
        assert_eq!(batch.packets.len(), 1);
        assert_eq!(
            &batch.packets[0][..VIRTIO_NET_HDR_LEN],
            &[0; VIRTIO_NET_HDR_LEN]
        );
        assert_eq!(&batch.packets[0][VIRTIO_NET_HDR_LEN..], &[0x45, 0, 0, 20]);
    }
}
