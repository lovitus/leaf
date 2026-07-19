use std::io;

use tokio::sync::mpsc;

pub const MAX_PACKET_BATCH_PACKETS: usize = 32;
pub const MAX_PACKET_BATCH_BYTES: usize = 64 * 1024;
pub const PACKET_BATCH_CHANNEL_CAPACITY: usize = 8;
const MAX_PACKET_BYTES: usize = u16::MAX as usize;

#[derive(Debug)]
pub struct PacketBatch {
    packets: Vec<Vec<u8>>,
    payload_bytes: usize,
}

impl PacketBatch {
    pub fn try_new(packets: Vec<Vec<u8>>) -> io::Result<Self> {
        if packets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet batch is empty",
            ));
        }
        if packets.len() > MAX_PACKET_BATCH_PACKETS
            || packets
                .iter()
                .any(|packet| packet.is_empty() || packet.len() > MAX_PACKET_BYTES)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet batch has an invalid packet count or packet length",
            ));
        }
        let payload_bytes = packets.iter().try_fold(0usize, |total, packet| {
            total.checked_add(packet.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "packet batch size overflow")
            })
        })?;
        if payload_bytes > MAX_PACKET_BATCH_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet batch payload exceeds 64 KiB",
            ));
        }
        Ok(Self {
            packets,
            payload_bytes,
        })
    }

    pub fn packets(&self) -> &[Vec<u8>] {
        &self.packets
    }

    pub fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    pub fn into_packets(self) -> Vec<Vec<u8>> {
        self.packets
    }
}

pub struct ExternalPacketEndpoint {
    ingress: mpsc::Receiver<PacketBatch>,
    egress: mpsc::Sender<PacketBatch>,
}

impl std::fmt::Debug for ExternalPacketEndpoint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExternalPacketEndpoint")
            .finish_non_exhaustive()
    }
}

impl ExternalPacketEndpoint {
    pub fn new(ingress: mpsc::Receiver<PacketBatch>, egress: mpsc::Sender<PacketBatch>) -> Self {
        Self { ingress, egress }
    }

    pub fn into_parts(self) -> (mpsc::Receiver<PacketBatch>, mpsc::Sender<PacketBatch>) {
        (self.ingress, self.egress)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_batches_at_the_public_boundary() {
        assert!(PacketBatch::try_new(Vec::new()).is_err());
        assert!(PacketBatch::try_new(vec![Vec::new()]).is_err());
        assert!(PacketBatch::try_new(vec![vec![0; MAX_PACKET_BYTES + 1]]).is_err());
        assert!(PacketBatch::try_new(vec![vec![1]; MAX_PACKET_BATCH_PACKETS + 1]).is_err());
        assert!(PacketBatch::try_new(vec![vec![0; MAX_PACKET_BATCH_BYTES + 1]]).is_err());
    }

    #[test]
    fn preserves_packet_order_and_payload_accounting() {
        let batch = PacketBatch::try_new(vec![vec![1, 2], vec![3], vec![4, 5, 6]]).unwrap();
        assert_eq!(batch.payload_bytes(), 6);
        assert_eq!(
            batch.into_packets(),
            vec![vec![1, 2], vec![3], vec![4, 5, 6]]
        );
    }
}
