use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::{proxy::*, session::*};

pub const MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";

fn encode_request(destination: &SocksAddr) -> BytesMut {
    let mut request = BytesMut::new();
    // SagerNet sing common/uot/protocol.go::EncodeRequest writes a big-endian
    // bool followed by the standard SOCKS address. Write the byte explicitly so
    // the wire format never depends on Rust's bool representation.
    // Mihomo's Shadowsocks UoT packet connection uses IsConnect=false so one
    // association can preserve the destination and source of every UDP packet.
    request.put_u8(0x00);
    destination.write_buf(&mut request, SocksAddrWireType::PortLast);
    request
}

fn write_packet_address(address: &SocksAddr, buf: &mut BytesMut) -> io::Result<()> {
    // sing/common/uot uses its own address-family bytes for packet frames:
    // IPv4=0, IPv6=1, FQDN=2. The initial UoT request above intentionally uses
    // the standard SOCKS address serializer instead.
    match address {
        SocksAddr::Ip(SocketAddr::V4(address)) => {
            buf.put_u8(0x00);
            buf.extend_from_slice(&address.ip().octets());
            buf.put_u16(address.port());
        }
        SocksAddr::Ip(SocketAddr::V6(address)) => {
            buf.put_u8(0x01);
            buf.extend_from_slice(&address.ip().octets());
            buf.put_u16(address.port());
        }
        SocksAddr::Domain(domain, port) => {
            let domain_len = u8::try_from(domain.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "UoT domain exceeds 255 bytes")
            })?;
            buf.put_u8(0x02);
            buf.put_u8(domain_len);
            buf.extend_from_slice(domain.as_bytes());
            buf.put_u16(*port);
        }
    }
    Ok(())
}

async fn read_packet_address(reader: &mut ReadHalf<AnyStream>) -> io::Result<SocksAddr> {
    match reader.read_u8().await? {
        0x00 => {
            let address = Ipv4Addr::from(reader.read_u32().await?);
            let port = reader.read_u16().await?;
            Ok(SocksAddr::Ip(SocketAddr::new(IpAddr::V4(address), port)))
        }
        0x01 => {
            let address = Ipv6Addr::from(reader.read_u128().await?);
            let port = reader.read_u16().await?;
            Ok(SocksAddr::Ip(SocketAddr::new(IpAddr::V6(address), port)))
        }
        0x02 => {
            let domain_len = usize::from(reader.read_u8().await?);
            let mut domain = vec![0u8; domain_len];
            reader.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UoT domain"))?;
            let port = reader.read_u16().await?;
            Ok(SocksAddr::Domain(domain, port))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UoT address family",
        )),
    }
}

pub struct Datagram {
    stream: AnyStream,
    destination: SocksAddr,
}

impl Datagram {
    pub fn new(stream: AnyStream, destination: SocksAddr) -> Self {
        Self {
            stream,
            destination,
        }
    }
}

impl OutboundDatagram for Datagram {
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn OutboundDatagramRecvHalf>,
        Box<dyn OutboundDatagramSendHalf>,
    ) {
        let (reader, writer) = tokio::io::split(self.stream);
        (
            Box::new(DatagramRecvHalf { reader }),
            Box::new(DatagramSendHalf {
                writer,
                destination: self.destination,
                request_written: false,
            }),
        )
    }
}

struct DatagramRecvHalf {
    reader: ReadHalf<AnyStream>,
}

#[async_trait]
impl OutboundDatagramRecvHalf for DatagramRecvHalf {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        let source = read_packet_address(&mut self.reader).await?;
        let length = usize::from(self.reader.read_u16().await?);
        if length > buf.len() {
            // Consume the complete bounded UoT frame before reporting the caller's
            // short buffer so a following packet remains aligned.
            let mut discarded = vec![0u8; length];
            self.reader.read_exact(&mut discarded).await?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UoT receive buffer is too small",
            ));
        }
        self.reader.read_exact(&mut buf[..length]).await?;
        Ok((length, source))
    }
}

struct DatagramSendHalf {
    writer: WriteHalf<AnyStream>,
    destination: SocksAddr,
    request_written: bool,
}

#[async_trait]
impl OutboundDatagramSendHalf for DatagramSendHalf {
    async fn send_to(&mut self, buf: &[u8], target: &SocksAddr) -> io::Result<usize> {
        let length = u16::try_from(buf.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UoT packet exceeds 65535 bytes",
            )
        })?;
        let mut frame = BytesMut::with_capacity(
            usize::from(!self.request_written) * (1 + self.destination.size())
                + target.size()
                + 2
                + buf.len(),
        );
        if !self.request_written {
            frame.extend_from_slice(&encode_request(&self.destination));
        }
        write_packet_address(target, &mut frame)?;
        frame.put_u16(length);
        frame.extend_from_slice(buf);
        self.writer.write_all(&frame).await?;
        self.request_written = true;
        Ok(buf.len())
    }

    async fn close(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_unconnected_requests_for_domain_ipv4_and_ipv6() {
        assert_eq!(
            encode_request(&SocksAddr::Domain("example.com".to_owned(), 53)).as_ref(),
            b"\x00\x03\x0bexample.com\x00\x35"
        );
        assert_eq!(
            encode_request(&SocksAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                53,
            )))
            .as_ref(),
            &[0, 1, 1, 2, 3, 4, 0, 53]
        );
        let mut expected = vec![0, 4];
        expected.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected.extend_from_slice(&53u16.to_be_bytes());
        assert_eq!(
            encode_request(&SocksAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                53,
            )))
            .as_ref(),
            expected
        );
    }

    #[test]
    fn encodes_per_packet_domain_ipv4_and_ipv6_addresses() {
        let mut encoded = BytesMut::new();
        write_packet_address(
            &SocksAddr::Domain("example.com".to_owned(), 53),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded.as_ref(), b"\x02\x0bexample.com\x00\x35");

        encoded.clear();
        write_packet_address(
            &SocksAddr::Ip((Ipv4Addr::new(1, 2, 3, 4), 53).into()),
            &mut encoded,
        )
        .unwrap();
        assert_eq!(encoded.as_ref(), &[0, 1, 2, 3, 4, 0, 53]);

        encoded.clear();
        write_packet_address(
            &SocksAddr::Ip((Ipv6Addr::LOCALHOST, 53).into()),
            &mut encoded,
        )
        .unwrap();
        let mut expected = vec![1];
        expected.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        expected.extend_from_slice(&53u16.to_be_bytes());
        assert_eq!(encoded.as_ref(), expected);
    }

    #[tokio::test]
    async fn lazily_writes_request_and_preserves_packet_boundaries() {
        let destination = SocksAddr::Domain("dns.example".to_owned(), 53);
        let packet_target = SocksAddr::Ip((Ipv4Addr::new(1, 1, 1, 1), 53).into());
        let expected_request = encode_request(&destination);
        let (client, mut server) = tokio::io::duplex(4096);
        let datagram = Box::new(Datagram::new(Box::new(client), destination.clone()));
        let (mut recv, mut send) = datagram.split();

        let server_task = tokio::spawn(async move {
            let mut request = vec![0u8; expected_request.len()];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected_request);
            assert_eq!(server.read_u8().await.unwrap(), 0);
            assert_eq!(server.read_u32().await.unwrap(), 0x01010101);
            assert_eq!(server.read_u16().await.unwrap(), 53);
            assert_eq!(server.read_u16().await.unwrap(), 4);
            let mut packet = [0u8; 4];
            server.read_exact(&mut packet).await.unwrap();
            assert_eq!(&packet, b"ping");
            server.write_u8(0x02).await.unwrap();
            server.write_u8(11).await.unwrap();
            server.write_all(b"source.test").await.unwrap();
            server.write_u16(5353).await.unwrap();
            server.write_u16(4).await.unwrap();
            server.write_all(b"pong").await.unwrap();
        });

        assert_eq!(send.send_to(b"ping", &packet_target).await.unwrap(), 4);
        let mut reply = [0u8; 16];
        let (length, source) = recv.recv_from(&mut reply).await.unwrap();
        assert_eq!(&reply[..length], b"pong");
        assert_eq!(source, SocksAddr::Domain("source.test".to_owned(), 5353));
        send.close().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn short_receive_buffer_keeps_the_next_frame_aligned() {
        let destination = SocksAddr::Domain("dns.example".to_owned(), 53);
        let (client, mut server) = tokio::io::duplex(4096);
        let datagram = Box::new(Datagram::new(Box::new(client), destination));
        let (mut recv, _send) = datagram.split();
        server.write_u8(0).await.unwrap();
        server.write_u32(0x01010101).await.unwrap();
        server.write_u16(53).await.unwrap();
        server.write_u16(4).await.unwrap();
        server.write_all(b"drop").await.unwrap();
        server.write_u8(0).await.unwrap();
        server.write_u32(0x08080808).await.unwrap();
        server.write_u16(53).await.unwrap();
        server.write_u16(2).await.unwrap();
        server.write_all(b"ok").await.unwrap();

        let mut short = [0u8; 2];
        assert_eq!(
            recv.recv_from(&mut short).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let (length, _) = recv.recv_from(&mut short).await.unwrap();
        assert_eq!(&short[..length], b"ok");
    }
}
