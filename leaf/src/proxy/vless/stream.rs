pub fn build_vless_tcp_header(
    uuid_bytes: &[u8; 16],
    dst_addr: &str,
    dst_port: u16,
    addr_type: u8,
) -> Vec<u8> {
    let mut vless_header = vec![];
    vless_header.push(0x00); // Version
    vless_header.extend_from_slice(uuid_bytes);
    // Standard VLESS without an explicitly configured flow has no addons.
    // Mihomo transport/vless/conn.go::sendRequest follows the same wire format.
    vless_header.push(0x00); // Addons length
    vless_header.push(0x01); // Command: TCP

    vless_header.push((dst_port >> 8) as u8);
    vless_header.push((dst_port & 0xFF) as u8);
    vless_header.push(addr_type);

    match addr_type {
        1 => {
            let parts: Vec<u8> = dst_addr.split('.').map(|s| s.parse().unwrap()).collect();
            vless_header.extend_from_slice(&parts);
        }
        2 => {
            vless_header.push(dst_addr.len() as u8);
            vless_header.extend_from_slice(dst_addr.as_bytes());
        }
        3 => {
            let addr: std::net::Ipv6Addr = dst_addr.parse().unwrap();
            vless_header.extend_from_slice(&addr.octets());
        }
        _ => unreachable!(),
    }
    vless_header
}

pub struct VlessResponseParser {
    buffer: Vec<u8>,
    header_parsed: bool,
}

impl VlessResponseParser {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            header_parsed: false,
        }
    }

    pub fn parse(&mut self, data: &[u8]) -> std::io::Result<Vec<u8>> {
        if self.header_parsed {
            return Ok(data.to_vec());
        }

        self.buffer.extend_from_slice(data);
        if self.buffer.len() < 2 {
            return Ok(Vec::new());
        }

        if self.buffer[0] != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected VLESS response version",
            ));
        }

        let header_len = 2 + self.buffer[1] as usize;
        if self.buffer.len() < header_len {
            return Ok(Vec::new());
        }

        self.header_parsed = true;
        let mut buffered = std::mem::take(&mut self.buffer);
        Ok(buffered.split_off(header_len))
    }

    pub fn header_parsed(&self) -> bool {
        self.header_parsed
    }
}

use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub struct VlessStream<S> {
    stream: S,
    response_parser: VlessResponseParser,
    plaintext_buffer: Vec<u8>,
    is_direct_copy: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> VlessStream<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            response_parser: VlessResponseParser::new(),
            plaintext_buffer: Vec::new(),
            is_direct_copy: false,
        }
    }

    pub fn get_stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn is_direct_copy(&self) -> bool {
        self.is_direct_copy
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VlessStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        loop {
            if !this.plaintext_buffer.is_empty() {
                let len = std::cmp::min(buf.remaining(), this.plaintext_buffer.len());
                buf.put_slice(&this.plaintext_buffer[..len]);
                this.plaintext_buffer.drain(..len);
                return Poll::Ready(Ok(()));
            }

            if this.is_direct_copy {
                return Pin::new(&mut this.stream).poll_read(cx, buf);
            }

            let mut temp_buf = [0u8; 8192];
            let mut read_buf = ReadBuf::new(&mut temp_buf);
            match Pin::new(&mut this.stream).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let bytes_read = read_buf.filled().len();
                    if bytes_read == 0 {
                        return Poll::Ready(Ok(()));
                    }

                    let decrypted = match this.response_parser.parse(&temp_buf[..bytes_read]) {
                        Ok(decrypted) => decrypted,
                        Err(e) => return Poll::Ready(Err(e)),
                    };

                    if this.response_parser.header_parsed() {
                        this.is_direct_copy = true;
                    }

                    if decrypted.is_empty() {
                        // Data consumed but no plaintext yielded. Loop around and poll inner again!
                        continue;
                    }

                    let len = std::cmp::min(buf.remaining(), decrypted.len());
                    buf.put_slice(&decrypted[..len]);
                    if decrypted.len() > len {
                        this.plaintext_buffer.extend_from_slice(&decrypted[len..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VlessStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}
