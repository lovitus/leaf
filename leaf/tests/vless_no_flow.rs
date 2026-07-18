use leaf::proxy::vless::{build_vless_tcp_header, stream::VlessResponseParser};

#[test]
fn vless_tcp_header_uses_standard_no_flow_wire_format() {
    let uuid = [0x11; 16];
    let header = build_vless_tcp_header(&uuid, "example.com", 443, 2);

    assert_eq!(header[0], 0);
    assert_eq!(&header[1..17], &uuid);
    assert_eq!(header[17], 0, "no-flow VLESS must not send addons");
    assert_eq!(header[18], 1, "command must be TCP");
    assert_eq!(&header[19..21], &443u16.to_be_bytes());
    assert_eq!(header[21], 2);
    assert_eq!(header[22] as usize, "example.com".len());
    assert_eq!(&header[23..], b"example.com");
}

#[test]
fn vless_response_parser_handles_fragmented_header_and_addons() {
    let mut parser = VlessResponseParser::new();

    assert!(parser.parse(&[0]).unwrap().is_empty());
    assert!(parser.parse(&[2, 0xaa]).unwrap().is_empty());
    assert_eq!(parser.parse(&[0xbb, 1, 2, 3]).unwrap(), [1, 2, 3]);
    assert!(parser.header_parsed());
    assert_eq!(parser.parse(&[4, 5]).unwrap(), [4, 5]);
}

#[test]
fn vless_response_parser_rejects_unknown_version() {
    let mut parser = VlessResponseParser::new();
    let err = parser.parse(&[1, 0]).unwrap_err();

    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}
