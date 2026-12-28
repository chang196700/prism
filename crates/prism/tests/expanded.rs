//! Independent expectations for the distribution layouts, including physical offsets.
#![cfg(feature = "all")]

use prism::{Limits, Memory, Reader, Report, formats, inspect, inspect_bytes};
use std::path::Path;

fn sample(file: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../samples")
            .join(file),
    )
    .unwrap()
}

fn parse(id: &str, data: &[u8]) -> Report {
    let report = inspect_bytes(data, Some(id));
    assert_eq!(report.exit_code, 0, "{id}: {:?}", report.diagnostics);
    assert_eq!(report.data.format.as_deref(), Some(id));
    report
}

fn valid(id: &str, data: &[u8]) -> Report {
    let report = parse(id, data);
    assert_eq!(
        report.validation_exit(),
        0,
        "{id}: {:?}",
        report.diagnostics
    );
    report
}

fn invalid(id: &str, data: &[u8], code: &str) -> Report {
    let report = inspect_bytes(data, Some(id));
    assert_eq!(report.exit_code, 3, "{id}: {:?}", report.diagnostics);
    assert!(
        report.diagnostics.iter().any(|d| d.code == code),
        "{id}: expected {code}, got {:?}",
        report.diagnostics
    );
    for field in report.data.fields() {
        assert!(
            field.spans.iter().all(|s| s.end() <= data.len() as u64),
            "{id}: {}",
            field.path
        );
    }
    report
}

fn configured(id: &str, data: &[u8], params: &[(&str, u64)]) -> Report {
    Reader::Configured {
        format: id.into(),
        parameters: params.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
    }
    .analyze(&Memory(data), Limits::default())
}

fn value(report: &Report, path: &str) -> serde_json::Value {
    let nodes = report.data.get(path);
    assert_eq!(nodes.len(), 1, "{path}: {:?}", report.diagnostics);
    nodes[0].value.clone()
}

fn span(report: &Report, path: &str, offset: u64, len: u64) {
    let s = &report.data.get(path)[0].spans[0];
    assert_eq!((s.offset, s.len), (offset, len), "{path}");
}

#[test]
fn catalog_probing_limits_and_truncation() {
    for line in include_str!("../../../fixtures/catalog.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split_whitespace().collect();
        let (id, auto) = (f[0], f[3] == "1");
        let bytes = sample(f[1]);
        let report = parse(id, &bytes);
        let incomplete = matches!(id, "tcp" | "udp" | "icmpv6");
        assert_eq!(
            report.validation_exit(),
            if incomplete { 5 } else { 0 },
            "{id}: {:?}",
            report.diagnostics
        );
        let result = inspect_bytes(&bytes, None);
        assert_eq!(
            result.exit_code,
            if auto { 0 } else { 5 },
            "{id}: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result.data.detection.unwrap().candidates.len(),
            usize::from(auto),
            "{id}"
        );
        if auto {
            assert_eq!(result.data.format.as_deref(), Some(id));
        }
        let half = inspect_bytes(&bytes[..bytes.len() / 2], Some(id));
        assert_eq!(half.exit_code, 3, "{id}: {:?}", half.diagnostics);
        for limits in [
            Limits {
                max_fields: 1,
                ..Limits::default()
            },
            Limits {
                max_read: 1,
                ..Limits::default()
            },
            Limits {
                max_steps: 1,
                ..Limits::default()
            },
        ] {
            assert_eq!(
                inspect(&Memory(&bytes), Some(id), limits).exit_code,
                6,
                "{id}"
            );
        }
        for alias in formats::find(id).unwrap().aliases() {
            assert_eq!(
                inspect_bytes(&bytes, Some(alias)).data.format.as_deref(),
                Some(id)
            );
        }
    }
}

#[test]
fn signatures_reject_coincidences_and_keep_overlapping_candidates() {
    for input in [
        &b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0\xb8\0\0\0"[..],
        b"BM followed by arbitrary data",
        b"RIFF\0\0\0\0AVI ",
        b"\xff\xd8\xff\0",
        b"\0asm\x02\0\0\0",
        b"GIF89b",
        b"\x0a\x0d\x0d\x0a\x08\0\0\0abcd",
    ] {
        assert_eq!(inspect_bytes(input, None).exit_code, 5, "{input:?}");
    }
    let mut pe = sample("header64.pe");
    pe[128] = 0;
    assert_eq!(inspect_bytes(&pe, None).exit_code, 5);
    invalid("pe", &pe, "pe.signature");
    let mut double = sample("header32.pe");
    double[257..263].copy_from_slice(b"ustar\0");
    let r = inspect_bytes(&double, None);
    assert_eq!(r.exit_code, 5);
    assert!(r.data.fields().is_empty());
    let names: Vec<_> = r
        .data
        .detection
        .unwrap()
        .candidates
        .into_iter()
        .map(|c| c.format)
        .collect();
    assert_eq!(names, ["pe", "tar"]);
}

fn le32(bytes: &mut [u8], offset: usize, n: u32) {
    bytes[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
}

#[test]
fn pe32_and_plus_resolve_file_backing_and_certificate_offsets() {
    for (file, kind, arch, width, directory) in [
        ("header32.pe", "PE32", "i386", 4, 248),
        ("header64.pe", "PE32+", "x86_64", 8, 264),
    ] {
        let mut bytes = sample(file);
        le32(&mut bytes, 168, 0x1002);
        le32(&mut bytes, directory + 32, 1024);
        le32(&mut bytes, directory + 36, 16);
        bytes.extend([12, 0, 0, 0, 0, 2, 2, 0, 1, 2, 3, 4, 0, 0, 0, 0]);
        let r = valid("pe", &bytes);
        assert_eq!(value(&r, "header.architecture"), arch);
        assert_eq!(value(&r, "optional.kind"), kind);
        assert_eq!(value(&r, "sections[0].name"), ".data");
        span(&r, "optional.image_base", 184 - width, width);
        span(&r, "entry_point", 514, 1);
        span(&r, "certificates[0].data", 1032, 4);
        le32(&mut bytes, 1024, 17);
        invalid("pe", &bytes, "pe.certificate");
        le32(&mut bytes, 1024, 12);
        le32(&mut bytes, directory - 4, 17);
        invalid("pe", &bytes, "pe.directories");
        le32(&mut bytes, directory - 4, 16);
        le32(&mut bytes, directory + 128 + 20, u32::MAX);
        invalid("pe", &bytes, "pe.section");
    }
}

#[test]
fn pe_imports_exports_and_ordinals_use_section_relative_addresses() {
    let mut bytes = sample("header32.pe");
    bytes[512..].fill(0);
    // A synthetic .data section, image RVA 0x1000, file offset 0x200.
    for (offset, n) in [
        (248, 0x1100),
        (252, 64),
        (256, 0x1000),
        (260, 40),
        (512, 0x1040),
        (524, 0x1060),
        (528, 0x1040),
        (576, 0x1070),
        (580, 0x80000009),
        (780, 0x1060),
        (784, 1),
        (788, 1),
        (792, 1),
        (796, 0x1140),
        (800, 0x1144),
        (804, 0x1148),
        (832, 0x1050),
        (836, 0x1150),
    ] {
        le32(&mut bytes, offset, n);
    }
    bytes[608..616].copy_from_slice(b"lib.dll\0");
    bytes[624..632].copy_from_slice(b"\x12\0hello\0");
    bytes[848..854].copy_from_slice(b"world\0");
    let r = valid("pe", &bytes);
    assert_eq!(value(&r, "imports[0].name"), "lib.dll");
    assert_eq!(value(&r, "imports[0].symbols[0].name"), "hello");
    span(&r, "imports[0].symbols[0].name", 626, 5);
    assert_eq!(value(&r, "imports[0].symbols[1].ordinal"), 9);
    assert_eq!(value(&r, "exports.names[0].name"), "world");
    let r = configured("exe", &bytes, &[("symbol_limit", 1)]);
    assert_eq!(value(&r, "imports[0].symbols_truncated"), true);
    assert!(r.data.get("imports[0].symbols[1]").is_empty());
    bytes[840] = 1;
    invalid("pe", &bytes, "pe.ordinal");
    bytes[840] = 0;
    le32(&mut bytes, 524, 0x2000);
    invalid("pe", &bytes, "pe.import");
}

#[test]
fn wasm_noncanonical_lengths_custom_sections_and_invalid_modules() {
    let bytes = sample("module.wasm");
    let r = valid("wasm", &bytes);
    assert_eq!(value(&r, "section_count"), 5);
    assert_eq!(value(&r, "sections[2].entries[0].name"), "demo");
    assert_eq!(value(&r, "sections[4].name"), "note");
    let mut more = bytes.clone();
    more.extend([0, 0x81, 0x80, 0x80, 0x80, 0, 0]);
    let r = valid("wasm", &more);
    span(&r, "sections[5].size", 43, 5);
    for (suffix, code) in [
        (&[0, 0x80, 0x80, 0x80, 0x80, 0x10][..], "wasm.leb"),
        (&[0, 2, 1, 0xff], "wasm.utf8"),
        (&[3, 1, 0], "wasm.order"),
        (&[3, 2, 1, 0], "wasm.functions"),
        (&[10, 4, 1, 2, 0, 0], "wasm.end"),
        (&[5, 4, 1, 1, 2, 1], "wasm.limits"),
        (&[12, 1, 1], "wasm.data"),
    ] {
        let prefix = if code == "wasm.order" {
            &bytes[..]
        } else {
            &bytes[..8]
        };
        invalid("wasm", &[prefix, suffix].concat(), code);
    }
}

#[test]
fn dns_compressed_names_keep_pointer_and_suffix_locations() {
    let mut bytes = sample("answer.dns");
    let r = valid("dns", &bytes);
    assert_eq!(value(&r, "answers[0].name"), "example.org");
    assert_eq!(value(&r, "answers[0].address"), 0xc0000205u32);
    span(&r, "answers[0].name", 29, 2);
    let ranges = &r.data.get("answers[0].labels")[0].spans;
    assert_eq!(ranges.len(), 2);
    assert_eq!((ranges[1].offset, ranges[1].len), (12, 13));
    // A second name points to a prefix and an already compressed suffix.
    bytes[7] = 2;
    bytes.extend([
        3, b'w', b'w', b'w', 0xc0, 29, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 45,
    ]);
    let r = valid("dns", &bytes);
    assert_eq!(value(&r, "answers[1].name"), "www.example.org");
    assert_eq!(value(&r, "answers[1].rdata.name"), "www.example.org");
    assert_eq!(r.data.get("answers[1].rdata.labels")[0].spans.len(), 4);
    bytes[30] = 29;
    invalid("dns", &bytes, "dns.pointer");
    bytes[30] = 13;
    invalid("dns", &bytes, "dns.label");
    bytes[30] = 12;
    bytes[40] = 3;
    invalid("dns", &bytes, "dns.address");
}

#[test]
fn arp_ethernet_vlan_and_ipv4_padding_do_not_shift_nested_fields() {
    let mut frame = sample("vlan-dns.eth");
    let r = valid("ethernet", &frame);
    assert_eq!(value(&r, "ethernet.dst"), "02:00:00:00:00:01");
    assert_eq!(value(&r, "ethernet.vlans[0].id"), 7);
    assert_eq!(value(&r, "udp.src_port"), 53);
    span(&r, "dns.answers[0].name", 75, 2);
    frame.splice(12..12, [0x88, 0xa8, 0, 42]);
    frame.extend([0; 7]);
    let r = valid("ethernet", &frame);
    assert_eq!(value(&r, "ethernet.vlans[1].id"), 7);
    span(&r, "dns.answers[0].name", 79, 2);
    span(&r, "padding", 95, 7);
    frame[94] ^= 1;
    invalid("ethernet", &frame, "udp.checksum");
    let mut arp = sample("request.arp");
    let mut raw = frame[..12].to_vec();
    raw.extend([8, 6]);
    raw.extend(&arp);
    raw.extend([0; 18]);
    let r = valid("ethernet", &raw);
    assert_eq!(value(&r, "arp.sender_hardware"), "02:00:00:00:00:02");
    assert_eq!(value(&r, "arp.sender_protocol"), 0xc0000201u32);
    span(&r, "arp.padding", 42, 18);
    arp[4] = 0;
    invalid("arp", &arp, "arp.length");
}

#[test]
fn ipv6_extensions_checksum_seed_and_fragment_boundaries() {
    let mut ip = sample("ipv6-udp.bin");
    let r = valid("ipv6", &ip);
    assert_eq!(
        value(&r, "ipv6.src"),
        "2001:0db8:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(value(&r, "ipv6.extensions[0].kind"), "hop-by-hop");
    assert_eq!(value(&r, "dns.answers[0].name"), "example.org");
    span(&r, "udp", 48, 53);
    ip[40] = 60;
    ip[5] += 8;
    ip.splice(48..48, [17, 0, 0, 0, 0, 0, 0, 0]);
    let r = valid("ipv6", &ip);
    span(&r, "udp", 56, 53);
    assert_eq!(value(&r, "ipv6.extensions[1].kind"), "destination");
    ip[62] = 0;
    ip[63] = 0;
    invalid("ipv6", &ip, "udp.required");
    ip[40] = 44;
    ip[51] = 1;
    let r = parse("ipv6", &ip);
    assert_eq!(r.validation_exit(), 5);
    assert!(r.data.get("udp").is_empty());
    span(&r, "fragment", 56, 53);
    ip[41] = 255;
    invalid("ipv6", &ip, "ipv6.extension");
}

#[test]
fn bare_datagrams_and_icmp_checksums_require_the_right_context() {
    let mut udp = sample("segment.udp");
    let r = parse("udp", &udp);
    assert_eq!(r.validation_exit(), 5);
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == "udp.no_pseudoheader")
    );
    udp[6..8].fill(0);
    let r = valid("udp", &udp);
    assert_eq!(value(&r, "checksum_omitted"), true);
    udp[5] = 7;
    invalid("udp", &udp, "udp.length");
    let mut msg = sample("echo.icmp");
    assert_eq!(value(&valid("icmp", &msg), "sequence"), 2);
    msg[8] ^= 1;
    invalid("icmp", &msg, "icmp.checksum");
    let mut ip = sample("ipv6-udp.bin")[..40].to_vec();
    ip[5] = 12;
    ip[6] = 58;
    ip.extend(sample("echo.icmp6"));
    assert_eq!(value(&valid("ipv6", &ip), "icmpv6.identifier"), 1);
    ip[8] ^= 1;
    invalid("ipv6", &ip, "icmp.checksum");
    ip[41] = 4;
    invalid("icmpv6", &ip[40..], "icmp.code");
}

#[test]
fn mbap_read_write_exception_and_ambiguous_frames() {
    fn frame(pdu: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, 18, 0, 0, 0, (pdu.len() + 1) as u8, 1];
        bytes.extend(pdu);
        bytes
    }
    let reply = frame(&[3, 4, 0, 10, 0, 43]);
    let params = [
        ("direction", 3),
        ("request_transaction", 18),
        ("request_unit", 1),
        ("request_count", 2),
    ];
    let r = configured("mbtcp", &reply, &params);
    assert_eq!(r.validation_exit(), 0);
    assert_eq!(value(&r, "registers[1]"), 43);
    let mut wrong = reply.clone();
    wrong[1] = 2;
    assert_eq!(configured("mbtcp", &wrong, &params).exit_code, 3);
    let write = frame(&[16, 0, 8, 0, 1, 2, 1, 2]);
    assert_eq!(value(&valid("modbus-tcp", &write), "registers[0]"), 258);
    let mixed = frame(&[23, 0, 0, 0, 1, 0, 4, 0, 1, 2, 1, 3]);
    assert_eq!(value(&valid("modbus-tcp", &mixed), "registers[0]"), 259);
    assert_eq!(
        value(&valid("modbus-tcp", &frame(&[23, 2, 0, 3])), "kind"),
        "response"
    );
    assert_eq!(
        value(&valid("modbus-tcp", &frame(&[0x83, 2])), "exception_code"),
        2
    );
    let both = frame(&[1, 3, 0, 0, 1]);
    assert_eq!(value(&parse("modbus-tcp", &both), "kind"), "ambiguous");
    for (d, k) in [(1, "request"), (2, "response")] {
        assert_eq!(
            value(
                &configured("modbus-tcp", &both, &[("direction", d)]),
                "kind"
            ),
            k
        );
    }
    invalid("modbus-tcp", &frame(&[5, 0, 0, 1, 2]), "mbtcp.value");
    invalid("modbus-tcp", &frame(&[3, 255, 255, 0, 2]), "mbtcp.quantity");
}

#[test]
fn pcap_timestamp_endianness_cooked_links_and_truncated_captures() {
    let frame = sample("vlan-dns.eth");
    let mut cooked = vec![0; 16];
    cooked[14] = 8;
    cooked.extend(&frame[18..]);
    let mut cooked2 = vec![0; 20];
    cooked2[0] = 8;
    cooked2.extend(&frame[18..]);
    for (link, packet) in [
        (1, &frame[..]),
        (101, &frame[18..]),
        (113, &cooked),
        (276, &cooked2),
    ] {
        let n = packet.len() as u32;
        let mut pc = vec![0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4];
        for k in [0, 0, 65535, link, 1, 999999999, n, n] {
            pc.extend(k.to_be_bytes());
        }
        pc.extend(packet);
        let r = valid("pcap", &pc);
        assert_eq!(value(&r, "header.nanoseconds"), true);
        assert_eq!(value(&r, "packets[0].dns.answers[0].name"), "example.org");
        pc[39] += 1;
        let r = parse("pcap", &pc);
        assert_eq!(r.validation_exit(), 5);
        assert!(r.data.get("packets[0].dns").is_empty());
        pc[28] = 0xff;
        invalid("pcap", &pc, "pcap.time");
    }
}

#[test]
fn capture_failures_stop_at_the_packet_boundary() {
    let normal = sample("dns.pcap");
    let mut data = normal.clone();
    data.extend(&normal[24..]);
    for (at, v, expected) in [
        (58, 0, "ipv4.header"),
        (60, 255, "input.truncated"),
        (116, 29, "dns.pointer"),
    ] {
        let mut corrupt = data.clone();
        corrupt[at] = v;
        let r = invalid("pcap", &corrupt, expected);
        assert_eq!(value(&r, "packet_count"), 2);
        assert_eq!(value(&r, "packets[1].dns.answers[0].name"), "example.org");
        span(&r, "packets[1].dns.answers[0].name", 222, 2);
        let r = configured("pcap", &corrupt, &[("decode_packets", 0)]);
        assert_eq!(r.validation_exit(), 0);
        assert!(r.data.get("packets[0].ethernet").is_empty());
    }
    let r = configured("pcap", &data, &[("packet_limit", 1)]);
    assert_eq!(r.validation_exit(), 5);
    assert_eq!(value(&r, "packet_count"), 1);
    span(&r, "unparsed", 131, 107);
    let r = configured("pcap", &data, &[("decode_dns", 0)]);
    assert!(r.data.get("packets[0].dns").is_empty());
    assert_eq!(value(&r, "packets[1].udp.src_port"), 53);
    // The outer record must never borrow bytes from the following packet.
    data.drain(45..131);
    le32(&mut data, 32, 5);
    le32(&mut data, 36, 5);
    let r = invalid("pcap", &data, "input.truncated");
    assert!(r.data.get("packets[0].ethernet").is_empty());
    assert_eq!(value(&r, "packets[1].ipv4.version"), 4);
}

#[test]
fn pcapng_sections_change_endian_and_number_interfaces_locally() {
    fn block(dst: &mut Vec<u8>, kind: u32, payload: &[u8]) {
        let n = (12 + payload.len() as u32).next_multiple_of(4);
        dst.extend(kind.to_be_bytes());
        dst.extend(n.to_be_bytes());
        dst.extend(payload);
        dst.resize(dst.len().next_multiple_of(4), 0);
        dst.extend(n.to_be_bytes());
    }
    let mut bytes = sample("dns.pcapng");
    let section = bytes.len();
    block(
        &mut bytes,
        0x0a0d0d0a,
        &[
            0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255,
        ],
    );
    block(
        &mut bytes,
        1,
        &[0, 101, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0],
    );
    block(&mut bytes, 1, &[0, 1, 0, 0, 0, 0, 0, 0]);
    let frame = sample("ipv6-udp.bin");
    let mut packet = (frame.len() as u32).to_be_bytes().to_vec();
    packet.extend(&frame);
    block(&mut bytes, 3, &packet);
    let n = bytes.len() - section - 28;
    bytes[section + 16..section + 24].copy_from_slice(&(n as u64).to_be_bytes());
    let r = valid("pcapng", &bytes);
    assert_eq!(value(&r, "packet_count"), 2);
    assert_eq!(value(&r, "blocks[3].little_endian"), false);
    assert_eq!(value(&r, "blocks[4].options[0].tsresol"), 9);
    assert_eq!(value(&r, "blocks[5].interface_id"), 1);
    assert_eq!(value(&r, "blocks[6].linktype"), 101);
    assert_eq!(value(&r, "blocks[6].dns.answers[0].name"), "example.org");
    span(&r, "blocks[6].linktype", 208, 2);
    let mut bad = bytes.clone();
    bad[56] = 1;
    invalid("pcapng", &bad, "pcapng.interface");
    bad = bytes.clone();
    bad[24] ^= 1;
    invalid("pcapng", &bad, "pcapng.trailer");
    bad = bytes.clone();
    bad[section + 23] -= 1;
    invalid("pcapng", &bad, "pcapng.section");
    bytes[52] = 13;
    invalid("pcapng", &bytes, "pcapng.length");
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[test]
fn zip_checks_both_headers_the_directory_and_stored_content() {
    let original = sample("demo.zip");
    let r = valid("zip", &original);
    assert_eq!(value(&r, "entries[0].name"), "readme.txt");
    assert_eq!(value(&r, "entries[0].content_checked"), true);
    span(&r, "entries[0].data", 40, 6);
    for (n, code) in [
        (30, "zip.name"),
        (40, "zip.stored"),
        (14, "zip.sizes"),
        (46, "zip.central"),
        (54, "zip.local"),
    ] {
        let mut bytes = original.clone();
        bytes[n] ^= 1;
        invalid("zip", &bytes, code);
    }
    let mut prefixed = b"container".to_vec();
    prefixed.extend(&original);
    let r = valid("zip", &prefixed);
    span(&r, "prefix", 0, 9);
    span(&r, "entries[0].data", 49, 6);
    let mut zip64 = original[..102].to_vec();
    zip64.extend(b"PK\x06\x06");
    zip64.extend(44u64.to_le_bytes());
    zip64.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for n in [1u64, 1, 56, 46] {
        zip64.extend(n.to_le_bytes());
    }
    zip64.extend(b"PK\x06\x07");
    zip64.extend([0; 4]);
    zip64.extend(102u64.to_le_bytes());
    zip64.extend(1u32.to_le_bytes());
    zip64.extend(&original[102..110]);
    zip64.extend([0xff; 12]);
    zip64.extend([0; 2]);
    let r = valid("zip", &zip64);
    assert_eq!(value(&r, "zip64_end.directory_offset"), 46);
    zip64[106] = 1;
    invalid("zip", &zip64, "zip.zip64");
}

#[test]
fn gzip_checks_optional_header_crc_and_distinguishes_opaque_payloads() {
    let orig = sample("hello.gz");
    let mut data = orig[..10].to_vec();
    data[3] = 0x1e;
    data.extend(b"\x05\0AB\x01\0xname\0note\0");
    let n = data.len();
    data.extend((crc32(&data) as u16).to_le_bytes());
    data.extend(&orig[21..]);
    let r = valid("gzip", &data);
    assert_eq!(value(&r, "header.name"), "name");
    assert_eq!(value(&r, "header.comment"), "note");
    assert_eq!(value(&r, "content_checked"), true);
    data[n] ^= 1;
    invalid("gzip", &data, "gzip.header_crc");
    let mut data = orig.clone();
    data[26] ^= 1;
    invalid("gzip", &data, "gzip.data_crc");
    let r = parse("gzip", &[orig.as_slice(), orig.as_slice()].concat());
    assert_eq!(r.validation_exit(), 5);
    assert_eq!(value(&r, "content_checked"), false);
}

#[test]
fn tar_prefix_base256_and_checksums() {
    let mut bytes = sample("demo.tar");
    bytes[345..348].copy_from_slice(b"dir");
    bytes[124..136].fill(0);
    bytes[124] = 0x80;
    bytes[135] = 6;
    bytes[148..156].fill(b' ');
    let sum: usize = bytes[..512].iter().map(|n| *n as usize).sum();
    bytes[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let r = valid("tar", &bytes);
    assert_eq!(value(&r, "entries[0].path"), "dir/readme.txt");
    assert_eq!(r.data.get("entries[0].path")[0].spans.len(), 2);
    span(&r, "entries[0].data", 512, 6);
    let r = configured("tar", &bytes[..1024], &[("entry_limit", 1)]);
    assert_eq!(r.exit_code, 3);
    bytes[1] ^= 1;
    invalid("tar", &bytes, "tar.checksum");
    bytes[1] ^= 1;
    bytes[2047] = 1;
    invalid("tar", &bytes, "tar.end");
}

#[test]
fn jpeg_recognizes_stuffed_octets_restart_markers_and_missing_end() {
    let mut image = sample("pixel.jpg");
    let i = image.len() - 2;
    image.splice(i..i, [0xff, 0, 8, 0xff, 0xd0, 3, 0xff]);
    let r = valid("jpeg", &image);
    assert_eq!(value(&r, "frame.width"), 1);
    assert_eq!(value(&r, "frame.components[0].horizontal"), 1);
    assert_eq!(value(&r, "segments[4].restart_count"), 1);
    span(&r, "segments[4].entropy_data", 152, 7);
    image.truncate(i);
    invalid("jpeg", &image, "input.truncated");
    image[5] = 1;
    invalid("jpeg", &image, "jpeg.length");
}

#[test]
fn bitmap_orientation_old_headers_and_gif_subblock_chain() {
    let mut bmp = sample("pixel.bmp");
    le32(&mut bmp, 22, u32::MAX);
    let r = valid("bmp", &bmp);
    assert_eq!(value(&r, "dib.height"), -1);
    assert_eq!(value(&r, "dib.top_down"), true);
    assert_eq!(value(&r, "row_stride"), 4);
    le32(&mut bmp, 10, 53);
    invalid("bmp", &bmp, "bmp.offset");
    bmp.drain(18..54);
    bmp.splice(18..18, [1, 0, 1, 0, 1, 0, 24, 0]);
    le32(&mut bmp, 2, 30);
    le32(&mut bmp, 10, 26);
    le32(&mut bmp, 14, 12);
    span(&valid("bmp", &bmp), "pixels", 26, 4);
    let mut gif = sample("pixel.gif");
    gif.splice(19..19, [0x21, 0xfe, 1, b'A', 1, b'B', 0]);
    let r = valid("gif", &gif);
    assert_eq!(value(&r, "blocks[0].sub_block_count"), 2);
    assert_eq!(value(&r, "blocks[0].payload_size"), 2);
    assert_eq!(value(&r, "frame_count"), 1);
    gif.pop();
    invalid("gif", &gif, "gif.trailer");
    gif[21] = 255;
    invalid("gif", &gif, "input.truncated");
}

#[test]
fn riff_byte_order_form_discrimination_and_padding() {
    let mut wav = sample("tone.wav");
    let r = valid("wav", &wav);
    assert_eq!(value(&r, "fmt.sample_rate"), 8000);
    assert_eq!(value(&r, "chunks[1].frame_count"), 4);
    wav[..4].copy_from_slice(b"RIFX");
    for (pos, n) in [
        (4, 4),
        (16, 4),
        (20, 2),
        (22, 2),
        (24, 4),
        (28, 4),
        (32, 2),
        (34, 2),
        (40, 4),
    ] {
        wav[pos..pos + n].reverse();
    }
    assert_eq!(value(&valid("wav", &wav), "fmt.sample_rate"), 8000);
    wav[33] = 1;
    invalid("wav", &wav, "wav.align");
    let mut webp = sample("pixel.webp");
    let r = valid("webp", &webp);
    assert_eq!(value(&r, "image.width"), 1);
    assert_eq!(value(&r, "image.height"), 1);
    webp[20] = 0;
    invalid("webp", &webp, "webp.vp8l");
    webp[20] = 0x2f;
    webp[33] = 1;
    invalid("webp", &webp, "riff.pad");
}

#[test]
fn firmware_blocks_tags_trailers_and_uimage_components() {
    let mut uf = sample("firmware.uf2");
    le32(&mut uf, 8, 0xa000);
    le32(&mut uf, 28, 0x12345678);
    uf[40..48].copy_from_slice(&[8, 0xf7, 0xe9, 0x0b, 0, 16, 0, 0]);
    let r = valid("uf2", &uf);
    assert_eq!(value(&r, "blocks[0].family_id"), 0x12345678);
    assert_eq!(value(&r, "blocks[0].tags[0].value"), 4096);
    uf[40] = 3;
    invalid("uf2", &uf, "uf2.tag");
    le32(&mut uf, 16, 477);
    invalid("uf2", &uf, "uf2.payload");
    uf[510] = 0;
    invalid("uf2", &uf, "uf2.magic");

    let mut image = sample("firmware.uimg");
    image[8] ^= 1;
    invalid("uimage", &image, "uimage.header_crc");
    image[8] ^= 1;
    image[65] ^= 1;
    invalid("uimage", &image, "uimage.data_crc");
    image.truncate(64);
    image[30] = 4;
    let payload = b"\0\0\0\x03\0\0\0\x02\0\0\0\0abc\0de";
    image[4..8].fill(0);
    image[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    image[24..28].copy_from_slice(&crc32(payload).to_be_bytes());
    let header_crc = crc32(&image);
    image[4..8].copy_from_slice(&header_crc.to_be_bytes());
    image.extend(payload);
    let r = valid("uimage", &image);
    span(&r, "components[0].data", 76, 3);
    span(&r, "components[1].data", 80, 2);
}

#[test]
fn dtb_property_names_point_to_strings_and_respect_the_depth_budget() {
    let mut dtb = sample("device.dtb");
    let r = valid("dtb", &dtb);
    assert_eq!(value(&r, "node_count"), 2);
    assert_eq!(value(&r, "tree.properties[0].name"), "compatible");
    assert_eq!(value(&r, "tree.children[0].name"), "uart");
    assert_eq!(value(&r, "tree.children[0].properties[0].text"), "okay");
    span(&r, "tree.properties[0].name", 132, 10);
    let r = inspect(
        &Memory(&dtb),
        Some("dtb"),
        Limits {
            max_depth: 1,
            ..Limits::default()
        },
    );
    assert_eq!(r.exit_code, 6);
    dtb[75] = 18;
    invalid("dtb", &dtb, "dtb.ref");
    dtb[75] = 0;
    dtb[131] = 2;
    invalid("dtb", &dtb, "dtb.end");
    dtb[131] = 9;
    dtb[15] = 90;
    invalid("dtb", &dtb, "dtb.overlap");
}

#[test]
fn pe_overlay_and_zip64_offsets_above_four_gib_use_bounded_reads() {
    // This synthetic source also works on hosts without sparse file support.
    const HIGH: u64 = (5 << 30) + 512;
    struct Sparse {
        data: Vec<u8>,
        at: u64,
        size: u64,
    }
    impl prism::Source for Sparse {
        fn len(&self) -> u64 {
            self.size
        }
        fn read_at(&self, at: u64, dst: &mut [u8]) -> prism::Result<()> {
            let end = prism::core::check_range(at, dst.len() as u64, self.size)?;
            dst.fill(0);
            let lo = at.max(self.at);
            let hi = end.min(self.at + self.data.len() as u64);
            if lo < hi {
                dst[(lo - at) as usize..(hi - at) as usize]
                    .copy_from_slice(&self.data[(lo - self.at) as usize..(hi - self.at) as usize]);
            }
            Ok(())
        }
    }
    let budget = Limits {
        max_read: 128 << 10,
        ..Limits::default()
    };
    let pe = Sparse {
        data: sample("header64.pe"),
        at: 0,
        size: HIGH,
    };
    let r = inspect(&pe, None, budget);
    assert_eq!(r.validation_exit(), 0, "{:?}", r.diagnostics);
    span(&r, "trailing_data", 1024, HIGH - 1024);

    let original = sample("demo.zip");
    let mut data = original[..102].to_vec();
    // 64-bit file offset stored in a ZIP64 extra field.
    data[46 + 30] = 12;
    le32(&mut data, 46 + 42, u32::MAX);
    data.extend([1, 0, 8, 0]);
    data.extend(HIGH.to_le_bytes());
    let end64 = HIGH + data.len() as u64;
    data.extend(b"PK\x06\x06");
    data.extend(44u64.to_le_bytes());
    data.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for n in [1u64, 1, 68, HIGH + 46] {
        data.extend(n.to_le_bytes());
    }
    data.extend(b"PK\x06\x07");
    data.extend([0; 4]);
    data.extend(end64.to_le_bytes());
    data.extend(1u32.to_le_bytes());
    data.extend(&original[102..110]);
    data.extend([255; 12]);
    data.extend([0; 2]);
    let zip = Sparse {
        size: HIGH + data.len() as u64,
        at: HIGH,
        data,
    };
    let r = inspect(&zip, Some("zip"), budget);
    assert_eq!(r.validation_exit(), 0, "{:?}", r.diagnostics);
    assert_eq!(value(&r, "entries[0].local_offset"), HIGH);
    span(&r, "entries[0].data", HIGH + 40, 6);
}
