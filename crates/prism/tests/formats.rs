#![cfg(feature = "all")]
use prism::*;
use proptest::prelude::*;
use serde_json::json;
const MACH: &[u8] = include_bytes!("../../../samples/arm64.macho");
const FRAME: &[u8] = include_bytes!("../../../samples/request.rtu");
const PNG: &[u8] = include_bytes!("../../../samples/split.png");
const IP: &[u8] = include_bytes!("../../../samples/ipv4-tcp.bin");
const ELF: &[u8] = include_bytes!("../../../samples/header64le.elf");
const LOG: &[u8] = include_bytes!("../../../samples/log.json");
struct Split<'a>(&'a [u8], &'a [u8]);
impl Source for Split<'_> {
    fn len(&self) -> u64 {
        (self.0.len() + self.1.len()) as u64
    }
    fn read_at(&self, at: u64, dst: &mut [u8]) -> prism::Result<()> {
        prism::core::check_range(at, dst.len() as u64, self.len())?;
        let a = at as usize;
        let n = dst.len().min(self.0.len().saturating_sub(a));
        if n > 0 {
            dst[..n].copy_from_slice(&self.0[a..a + n]);
        }
        let pos = a.saturating_sub(self.0.len());
        let len = dst.len() - n;
        dst[n..].copy_from_slice(&self.1[pos..pos + len]);
        Ok(())
    }
}
#[test]
fn static_matrix() {
    for (fmt, bytes, path, value, at, corrupt) in [
        ("modbus-rtu", FRAME, "quantity", json!(10), 4, 7),
        ("png", PNG, "ihdr.width", json!(1), 16, 29),
        ("elf", ELF, "header.entry", json!(0x401000), 24, 0),
        (
            "mach-o",
            MACH,
            "load_commands[0].sections[0].sectname",
            json!("__const"),
            104,
            0,
        ),
        ("ipv4", IP, "tcp.dst_port", json!(443), 22, 42),
        ("json", LOG, "tags[1]", json!("灯"), 55, 0),
    ] {
        let base = inspect_bytes(bytes, Some(fmt));
        assert_eq!(base.data.format.as_deref(), Some(fmt), "{base:?}");
        assert_eq!(base.validation_exit(), 0, "{:?}", base.diagnostics);
        let node = base.data.get(path)[0];
        assert_eq!(node.value, value);
        assert!(
            base.data.locate(at, None).contains(&node),
            "{path} {:?}",
            node.spans
        );
        for cut in 0..=bytes.len() {
            let (a, b) = bytes.split_at(cut);
            let split = inspect(&Split(a, b), Some(fmt), Limits::default());
            assert_eq!(base.data.fields(), split.data.fields(), "{fmt} cut {cut}");
            assert_eq!(base.data.checks(), split.data.checks());
            assert_eq!(base.data.links(), split.data.links());
            assert_eq!(base.diagnostics, split.diagnostics);
            if cut < bytes.len() {
                let short = inspect_bytes(a, Some(fmt));
                assert_eq!(short.exit_code, 3, "{fmt} short {cut}");
                assert!(!short.diagnostics.is_empty());
                assert_ne!(short.data.validation, "passed");
            }
        }
        let mut changed = bytes.to_owned();
        changed[corrupt] ^= 1;
        let bad = inspect_bytes(&changed, Some(fmt));
        assert_eq!(bad.exit_code, 3, "{fmt}");
        assert!(serde_json::to_value(&bad).unwrap()["diagnostics"][0]["code"].is_string());
        for l in [
            Limits {
                max_fields: 1,
                ..Limits::default()
            },
            Limits {
                max_steps: 0,
                ..Limits::default()
            },
            Limits {
                max_read: 1,
                ..Limits::default()
            },
        ] {
            let bounded = inspect(&Memory(bytes), Some(fmt), l);
            assert_eq!(bounded.exit_code, 6, "{fmt}");
            assert!(bounded.data.fields().len() <= l.max_fields as usize);
        }
    }
}
#[test]
fn structured_queries() {
    let report = inspect_bytes(LOG, Some("json"));
    assert_eq!(report.data.get("tag").len(), 2);
    assert_eq!(
        report.data.get("$.time")[0].value,
        "123456789012345678901234567890"
    );
    let r = inspect_bytes(
        br#"{"a.b":1,"a":{"b":2},"":[],"$":null,"[1]":3}"#,
        Some("json"),
    );
    assert_eq!(r.data.get(r#"["a.b"]"#)[0].value, "1");
    assert_eq!(r.data.get("a.b")[0].value, "2");
    assert_eq!(r.data.get(r#"[""]"#)[0].kind, "array");
    assert_eq!(r.data.get(r#"["$"]"#)[0].kind, "null");
    assert_eq!(r.data.get(r#"["[1]"]"#)[0].value, "3");
    let png = inspect_bytes(PNG, None);
    let stream = png.data.get("idat")[0];
    assert_eq!(stream.spans.len(), 2);
    for pos in [60, 64, 77, 83] {
        assert!(png.data.locate(pos, None).contains(&stream))
    }
    for pos in 65..77 {
        assert!(!png.data.locate(pos, None).contains(&stream))
    }
    let ip = inspect_bytes(IP, Some("ipv4"));
    assert_eq!(
        ip.data.get("ipv4.src")[0].label.as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(
        ip.data.get("ipv4.dst")[0].label.as_deref(),
        Some("198.51.100.2")
    );
    let ihl = ip.data.get("ipv4.ihl")[0];
    assert!(ip.data.locate(0, Some(5)).contains(&ihl));
    assert!(!ip.data.locate(0, Some(3)).contains(&ihl));
    assert_eq!(ip.data.get("tcp.flags.syn")[0].value, true);
}
#[test]
fn variations() {
    for buf in [
        include_bytes!("../../../samples/header32be.elf").as_slice(),
        include_bytes!("../../../samples/header32le.elf").as_slice(),
        include_bytes!("../../../samples/header64be.elf").as_slice(),
        ELF,
    ] {
        let r = inspect_bytes(buf, None);
        assert_eq!(r.validation_exit(), 0);
        assert_eq!(r.data.get("header.entry")[0].value, 0x401000);
    }
    let resp = inspect_bytes(
        include_bytes!("../../../samples/response.rtu"),
        Some("modbus-rtu"),
    );
    assert_eq!(resp.data.get("registers[1]")[0].value, 299);
    let exc = inspect_bytes(
        include_bytes!("../../../samples/exception.rtu"),
        Some("modbus-rtu"),
    );
    assert_eq!(exc.data.get("exception_code")[0].value, 2);
    let tcp = inspect_bytes(&IP[20..], Some("tcp"));
    assert_eq!(tcp.exit_code, 0);
    assert_eq!(tcp.validation_exit(), 5);
    let mut frag = IP.to_vec();
    frag[7] = 1;
    let fr = inspect_bytes(&frag, Some("ipv4"));
    assert!(fr.data.get("tcp").is_empty());
    assert!(fr.diagnostics.iter().any(|x| x.code == "ipv4.fragment"));
}
#[test]
fn manual_only_registry_never_reads_a_prefix() {
    let mut manual = Registry::default();
    manual.register(formats::find("ipv4").unwrap()).unwrap();
    let limits = Limits {
        max_read: 0,
        ..Limits::default()
    };
    let result = manual.probe(&Memory(IP), limits).unwrap();
    assert!(result.candidates.is_empty());
    assert_eq!(result.bytes_examined, 0);
    let result = manual.probe(&Memory(IP), Limits::default()).unwrap();
    assert_eq!(result.bytes_examined, 0);
    assert_eq!(result.unique().unwrap_err().code, "format.unknown");
    assert!(Registry::embedded().probe(&Memory(IP), limits).is_err());
}

#[test]
fn probe_requires_a_distinct_signature() {
    let registry = Registry::embedded();
    for (id, bytes) in [
        ("modbus-rtu", FRAME),
        ("json", LOG),
        ("ipv4", IP),
        ("tcp", &IP[20..]),
    ] {
        assert!(!registry.find(id).unwrap().capabilities().probe);
        let r = inspect_bytes(bytes, None);
        assert_eq!(r.diagnostics[0].code, "format.unknown");
        assert!(r.data.detection.as_ref().unwrap().candidates.is_empty());
        assert!(r.data.fields().is_empty());
        assert_eq!(inspect_bytes(bytes, Some(id)).exit_code, 0);
    }
    for bytes in [
        &b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xff\xff\0\0\xb8\0\0\0"[..],
        &b"1\x03\0\0\0\x0a\xc5\xcd"[..],
        &b"\x89PNGjunk"[..],
        &[0xff],
    ] {
        let r = inspect_bytes(bytes, None);
        assert_eq!(r.exit_code, 5);
        assert_eq!(r.data.status, "needs_selection");
        assert!(r.data.fields().is_empty());
        assert!(r.data.detection.unwrap().candidates.is_empty());
    }
    for (id, bytes) in [("png", PNG), ("elf", ELF), ("mach-o", MACH)] {
        let mut s = Session::preview(Memory(bytes), Limits::default()).unwrap();
        assert_eq!(
            s.report()
                .data
                .detection
                .as_ref()
                .unwrap()
                .unique()
                .unwrap(),
            id
        );
        assert_eq!(s.report().data.status, "needs_selection");
        assert!(s.report().data.fields().is_empty());
        assert!(s.report().diagnostics.is_empty());
        s.select(Reader::Format(id.into())).unwrap();
        let auto = inspect_bytes(bytes, None);
        assert_eq!(auto.exit_code, 0);
        assert_eq!(auto.data.fields(), s.report().data.fields());
    }
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]
    #[test]
    fn arbitrary_binary_inputs(bytes in prop::collection::vec(any::<u8>(),0..1024)) {
        for p in formats::EMBEDDED {
            let r=run(&Memory(&bytes),p,Limits{max_fields:64,max_steps:2048,..Limits::default()});
            for f in r.data.fields(){
                prop_assert!(f.id>f.parent);
                for s in &f.spans{prop_assert!(s.end()<=bytes.len() as u64);}
            }
        }
    }
    #[test]
    fn json_unicode_roundtrip(s in ".{0,512}"){
        let bytes=serde_json::to_vec(&s).unwrap();
        let r=inspect_bytes(&bytes,Some("json"));
        prop_assert_eq!(&r.data.get("$")[0].value,&json!(s));
    }
}
#[test]
fn logical_idat_window_skips_framing() {
    let session = Session::new(Memory(PNG), Reader::Auto, Limits::default());
    let stream = session.get("idat")[0];
    let mut out = [0u8; 5];
    session.read_field(stream.id, 3, &mut out).unwrap();
    assert_eq!(out.as_slice(), [&PNG[63..65], &PNG[77..80]].concat());
    assert_eq!(
        stream.source_ranges(3, 5).unwrap(),
        vec![
            Range::from(Span::bytes(63, 2)),
            Range::from(Span::bytes(77, 3))
        ]
    );
    assert_eq!(stream.logical_offsets(77), vec![5]);
    assert!(stream.logical_offsets(69).is_empty());
    assert!(stream.source_ranges(0, u64::MAX).is_err());
}

#[test]
fn elf_direct_rows_and_extended_counts() {
    enum Selection {
        Header,
        Program(u64),
        Section(u64),
    }
    use Selection::*;
    let bytes = include_bytes!("../../../fixtures/ksy/full64le.elf");
    let read = |bytes: &[u8], selection: Selection| {
        let (mode, i) = match selection {
            Header => (1, 0),
            Program(i) => (2, i),
            Section(i) => (3, i),
        };
        let params = [("selection", mode), ("index", i)];
        let selection = formats::find("elf").unwrap().with_parameters(&params);
        run(
            &Memory(bytes),
            &selection,
            Limits {
                max_read: 256,
                ..Limits::default()
            },
        )
    };
    let header = read(bytes, Header);
    assert_eq!(header.exit_code, 0);
    assert_eq!(header.data.usage.read, 57);
    assert_eq!(header.validation_exit(), 5);
    assert!(header.data.get("section_headers").is_empty());
    let row = read(bytes, Section(7));
    assert_eq!(row.exit_code, 0);
    assert_eq!(row.data.get("section_headers[7].name")[0].value, "demo");
    assert!(row.data.get("section_headers[1]").is_empty());
    assert!(row.data.get("program_headers").is_empty());
    assert_eq!(
        read(bytes, Section(u64::MAX)).diagnostics[0].code,
        "elf.index"
    );
    let ph = read(bytes, Program(1));
    assert_eq!(ph.data.get("program_headers[1].offset").len(), 1);
    assert!(ph.data.get("section_headers").is_empty());
    // ELF64 header extension indices are held in the null section.
    let mut ext = bytes.to_vec();
    let shoff = u64::from_le_bytes(ext[40..48].try_into().unwrap()) as usize;
    let old = |i| u16::from_le_bytes([bytes[i], bytes[i + 1]]);
    ext[shoff + 32..shoff + 40].copy_from_slice(&u64::from(old(60)).to_le_bytes());
    ext[shoff + 40..shoff + 44].copy_from_slice(&u32::from(old(62)).to_le_bytes());
    ext[shoff + 44..shoff + 48].copy_from_slice(&u32::from(old(56)).to_le_bytes());
    ext[56..58].fill(0xff);
    ext[60..62].fill(0);
    ext[62..64].fill(0xff);
    let row = read(&ext, Section(7));
    assert_eq!(row.data.get("section_headers[7].name")[0].value, "demo");
    let sec = shoff + 7 * 64;
    ext[sec + 4..sec + 8].copy_from_slice(&8_u32.to_le_bytes());
    ext[sec + 24..sec + 40].fill(0xff);
    let bss = read(&ext, Section(7));
    assert_eq!(bss.exit_code, 0);
    assert!(bss.data.get("section_headers[7].data").is_empty());
    ext[sec + 4..sec + 8].copy_from_slice(&1_u32.to_le_bytes());
    assert_eq!(read(&ext, Section(7)).exit_code, 3);
}

#[test]
fn modbus_quantity_and_response_boundaries() {
    fn frame(mut p: Vec<u8>) -> Vec<u8> {
        let mut crc = 0xffff_u16;
        for byte in &p {
            crc ^= u16::from(*byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 != 0 { 0xa001 } else { 0 };
            }
        }
        p.extend(crc.to_le_bytes());
        p
    }
    for (quantity, code) in [(0, 3), (1, 0), (125, 0), (126, 3)] {
        let buf = frame(vec![1, 3, 0, 0, 0, quantity]);
        assert_eq!(
            inspect_bytes(&buf, Some("modbus-rtu")).validation_exit(),
            code
        );
    }
    for (count, data_len) in [(1, 1), (2, 1), (2, 4), (6, 4), (250, 252)] {
        let mut buf = vec![1, 3, count];
        buf.resize(3 + data_len, 0);
        let res = inspect_bytes(&frame(buf), Some("modbus-rtu"));
        assert_eq!(res.exit_code, 3);
    }
}

#[test]
fn modbus_direction_and_original_request_context() {
    enum Direction {
        Request,
        Response,
        ReplyTo { unit_id: u8, quantity: u16 },
    }
    use Direction::*;
    let response = include_bytes!("../../../samples/response.rtu");
    let exception = include_bytes!("../../../samples/exception.rtu");
    let read = |bytes: &[u8], reader: Direction| {
        let (direction, unit, count) = match reader {
            Request => (1, 0, 0),
            Response => (2, 0, 0),
            ReplyTo { unit_id, quantity } => (3, u64::from(unit_id), u64::from(quantity)),
        };
        let params = [
            ("direction", direction),
            ("request_unit", unit),
            ("request_count", count),
        ];
        let reader = formats::find("modbus-rtu")
            .unwrap()
            .with_parameters(&params);
        run(&Memory(bytes), &reader, Limits::default())
    };
    assert_eq!(read(FRAME, Request).validation_exit(), 0);
    assert_eq!(read(FRAME, Response).validation_exit(), 3);
    assert_eq!(read(response, Request).validation_exit(), 3);
    assert_eq!(read(exception, Request).validation_exit(), 3);
    for data in [response.as_slice(), exception.as_slice()] {
        assert_eq!(
            read(
                data,
                ReplyTo {
                    unit_id: 1,
                    quantity: 2
                }
            )
            .validation_exit(),
            0
        );
        let wrong = read(
            data,
            ReplyTo {
                unit_id: 2,
                quantity: 2,
            },
        );
        assert_eq!(wrong.diagnostics[0].code, "rtu.reply_unit");
        for cut in 0..data.len() {
            assert_eq!(read(&data[..cut], Response).validation_exit(), 3);
        }
    }
    let wrong = read(
        response,
        ReplyTo {
            unit_id: 1,
            quantity: 10,
        },
    );
    assert_eq!(wrong.diagnostics[0].code, "rtu.reply_count");
    assert_eq!(
        read(
            response,
            ReplyTo {
                unit_id: 1,
                quantity: u16::MAX
            }
        )
        .validation_exit(),
        3
    );
}

#[test]
fn png_chunk_boundaries_and_order() {
    // Move an intact tEXt between two IDATs. All CRCs still match.
    let interrupted = [&PNG[..33], &PNG[52..69], &PNG[33..52], &PNG[69..]].concat();
    let r = inspect_bytes(&interrupted, Some("png"));
    assert_eq!(r.diagnostics.last().unwrap().code, "png.order");
    let mut huge = PNG.to_vec();
    huge[33..37].fill(0xff);
    assert_eq!(
        inspect_bytes(&huge, Some("png")).diagnostics[0].code,
        "png.length"
    );

    let contents = [&PNG[60..65], &PNG[77..84]].concat();
    for cut in 0..=contents.len() {
        let mut file = PNG[..52].to_vec();
        for chunk in [&contents[..cut], &contents[cut..]] {
            let mut crc = flate2::Crc::new();
            crc.update(b"IDAT");
            crc.update(chunk);
            file.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
            file.extend_from_slice(b"IDAT");
            file.extend_from_slice(chunk);
            file.extend_from_slice(&crc.sum().to_be_bytes());
        }
        file.extend_from_slice(&PNG[88..]);
        let r = inspect_bytes(&file, Some("png"));
        assert_eq!(r.validation_exit(), 0);
        let field = r.data.get("idat")[0];
        assert_eq!(field.spans.len(), 2);
        assert_eq!(field.spans[0].len, cut as u64);
        let mut actual = vec![0; contents.len()];
        r.data
            .read_field(&Memory(&file), field.id, 0, &mut actual)
            .unwrap();
        assert_eq!(actual, contents);
        let edges = r.data.relations(field.id).collect::<Vec<_>>();
        assert_eq!(edges.len(), 2);
        for edge in edges {
            assert!(r.data.relations(edge.to).any(|e| e == edge));
        }
    }
}

#[test]
fn tcp_pseudo_header_depends_on_addresses_but_not_ttl() {
    fn header_checksum(ip: &mut [u8]) {
        ip[10..12].fill(0);
        let mut s = ip[..20]
            .chunks_exact(2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]) as u32)
            .sum::<u32>();
        while s > 0xffff {
            s = (s >> 16) + (s & 0xffff)
        }
        ip[10..12].copy_from_slice(&(!(s as u16)).to_be_bytes());
    }
    let mut ip = IP.to_vec();
    ip[8] -= 1;
    header_checksum(&mut ip);
    assert_eq!(inspect_bytes(&ip, Some("ipv4")).validation_exit(), 0);
    ip[15] ^= 1;
    header_checksum(&mut ip);
    let result = inspect_bytes(&ip, Some("ipv4"));
    assert_eq!(result.diagnostics.len(), 1);
    assert_eq!(result.diagnostics[0].code, "tcp.checksum");
    ip[32] = 0x40;
    assert_eq!(
        inspect_bytes(&ip, Some("ipv4"))
            .diagnostics
            .last()
            .unwrap()
            .code,
        "tcp.offset"
    );
}
