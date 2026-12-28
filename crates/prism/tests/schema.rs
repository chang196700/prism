#![cfg(feature = "schema")]
use flate2::{Compression, write::ZlibEncoder};
use prism::{
    schema::{Expansion, Schema},
    *,
};
use std::io::Write;
fn official(path: &str) -> Schema {
    Schema::load(format!("../../formats/ksy/{path}.ksy"))
        .unwrap()
        .with_expansion(Expansion::All)
}
fn read(s: &Schema, b: &[u8]) -> Report {
    let r = run(&Memory(b), s, Limits::default());
    assert_eq!(
        r.exit_code,
        0,
        "{} error {:?} last {:?}",
        s.entry(),
        r.diagnostics,
        r.data.fields().last()
    );
    r
}
const FRAME: &[u8] = b"\xa2AB\xff";
const PNG: &[u8] = include_bytes!("../../../samples/split.png");
const IP: &[u8] = include_bytes!("../../../samples/ipv4-tcp.bin");
const KSY: &str = include_str!("../../../samples/frame.ksy");
const DSL: &str = include_str!("../../../samples/frame.prism");
#[test]
fn two_frontends_one_ir() {
    let a = Schema::from_dsl(DSL).unwrap();
    let b = Schema::from_ksy(KSY).unwrap();
    let r = read(&a, FRAME);
    let t = read(&b, FRAME);
    assert_eq!(r.data.fields(), t.data.fields());
    assert_eq!(r.data.checks(), t.data.checks());
    for (path, n, bit) in [("flags", 10, 0), ("length", 2, 4)] {
        let f = r.data.get(path)[0];
        assert_eq!(f.value, n);
        assert_eq!(f.spans[0].bit, bit);
    }
    assert_eq!(r.data.get("payload")[0].spans[0], Span::bytes(1, 2).into());
    for s in [&a, &b] {
        assert_eq!(run(&Memory(&FRAME[..3]), s, Limits::default()).exit_code, 3);
        assert_eq!(
            run(&Memory(b"\xa2AB\xfe"), s, Limits::default())
                .data
                .validation,
            "failed"
        );
    }
    let err = Schema::from_dsl(&DSL.replace("[length]", "[lenght]")).unwrap_err();
    assert_eq!(err.line, 4);
    assert!(err.message.contains("lenght"));
}
#[test]
fn official_basics() {
    let elf = official("executable/elf");
    for bytes in [
        include_bytes!("../../../samples/header32le.elf").as_slice(),
        include_bytes!("../../../samples/header32be.elf").as_slice(),
        include_bytes!("../../../samples/header64le.elf").as_slice(),
        include_bytes!("../../../samples/header64be.elf").as_slice(),
    ] {
        let r = read(&elf, bytes);
        assert_eq!(r.data.get("header.entry_point")[0].value, 0x401000);
        assert_eq!(r.data.get("header.entry_point")[0].spans[0].offset, 24);
    }
    let png = read(&official("image/png"), PNG);
    assert_eq!(png.data.get("chunks[0].body.keyword")[0].value, "Title");
    assert_eq!(png.data.get("chunks[0].body.text")[0].value, "A");
    assert_eq!(png.data.get("chunks[0].body.text")[0].spans[0].offset, 47);
    let ip = read(&official("network/ipv4_packet"), IP);
    assert_eq!(ip.data.get("body.body.dst_port")[0].value, 443);
    assert_eq!(ip.data.get("version")[0].value, 4);
    assert!(!ip.data.links().is_empty());
    let tcp = read(&official("network/tcp_segment"), &IP[20..]);
    assert_eq!(tcp.data.get("flags.syn")[0].value, true);
    assert_eq!(tcp.data.get("flags.syn")[0].spans[0].bit, 6);
}
fn chunk(kind: &[u8], data: &[u8]) -> Vec<u8> {
    let mut p = PNG[..33].to_vec();
    p.extend((data.len() as u32).to_be_bytes());
    p.extend(kind);
    p.extend(data);
    p.extend([0; 4]);
    p.extend_from_slice(&PNG[52..]);
    p
}
#[test]
fn compressed_text_and_limits() {
    let png = official("image/png");
    let mut z = ZlibEncoder::new(b"K\0\0".to_vec(), Compression::default());
    z.write_all(b"caf\xe9").unwrap();
    let packet = chunk(b"zTXt", &z.finish().unwrap());
    let r = read(&png, &packet);
    let field = r.data.get("chunks[0].body.text.value")[0];
    assert_eq!(field.value, "café");
    assert!(field.spans[0].approximate);
    assert_eq!(field.spans[0].offset, 44);
    assert_eq!(r.data.decoded_bytes(field.id), Some(&b"caf\xe9"[..]));
    let bounded = run(
        &Memory(&packet),
        &png,
        Limits {
            max_decoded: 3,
            ..Limits::default()
        },
    );
    assert_eq!(bounded.exit_code, 6);
    let bad = chunk(b"zTXt", b"K\0\0not-compressed");
    assert_eq!(run(&Memory(&bad), &png, Limits::default()).exit_code, 3);
}
#[test]
fn lazy_and_targeted() {
    let s = Schema::load("../../formats/ksy/network/ipv4_packet.ksy").unwrap();
    let initial = read(&s, IP);
    assert_eq!(initial.data.get("version")[0].kind, "lazy");
    let r = read(
        &s.with_expansion(Expansion::Paths(vec!["version".into()])),
        IP,
    );
    assert_eq!(r.data.get("version")[0].value, 4);
}
#[test]
fn static_rules() {
    let s = Schema::from_ksy(KSY).unwrap();
    let side = "require size: byte_len(payload) == length";
    let inline = format!("{KSY}\n-prism: |\n  {side}\n");
    let attached = Schema::from_ksy(&inline).unwrap();
    let a = read(&attached, FRAME);
    let b = read(&s.with_rule_text("side", side).unwrap(), FRAME);
    assert_eq!(a.data.checks(), b.data.checks());
    let e = attached.with_rule_text("external", side).unwrap_err();
    assert!(e.message.contains("already defined"));
    let s = Schema::from_ksy(KSY).unwrap();
    for mode in ["exact", "normalized", "compatible"] {
        let m = s.manifest();
        let hash = match mode {
            "exact" => &m.exact,
            "normalized" => &m.normalized,
            _ => &m.compatible,
        };
        let rules = format!("bind {mode} {hash}\n{side}");
        let check = |text: &str| {
            Schema::from_ksy(text)
                .unwrap()
                .with_rule_text("side", &rules)
                .is_ok()
        };
        assert!(check(KSY));
        assert_eq!(check(&format!("{KSY}\n# comment")), mode != "exact");
        assert_eq!(
            check(&format!(
                "{KSY}\ninstances:\n  double_length:\n    value: length * 2"
            )),
            mode == "compatible"
        );
        assert!(!check(&KSY.replace("size: length", "size: length * 2")));
    }
}
#[test]
fn untrusted_descriptions() {
    for s in [
        "meta: &x { id: bad }\nseq: [*x]",
        "meta: { id: a, id: b }",
        "meta: { id: test }\nseq: [{size: 4, process: exec}]",
        "meta: { id: test, imports: [../escape] }",
    ] {
        assert!(Schema::from_ksy(s).is_err(), "{s}")
    }
    for (text, exit) in [
        ("meta: {id: x}\nseq: [{size: 0, repeat: eos}]", 7),
        (
            "meta: {id: x}\ninstances: {a: {value: b}, b: {value: a}}",
            7,
        ),
        ("meta: {id: x}\nseq: [{size: '4 / 0'}]", 3),
        ("meta: {id: x}\nseq: [{type: x}]", 6),
    ] {
        let s = Schema::from_ksy(text)
            .unwrap()
            .with_expansion(Expansion::All);
        let r = run(
            &Memory(FRAME),
            &s,
            Limits {
                max_depth: 8,
                ..Limits::default()
            },
        );
        assert_eq!(r.exit_code, exit, "{text}");
    }
}

#[test]
fn computed_png_attachments_keep_raw_or_decoded_source() {
    let bytes = include_bytes!("../../../fixtures/ksy/chunks.png");
    let r = read(&official("image/png"), bytes);
    for (index, expected, decoded) in [(26, b"b".as_slice(), false), (27, b"payload", true)] {
        let f = r.data.get(&format!("chunks[{index}].body.data"))[0];
        assert!(f.computed);
        assert_eq!(f.logical.is_some(), decoded);
        assert_eq!(f.spans[0].approximate, decoded);
        assert_eq!(f.byte_len(), expected.len() as u64);
        let mut data = vec![0; expected.len()];
        r.data
            .read_field(&Memory(bytes), f.id, 0, &mut data)
            .unwrap();
        assert_eq!(data, expected);
        assert!(
            r.data
                .links()
                .iter()
                .any(|edge| edge.from == f.id && edge.relation == "depends_on")
        );
    }
}

#[test]
fn terminated_bytes_retain_storage_but_return_only_value() {
    for (specifier, data, storage, content) in [
        ("size: 5", &b"AB\0zz!"[..], 5, &b"AB"[..]),
        ("eos-error: true", &b"AB\0!"[..], 3, &b"AB"[..]),
        ("eos-error: true", &b"\0!"[..], 1, &b""[..]),
        ("size: 2", &b"AB!"[..], 2, &b"AB"[..]),
    ] {
        let raw = format!(
            "meta: {{id: terminated}}\nseq:\n  - id: name\n    {specifier}\n    terminator: 0\n  - id: tag\n    type: u1\n"
        );
        let schema = Schema::from_ksy(&raw).unwrap();
        let report = read(&schema, data);
        let f = report.data.get("name")[0];
        assert_eq!(f.spans[0].len, storage);
        assert_eq!(report.data.get("tag")[0].value, 33);
        assert_eq!(f.byte_len(), content.len() as u64);
        let mut buf = vec![0u8; content.len()];
        report
            .data
            .read_field(&Memory(data), f.id, 0, &mut buf)
            .unwrap();
        assert_eq!(buf, content);
        assert!(f.logical_offsets(content.len() as u64).is_empty());
        assert!(f.source_ranges(0, content.len() as u64 + 1).is_err());
        assert!(report.data.locate(storage - 1, None).contains(&f));
    }
}

#[test]
fn rule_diagnostics_follow_the_evaluated_operand() {
    let schema = Schema::from_ksy(KSY)
        .unwrap()
        .with_rule_text(
            "quality.rules",
            "require wrong_tail: tail == 10\nrequire short: length == 0 and tail == 0\n",
        )
        .unwrap();
    let r = Reader::Schema(Box::new(schema)).analyze(&Memory(FRAME), Limits::default());
    assert_eq!(r.exit_code, 3);
    for (i, (path, offset)) in [("tail", 3), ("length", 0)].into_iter().enumerate() {
        let d = &r.diagnostics[i];
        let check = r
            .data
            .checks()
            .iter()
            .find(|c| c.rule_index == Some(i as u32))
            .unwrap();
        assert_eq!(d.field, r.data.get(path)[0].id);
        assert_eq!(d.offset, offset);
        assert_eq!(check.field, d.field);
        assert!(!check.passed);
        assert_eq!(
            d.definition.as_ref().unwrap().source.as_deref(),
            Some("quality.rules")
        );
    }
}

#[test]
fn skipped_declarations_cannot_grow_unbounded_interpreter_state() {
    let mut source = String::from(
        "meta: {id: root}\nseq:\n  - {id: rows, type: row, repeat: expr, repeat-expr: 24}\ntypes:\n  row:\n    seq:\n",
    );
    for i in 0..20 {
        source.push_str(&format!(
            "      - {{id: hidden_{i}, type: u1, if: false}}\n"
        ));
    }
    let schema = Schema::from_ksy(&source).unwrap();
    let r = run(
        &Memory(&[]),
        &schema,
        Limits {
            max_fields: 32,
            ..Limits::default()
        },
    );
    assert_eq!(r.exit_code, 6);
    assert!(r.data.fields().len() < 32);
    assert_eq!(
        r.diagnostics[0].message,
        "schema auxiliary state limit reached"
    );
    let ok = read(&schema, &[]);
    assert_eq!(ok.data.fields().len(), 25);
}
