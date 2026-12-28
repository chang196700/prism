use prism::*;
use std::{
    io::{Seek, SeekFrom, Write},
    path::PathBuf,
};
struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("prism-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn static_file_cache_checks_generation() {
    let scratch = Scratch::new("pages");
    let file = scratch.write("cross.bin", &[0; 16]);
    let mut w = std::fs::OpenOptions::new().write(true).open(&file).unwrap();
    w.seek(SeekFrom::Start(65535)).unwrap();
    w.write_all(&[1, 2, 3, 4]).unwrap();
    w.flush().unwrap();
    let f = FileSource::open(&file).unwrap();
    let mut bytes = [0; 4];
    f.read_at(65535, &mut bytes).unwrap();
    assert_eq!(bytes, [1, 2, 3, 4]);
    f.read_at(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0; 4]);
    assert!(f.read_at(u64::MAX, &mut bytes).is_err());
    w.set_len(32).unwrap();
    assert_eq!(f.verify().unwrap_err().code, "input.changed");
    assert_eq!(
        f.read_at(65535, &mut bytes).unwrap_err().code,
        "input.changed"
    );
}
#[cfg(feature = "elf")]
#[test]
fn header_on_multi_terabyte_source_only_reads_a_bounded_prefix() {
    use std::cell::Cell;
    struct Huge(Cell<usize>);
    impl Source for Huge {
        fn len(&self) -> u64 {
            1 << 42
        }
        fn read_at(&self, at: u64, out: &mut [u8]) -> Result<()> {
            assert!(at + out.len() as u64 <= PROBE_LIMIT as u64);
            let head = include_bytes!("../../../samples/header64le.elf");
            for (i, b) in out.iter_mut().enumerate() {
                *b = *head.get(at as usize + i).unwrap_or(&0);
            }
            self.0.set(self.0.get() + out.len());
            Ok(())
        }
    }
    let f = Huge(Cell::new(0));
    let r = inspect(&f, None, Limits::default());
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.data.size, 1 << 42);
    assert_eq!(r.data.get("header.entry")[0].value, 0x401000);
    assert!(f.0.get() <= PROBE_LIMIT + 64);
}
#[cfg(feature = "json")]
#[test]
fn bounded_snapshots_and_cancellation() {
    let p = Progress::default();
    let r = Session::monitored(
        Memory(b"[0,1,2]"),
        Reader::Format("json".into()),
        Limits::default(),
        &p,
    );
    assert_eq!(p.fields(), 4);
    assert!(p.read() >= 7);
    assert_eq!(r.get("[2]")[0].value, "2");
    let cancel = Progress::default();
    cancel.cancel();
    let stopped = Session::monitored(Memory(b"[]"), Reader::Auto, Limits::default(), &cancel);
    assert_eq!(stopped.report().exit_code, 9);
    let raw = format!("{}0{}", "[".repeat(130), "]".repeat(130));
    let r = inspect(
        &Memory(raw.as_bytes()),
        Some("json"),
        Limits {
            max_depth: u16::MAX,
            ..Limits::default()
        },
    );
    assert_eq!(r.exit_code, 6);
    let text = format!(r#"{{"key":"{}"}}"#, "a".repeat(8192));
    let r = inspect(
        &Memory(text.as_bytes()),
        Some("json"),
        Limits {
            max_text: 64,
            ..Limits::default()
        },
    );
    assert_eq!(r.exit_code, 6);
    assert_eq!(r.data.status, "limited");
    let fp = inspect_bytes(br#"{"s":"\ud83d\ude03"}"#, Some("json"));
    assert_eq!(fp.data.get("s")[0].value, "😃");
    for s in [
        r#""\uDEAD""#,
        r#""\uD800x""#,
        "01",
        "null false",
        "[0,]",
        "1e+",
        "{}x",
    ] {
        assert_eq!(
            inspect_bytes(s.as_bytes(), Some("json")).exit_code,
            3,
            "{s}"
        );
    }
}
#[cfg(feature = "schema")]
#[test]
fn schema_errors_name_both_data_and_definition() {
    use schema::{Expansion, Schema};
    let src = "frame Packet {\n n u8\n data bytes[n]\n end u8 expect 255\n}";
    let schema = Schema::from_dsl(src).unwrap();
    let reader = Reader::Schema(Box::new(schema));
    let short = reader.analyze(&Memory(b"\x04a"), Limits::default());
    assert_eq!(short.exit_code, 3);
    assert_eq!(short.diagnostics[0].offset, 2);
    assert_eq!(short.diagnostics[0].definition.as_ref().unwrap().line, 3);
    let bad = reader.analyze(&Memory(b"\x01a\x00"), Limits::default());
    assert_eq!(bad.diagnostics[0].definition.as_ref().unwrap().line, 4);
    assert_eq!(bad.diagnostics[0].offset, 2);
    let s=Schema::from_ksy("meta: {id: sample}\nseq: [{id: a, type: u1, valid: 1}]\ninstances:\n  b: {pos: 1,type: u1,valid: 2}").unwrap();
    let lazy = run(&Memory(b"\x01\x02"), &s, Limits::default());
    assert_eq!(lazy.data.validation, "incomplete");
    assert_eq!(lazy.validation_exit(), 5);
    let full = run(
        &Memory(b"\x01\x02"),
        &s.with_expansion(Expansion::All),
        Limits::default(),
    );
    assert_eq!(full.validation_exit(), 0);
}
#[cfg(feature = "schema")]
#[test]
fn indirect_import_changes_and_rule_binding() {
    use schema::Schema;
    let scratch = Scratch::new("imports");
    let root = scratch.write(
        "root.ksy",
        b"meta: {id: root, imports: [head]}\nseq: [{id: hdr, type: head}]\n",
    );
    scratch.write(
        "head.ksy",
        b"meta: {id: head, imports: [unit]}\nseq: [{id: length, type: unit}]\n",
    );
    scratch.write(
        "unit.ksy",
        b"meta: {id: unit}\nseq: [{id: words, type: u1}]\n",
    );
    let first = Schema::load(&root).unwrap();
    let binding = format!(
        "bind compatible {}\nrequire bound: hdr.length.words < 16",
        first.manifest().compatible
    );
    let s = first.with_rule_text("side.prism", &binding).unwrap();
    let r = Reader::Schema(Box::new(s)).analyze(&Memory(&[17]), Limits::default());
    assert_eq!(r.exit_code, 3);
    let def = r.diagnostics[0].definition.as_ref().unwrap();
    assert_eq!(def.line, 2);
    assert!(def.rule);
    assert_eq!(def.source.as_deref(), Some("side.prism"));
    scratch.write(
        "unit.ksy",
        b"meta: {id: unit}\nseq: [{id: words, type: u2be}]\n",
    );
    assert!(
        Schema::load(&root)
            .unwrap()
            .with_rule_text("old.prism", &binding)
            .is_err()
    );
    let bad = scratch.write("bad.ksy", b"meta: {id: bad, imports: [../out]}\n");
    assert!(Schema::load(bad).is_err());
}
#[test]
fn graph_index_handles_bits_holes_and_duplicate_segments() {
    struct Cross;
    impl Parser for Cross {
        fn id(&self) -> &str {
            "cross"
        }
        fn parse(&self, c: &mut Context<'_>) -> Result<()> {
            let n = c.field(
                0,
                "value",
                Span::bits(0, 6, 4, true),
                prism::core::Value::UInt(15),
            )?;
            c.segment(n, Span::bytes(3, 2))?;
            c.segment(n, Span::bytes(3, 1))
        }
    }
    let mut reg = Registry::default();
    reg.register(&Cross).unwrap();
    assert!(reg.register(&Cross).is_err());
    let r = reg.inspect(&Memory(&[255; 5]), Some("cross"), Limits::default());
    assert_eq!(r.data.locate(0, Some(0)).len(), 1);
    assert!(r.data.locate(0, Some(3)).is_empty());
    assert_eq!(r.data.locate(1, Some(7)).len(), 1);
    assert!(r.data.locate(2, None).is_empty());
    assert_eq!(r.data.locate(3, None).len(), 1);
    assert!(r.data.locate(5, None).is_empty());
    assert!(r.data.locate(4, Some(8)).is_empty());
}
#[test]
fn binary_diff_across_chunk_boundary() {
    let a = vec![0; 9000];
    let mut b = vec![0; 9002];
    b[8191] = 22;
    b[8192] = 33;
    let ranges = diff_bytes(&Memory(&a), &Memory(&b), Limits::default()).unwrap();
    assert_eq!((ranges[0].start, ranges[0].end), (8191, 8193));
    assert_eq!((ranges[1].start, ranges[1].end), (9000, 9002));
    assert!(
        diff_bytes(
            &Memory(&a),
            &Memory(&b),
            Limits {
                max_fields: 1,
                ..Limits::default()
            }
        )
        .is_err()
    );
}

#[cfg(feature = "schema")]
#[test]
fn rule_resolution_points_to_the_imported_layout() {
    let scratch = Scratch::new("rules");
    let entry = scratch.write(
        "main.prism",
        b"layout main {\n  import helper\n  call header\n}",
    );
    scratch.write("helper.prism", b"rule header {\n  call absent\n}");
    let err = schema::Schema::load(&entry).unwrap_err();
    assert_eq!(err.file, "helper.prism");
    assert_eq!(err.line, 2);
    assert!(err.message.contains("absent"));
}
