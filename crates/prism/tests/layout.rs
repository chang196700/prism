#![cfg(feature = "schema")]
use prism::{schema::Schema, *};

fn load(text: &str) -> Schema {
    Schema::from_dsl(text).unwrap()
}

#[test]
fn portable_fields_use_byte_and_bit_coordinates_and_keep_links() {
    let schema = load(
        r#"layout instrument {
  probe medium "instrument marker" if available > 0 && byte(0) == 0xa2
  field root.header = object(0,3)
  field header.flags = bits(0,0,3)
  field header.count = bits(0,3,5)
  field header.channel = uint(1,2,1)
  check data.size(header,0) "wrong length" : size == 3 + count * 2
  field root.values = array(3,count * 2)
  let i = 0
  while i < count by i {
    field values[i] = uint(3 + 2 * i,2,0)
    link(last,header,"described_by")
    set i = i + 1
  }
}"#,
    );
    let input = b"\xa2\x34\x12\x00\x01\x00\x02";
    let r = run(&Memory(input), &schema, Limits::default());
    assert_eq!(r.validation_exit(), 0);
    assert_eq!(r.data.get("header.channel")[0].value, 0x1234);
    assert_eq!(r.data.get("values[1]")[0].value, 2);
    assert_eq!(r.data.get("header.flags")[0].value, 5);
    assert_eq!(r.data.links().len(), 2);
    assert_eq!(r.data.links()[1].relation, "described_by");
    assert!(r.data.locate(0, Some(5)).iter().any(|n| n.name == "count"));
    assert!(schema.probe(&[], u64::MAX).is_none());
    let r = run(&Memory(&input[..6]), &schema, Limits::default());
    assert_eq!(r.exit_code, 3);
    assert_eq!(r.diagnostics[0].code, "data.size");
    assert_eq!(r.diagnostics[0].message, "wrong length");
    assert_eq!(r.diagnostics[0].definition.as_ref().unwrap().line, 7);
    assert_eq!(r.diagnostics[1].code, "input.truncated");
    assert_eq!(r.data.get("header.channel")[0].value, 0x1234);
}

#[test]
fn invalid_programs_are_rejected_with_locations() {
    for body in [
        "",
        "call missing",
        "import ../bad",
        "probe high \"a\" if true\nimport late\nbounds(0,0)",
        "if true {\nfield root.x = uint(0,1,0)",
        "field root.x = nope(0,1)",
        "set size = 0",
        "let last = 99",
        "param x = 1\nset x = 0",
        "let x = 1\nparam late = 0",
        "let x = absent",
        "let x = _",
        "while true by _ {\n}",
        "let x = read(0)",
        "while true {\n}",
        "let x = 1\nlet x = 2",
        "let x = 1\ncall missing save x,x",
        "let x = 0\nif true {\n} else {\n} else {\n}",
        "let x = 1\nprobe high \"late\" if x",
        "assert check(root,0) \"\" : 1",
        "field root.s = text(0,1)",
        "bounds(0,0)\n}\nrule extra {\nimport x",
        "field root.bad = unknown_native_call(0)",
        "set root = 1",
    ] {
        let error = Schema::from_dsl(&format!("layout invalid {{\n{body}\n}}")).unwrap_err();
        assert!(error.line > 0, "{body} {error:?}");
    }
    let large = "(".repeat(200) + "1" + &")".repeat(200);
    assert!(Schema::from_dsl(&format!("layout depth {{\nlet n = {large}\n}}")).is_err());
    assert!(
        Schema::from_dsl(&format!(
            "layout variables {{\n{}\n}}",
            (0..150)
                .map(|i| format!("let a{i} = {i}"))
                .collect::<Vec<_>>()
                .join("\n")
        ))
        .is_err()
    );
}

#[test]
fn limited_iteration_calls_math_and_user_offsets() {
    for (body, exit, code) in [
        (
            "let i = 0\nwhile true by i {\nset i = i\n}",
            7,
            "layout.progress",
        ),
        (
            "let i = 0\nwhile true by i {\nset i = i + 1\n}",
            6,
            "limit.exceeded",
        ),
        (
            "call again\n}\nrule again {\ncall again",
            6,
            "limit.exceeded",
        ),
        ("let n = 1 / 0", 3, "input.overflow"),
        ("let n = 0xffffffffffffffff + 1", 3, "input.overflow"),
        ("bounds(0,2,1)", 3, "input.truncated"),
        ("field root.zero = uint(0,0,0)", 3, "field.width"),
        ("field root.wide = bits(0,1,64)", 3, "input.truncated"),
        ("link(1,2,\"x\")", 7, "layout.code"),
        ("field root.a = utf8(0,1)", 3, "layout.text"),
        (
            "field root.group = object(0,1)\nsegment(group,0,3)",
            3,
            "input.truncated",
        ),
        ("leave", 7, "layout.code"),
        (
            "if false {\nlet n = 1\n}\nfield root.x = bytes(0,n)",
            7,
            "layout.unset",
        ),
    ] {
        let s = load(&format!("layout limited {{\n{body}\n}}"));
        let r = run(
            &Memory(&[0xff, 0]),
            &s,
            Limits {
                max_steps: 4096,
                ..Limits::default()
            },
        );
        assert_eq!(r.exit_code, exit, "{body} {:?}", r.diagnostics);
        assert_eq!(r.diagnostics[0].code, code, "{body}");
        assert!(r.data.usage.steps <= 4096);
    }
    let s = load(
        "layout branch {\nlet ok = true || (1 / 0)\nlet x = ok ? 42 : byte(123)\ncheck pass(root,0) \"expected\" : x == 42 && (false || true)\n}",
    );
    assert_eq!(
        run(&Memory(&[]), &s, Limits::default()).validation_exit(),
        0
    );
}

#[test]
fn in_memory_imports_do_not_resolve_outside_a_bundle() {
    let main = "meta:\n  id: frame\n  imports: [/network/word]\nseq:\n  - id: a\n    type: word\n";
    let dep = "meta:\n  id: word\nseq:\n  - id: code\n    type: u1\n";
    let files = [("network/frame.ksy", main), ("network/word.ksy", dep)];
    let schema = Schema::from_ksy_bundle("network/frame.ksy", &files).unwrap();
    let r = run(&Memory(b"X"), &schema, Limits::default());
    assert_eq!(r.data.get("a.code")[0].value, 88);
    assert!(Schema::from_ksy_bundle(files[0].0, &files[..1]).is_err());
    assert!(Schema::from_ksy_bundle("missing", &files).is_err());
    for path in [
        "../word.ksy",
        "a\\\\word.ksy",
        "/root.ksy",
        "r:foo.ksy",
        "network/word.ksy",
    ] {
        assert!(
            Schema::from_ksy_bundle(files[1].0, &[files[1], (path, dep)]).is_err(),
            "{path}"
        );
    }
    let bad = main.replace("/network/word", "../word");
    assert!(Schema::from_ksy_bundle(files[0].0, &[(files[0].0, &bad), files[1]]).is_err());
}

#[cfg(feature = "all")]
#[test]
fn bounded_parameters_and_long_tokens() {
    let reader = formats::find("elf").unwrap();
    for args in [&[("typo", 1)][..], &[("index", 1), ("index", 2)][..]] {
        let r = run(
            &Memory(&[]),
            &reader.with_parameters(args),
            Limits::default(),
        );
        assert_eq!(r.diagnostics[0].code, "layout.parameter");
        assert!(r.data.fields().is_empty());
    }
    let raw = format!(r#"["{}","\uD83D\uDE03",1.2345e+09]"#, "a".repeat(2 << 20));
    let r = inspect_bytes(raw.as_bytes(), Some("json"));
    assert_eq!(r.exit_code, 0, "{:?}", r.diagnostics);
    assert_eq!(r.data.get("[1]")[0].value, "😃");
    assert_eq!(r.data.get("[2]")[0].value, "1.2345e+09");
    assert_eq!(r.data.usage.read, raw.len() as u64);
    let deep = format!("{}\"λ\"{}", "[".repeat(96), "]".repeat(96));
    let r = inspect(
        &Memory(deep.as_bytes()),
        Some("json"),
        Limits {
            max_depth: 96,
            ..Limits::default()
        },
    );
    assert_eq!(r.exit_code, 0, "{:?}", r.diagnostics);
}

#[test]
fn layout_literals_and_repeated_conditions_keep_their_meaning() {
    let schema = load(
        r#"layout sample {
  probe high "prefix if present" if available >= 4 && be(0,4) == ' if '
  field root.name = text(0,1,"display as text")
  field root.other = text(0,1,"display as text") as _
}"#,
    );
    assert!(schema.probe(b" if ", 4).is_some());
    let r = run(&Memory(b" if "), &schema, Limits::default());
    assert_eq!(r.exit_code, 0);
    for path in ["name", "other"] {
        assert_eq!(r.data.get(path)[0].value, "display as text");
    }
    let schema = load(
        "layout sample {\n  let i = 0\n  while byte(i) != 0 by i {\n    set i = i + 1\n  }\n  field root.data = bytes(0,i)\n}",
    );
    let r = run(&Memory(&[1]), &schema, Limits::default());
    assert_eq!(r.diagnostics[0].code, "input.truncated");
    assert_eq!(r.diagnostics[0].definition.as_ref().unwrap().line, 3);
}

#[test]
fn portable_calculations_and_rendering_keep_their_wire_spans() {
    let layout = load(
        r#"layout values {
  field root.delta = int(0,2,1)
  field root.raw = number(0,2,delta)
  field root.id = hexstr(0,6,2)
  field root.total = number(0,6,sum8(0,6))
  check values.copy(root,0) "different copies" : same(0,6,6)
  field root.whole = int(0,8,0)
}"#,
    );
    let mut bytes = [0xfe, 0xff, 1, 2, 3, 4].repeat(2);
    let s = run(&Memory(&bytes), &layout, Limits::default());
    assert_eq!(s.validation_exit(), 0, "{:?}", s.diagnostics);
    assert_eq!(s.data.get("delta")[0].value, -2);
    assert_eq!(
        s.data.get("whole")[0].value,
        i64::from_be_bytes(bytes[..8].try_into().unwrap())
    );
    assert_eq!(s.data.get("raw")[0].value, 65534);
    assert!(s.data.get("raw")[0].computed);
    assert_eq!(s.data.get("id")[0].value, "feff:0102:0304");
    assert_eq!(s.data.get("total")[0].value, 519);
    assert_eq!(s.data.get("total")[0].spans[0], Span::bytes(0, 6).into());
    bytes[11] = 0;
    assert_eq!(
        run(&Memory(&bytes), &layout, Limits::default()).exit_code,
        3
    );
    for expr in [
        "hexstr(0,65,0)",
        "int(0,0,1)",
        "number(0,1,same(0,2,11))",
        "number(0,1,sum8(1,12))",
    ] {
        let bad = load(&format!("layout a {{\nfield root.item = {expr}\n}}"));
        assert_eq!(run(&Memory(&bytes), &bad, Limits::default()).exit_code, 3);
    }
    let layout = load("layout long {\nfield root.eq = bool(0,512,same(0,512,512))\n}");
    let mut block = vec![42; 1024];
    block[1023] = 0;
    assert_eq!(
        run(&Memory(&block), &layout, Limits::default())
            .data
            .get("eq")[0]
            .value,
        false
    );
    assert_eq!(
        run(
            &Memory(&block),
            &layout,
            Limits {
                max_read: 1000,
                ..Limits::default()
            }
        )
        .exit_code,
        6
    );
}

#[test]
fn bounded_text_composition_is_explicit_and_byte_preserving() {
    let schema = load(
        r#"layout pieces {
  reset_text()
  append_text(3,3,'.')
  append_text(0,3,'.')
  field root.joined = composed(0,6)
  reset_text()
  append_text(0,3,256)
  append_text(3,3,256)
  field root.plain = composed(0,6)
}"#,
    );
    let r = run(&Memory(b"orgabc"), &schema, Limits::default());
    assert_eq!(r.data.get("joined")[0].value, "abc.org");
    assert_eq!(r.data.get("plain")[0].value, "orgabc");
    assert!(r.data.get("joined")[0].computed);
    let r = run(&Memory(b"\x80rgabc"), &schema, Limits::default());
    assert_eq!(r.data.get("joined")[0].kind, "bytes");
    let long = load("layout example {\nappend_text(0,256,0)\nappend_text(0,0,1)\n}");
    assert_eq!(
        run(&Memory(&[0; 256]), &long, Limits::default()).exit_code,
        6
    );
}

#[test]
fn recovery_stops_at_explicit_record_boundaries_and_keeps_limits() {
    let s = load(
        r#"layout records {
  let i = 0
  field root.rows = array(0,size)
  while i < size by i {
    field rows[i] = object(i,1) as row
    attempt record save i
    set i = i + 1
  }
}
rule record {
  enter
  call part
  leave
}
rule part {
  field row.value = uint(i,1,0)
  set i = i + 10
  assert row.value(row,i - 10) "bad row" : value != 0
  bounds(i - 10,value,i - 9)
  field row.valid = bool(i - 10,1,true) as _
}"#,
    );
    let src = Memory(&[0, 2, 1, 1]);
    let r = run(
        &src,
        &s,
        Limits {
            max_depth: 1,
            ..Limits::default()
        },
    );
    assert_eq!(r.exit_code, 3, "{:?}", r.diagnostics);
    assert_eq!(r.diagnostics.len(), 2);
    assert_eq!(r.diagnostics[0].code, "row.value");
    assert_eq!(r.diagnostics[1].code, "input.truncated");
    assert_eq!(r.data.get("rows[3].valid")[0].value, true);
    for limits in [
        Limits {
            max_fields: 2,
            ..Limits::default()
        },
        Limits {
            max_diagnostics: 1,
            ..Limits::default()
        },
        Limits {
            max_depth: 0,
            ..Limits::default()
        },
    ] {
        assert_eq!(run(&src, &s, limits).exit_code, 6);
    }
    let nested = load(
        "layout a {\nattempt first\n}\nrule first {\nattempt second\n}\nrule second {\nbounds(1,2)\n}",
    );
    assert_eq!(run(&src, &nested, Limits::default()).exit_code, 7);
    let direct =
        load("layout a {\nattempt first\n}\nrule first {\nfield root.outside = uint(6,1,0)\n}");
    assert_eq!(run(&src, &direct, Limits::default()).data.status, "partial");
}
