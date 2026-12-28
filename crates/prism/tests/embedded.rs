//! Compare build-host compilation, static execution and runtime loading.
#![cfg(all(feature = "all", feature = "schema"))]
use prism::{
    formats,
    schema::{Expansion, Schema},
    *,
};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path};

fn report(mut r: Report) -> Vec<u8> {
    // Location in the distribution differs. Module IDs, exact digests and
    // diagnostic line numbers must still match, as must all field events.
    if let Some(Value::Object(m)) = &mut r.data.schema {
        m.remove("storage");
        m.remove("revision");
        m.remove("description");
    }
    let mut bytes = Vec::new();
    r.export(&mut bytes, Encoding::Json, Projection::Full, None, true)
        .unwrap();
    bytes
}

#[test]
fn catalog_matches_source_for_every_prefix_and_mutation() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let samples = include_str!("../../../fixtures/catalog.tsv")
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<_> = line.split('\t').collect();
            (
                f[0],
                f[1],
                (f[2] != "-").then(|| f[2].parse().unwrap()),
                f[3] == "1",
            )
        });
    assert_eq!(samples.clone().count(), formats::EMBEDDED.len());
    let registry = Registry::embedded();
    assert_eq!(registry.iter().count(), formats::EMBEDDED.len());
    assert!(formats::by_number(0).is_none() && formats::by_number(7).is_none());
    for (id, file, num, auto) in samples.chain([
        ("mach-o", "universal.macho", Some(8), true),
        ("pe", "header64.pe", Some(9), true),
    ]) {
        let entry = formats::find(id).unwrap();
        assert_eq!(entry.number, num);
        if let Some(n) = num {
            assert_eq!(formats::by_number(n).unwrap().id, id);
        }
        assert_eq!(entry.id, id);
        let s = Schema::load(dir.join("formats").join(entry.description)).unwrap();
        assert_eq!(s.layout_bytes().unwrap(), entry.bytes(), "{id} bytecode");
        assert_eq!(s.manifest().exact, entry.exact);
        assert!(s.capabilities().allocation_free);
        assert_eq!(s.capabilities().probe, auto, "{id}");
        assert_eq!(s.capabilities().probe, entry.capabilities().probe);
        assert_eq!(s.capabilities().validate, entry.capabilities().validate);
        for alias in entry.aliases() {
            assert_eq!(registry.find(alias).unwrap().id(), id)
        }
        let local = Reader::Schema(Box::new(s));
        let mut bytes = fs::read(dir.join("samples").join(file)).unwrap();
        let compare = |bytes: &[u8]| {
            let input = Memory(bytes);
            let limits = Limits::default();
            let embedded = inspect(&input, Some(id), limits);
            assert_eq!(
                embedded.data.schema.as_ref().unwrap()["storage"],
                "embedded"
            );
            let external = local.analyze(&input, limits);
            assert!(report(embedded) == report(external), "{id} on {bytes:02x?}");
        };
        for n in 0..=bytes.len() {
            compare(&bytes[..n]);
        }
        for n in 0..bytes.len() {
            bytes[n] ^= 0x80;
            compare(&bytes);
            bytes[n] ^= 0x80;
        }
    }
}

#[test]
fn all_bundled_ksy_roots_match_every_file_fixture() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixtures = root.join("fixtures/ksy");
    let cases: Value =
        serde_json::from_slice(&fs::read(fixtures.join("matrix.json")).unwrap()).unwrap();
    let mut files = BTreeMap::new();
    let mut total = 0;
    for desc in formats::EMBEDDED {
        let Some(key) = desc.ksy else { continue };
        let path = root.join("formats/ksy").join(key);
        files.extend(Schema::package_ksy(&path, root.join("formats/ksy")).unwrap());
        let file = Schema::load(&path).unwrap().with_expansion(Expansion::All);
        let name = format!("@ksy/{}", desc.id);
        let offline = load_schema(&name).unwrap().with_expansion(Expansion::All);
        assert_eq!(offline.manifest().exact, file.manifest().exact);
        let file = Reader::Schema(Box::new(file));
        let offline = Reader::Schema(Box::new(offline));
        let mut examples = 0;
        for case in cases.as_array().unwrap() {
            if case["schema"] != key.strip_suffix(".ksy").unwrap() {
                continue;
            }
            let name = case["file"].as_str().unwrap();
            let input = fs::read(fixtures.join(name)).unwrap();
            let a = file.analyze(&Memory(&input), Limits::default());
            let b = offline.analyze(&Memory(&input), Limits::default());
            assert_eq!(b.exit_code, 0, "{name}: {:?}", b.diagnostics);
            assert!(report(a) == report(b), "mismatch for {name}");
            examples += 1;
        }
        assert!(examples > 0, "no fixture for {name}");
        total += examples;
    }
    // One of the 28 cases uses a test-only schema for additional ICC types.
    assert_eq!(total, 27);
    assert_eq!(files.len(), 10);
    assert_eq!(formats::KSY_FILES.len(), files.len());
    for &(path, text) in formats::KSY_FILES {
        assert_eq!(files[path], text)
    }
    assert!(load_schema("@ksy/not-in-catalog").is_err());
    assert!(load_schema("@ksy/../elf").is_err());
    assert!(load_schema("@ksy/json").is_err());
}

#[test]
fn catalog_names_do_not_trigger_format_specific_execution() {
    let custom = Schema::from_dsl(
        r#"layout png {
      probe high "local marker" if available > 0 && byte(0) == 99
      field root.counter = uint(0,1,0)
      check local.count(last,0) "expected 99" : counter == 99
    }"#,
    )
    .unwrap();
    let mut custom_only = Registry::default();
    custom_only.register(&custom).unwrap();
    let r = custom_only.inspect(&Memory(b"c"), None, Limits::default());
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.data.get("counter")[0].value, 99);
    assert!(r.data.get("signature").is_empty());
    assert!(r.data.schema.is_none());
    let mut mixed = Registry::embedded();
    assert_eq!(
        mixed.register(&custom).unwrap_err().code,
        "format.duplicate"
    );
    let alias = Schema::from_dsl("layout modbus {\nfield root.flag = bits(0,0,1)\n}").unwrap();
    assert!(mixed.register(&alias).is_err());
}

#[test]
fn leading_whitespace_does_not_turn_a_digit_into_a_signature() {
    let mut bytes = vec![b' '; 4095];
    bytes.push(b'8');
    let auto = inspect_bytes(&bytes, None);
    assert_eq!(auto.exit_code, 5);
    assert!(auto.data.detection.unwrap().candidates.is_empty());
    let r = inspect_bytes(&bytes, Some("json"));
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.data.format.as_deref(), Some("json"));
    assert_eq!(r.data.get("$")[0].value, "8");
}
