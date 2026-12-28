//! Execute pinned KSY descriptions through the interpreter only. No built-in
//! reader is needed to run this test, including for signatures and substreams.
#![cfg(feature = "schema")]
use prism::{
    Context, Limits, Memory, Parser, run,
    schema::{Expansion, Schema, Trace},
};
use serde_json::Value;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

struct Measured<'a> {
    schema: &'a Schema,
    trace: RefCell<Trace>,
}
impl Parser for Measured<'_> {
    fn id(&self) -> &str {
        self.schema.id()
    }
    fn parse(&self, c: &mut Context<'_>) -> prism::Result<()> {
        self.schema.parse_traced(c, &mut self.trace.borrow_mut())
    }
}
#[test]
fn pinned_ksy_read_paths() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let fixtures = root.join("fixtures/ksy");
    let cases: Value =
        serde_json::from_slice(&fs::read(fixtures.join("matrix.json")).unwrap()).unwrap();
    let mut defs = BTreeMap::new();
    let mut declared = BTreeSet::new();
    let mut observed = BTreeMap::<String, Vec<String>>::new();
    let mut assertions = 0;
    let mut mismatches = vec![];
    for case in cases.as_array().unwrap() {
        let key = case["schema"].as_str().unwrap();
        let schema = defs.entry(key).or_insert_with(|| {
            Schema::load(root.join("formats/ksy").join(format!("{key}.ksy")))
                .unwrap()
                .with_expansion(Expansion::All)
        });
        declared.extend(schema.branches());
        let file = case["file"].as_str().unwrap();
        let data = fs::read(fixtures.join(file)).unwrap();
        let measured = Measured {
            schema,
            trace: RefCell::new(Trace::default()),
        };
        let report = run(&Memory(&data), &measured, Limits::default());
        let trace = measured.trace.into_inner();
        assert_eq!(
            report.exit_code,
            0,
            "{file} near {} {:?} {:?}",
            trace.last_field,
            report.diagnostics,
            report.data.fields().last()
        );
        assert_eq!(report.data.usage.lazy_count, 0, "{file}");
        for (name, expected) in case["checks"].as_object().unwrap() {
            let fields = report.data.get(name);
            if fields.len() != 1 {
                mismatches.push(format!(
                    "{file}: {name} expected exactly one field, found {}",
                    fields.len()
                ));
                continue;
            }
            let f = fields[0];
            let r = f.spans[0];
            if f.value != expected[0]
                || expected.get(1).is_some_and(|n| *n != r.offset)
                || expected.get(2).is_some_and(|n| *n != r.len)
            {
                mismatches.push(format!(
                    "{file}: {name} expected {expected}, found {} @ {}+{}",
                    f.value, r.offset, r.len
                ));
            }
            if r.approximate {
                assert!(f.logical.is_some(), "{file} {name} missing logical mapping");
                assert!(report.data.decoded_bytes(f.id).is_some());
            }
            assertions += 1;
        }
        for n in report.data.fields() {
            for span in &n.spans {
                assert!(span.end() <= data.len() as u64, "{file} {}", n.path)
            }
        }
        for branch in trace.branches {
            observed.entry(branch).or_default().push(file.to_owned())
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    let missing = declared
        .iter()
        .filter(|k| !observed.contains_key(*k))
        .cloned()
        .collect::<Vec<_>>();
    println!(
        "{} files, {} field assertions, {} of {} declaration and decision outcomes reached.",
        cases.as_array().unwrap().len(),
        assertions,
        declared.len() - missing.len(),
        declared.len()
    );
    let witness = declared
        .iter()
        .map(|k| {
            let files = observed
                .get(k)
                .map_or_else(|| "unreached".to_owned(), |v| v.join(","));
            format!("{k}\t{files}\n")
        })
        .collect::<String>();
    if let Some(dest) = std::env::var_os("PRISM_COVERAGE_OUT") {
        fs::write(dest, &witness).unwrap()
    } else {
        let expected = fs::read_to_string(fixtures.join("witnesses.tsv")).unwrap();
        assert_eq!(
            expected.replace("\r\n", "\n"),
            witness,
            "regenerate branch witnesses after reviewing fixture changes"
        );
    }
    let impossible = defs
        .values()
        .flat_map(|spec| spec.impossible_negative_positions())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        impossible.len(),
        4,
        "review guards if the pinned descriptions change"
    );
    assert_eq!(
        missing.iter().cloned().collect::<BTreeSet<_>>(),
        impossible,
        "unexpected untested branches: {missing:#?}"
    );
    assert_eq!(declared.len(), 1107);
    assert_eq!(assertions, 222);
}
