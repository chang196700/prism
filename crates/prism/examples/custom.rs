//! Register a user description without the catalog of distributed layouts.
//! cargo run -p prism --no-default-features --features schema --example custom
use prism::{Limits, Memory, Registry, schema::Schema};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = Schema::load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../samples/record.prism"
    ))?;
    let mut registry = Registry::default();
    registry.register(&schema).map_err(|e| e.message)?;
    let sample = Memory(b"PR\x00\x02AB");
    let report = registry.inspect(&sample, None, Limits::default());
    assert_eq!(report.validation_exit(), 0);
    let payload = report.data.get("payload")[0];
    let mut data = [0; 2];
    report
        .data
        .read_field(&sample, payload.id, 0, &mut data)
        .map_err(|e| e.message)?;
    assert_eq!(&data, b"AB");
    let partial = registry.inspect(
        &Memory(b"PR\x00\x02A"),
        Some(schema.entry()),
        Limits::default(),
    );
    assert_eq!(partial.exit_code, 3);
    assert_eq!(partial.data.fields().len(), 2);
    println!("Read {data:02X?} and retained both fields of the truncated record.");
    Ok(())
}
