//! cargo run -p prism --example inspect
use prism::{Limits, Memory, Reader, Session};
fn main() -> prism::Result<()> {
    let data = include_bytes!("../../../samples/split.png");
    let session = Session::new(Memory(data), Reader::Auto, Limits::default());
    assert_eq!(session.report().validation_exit(), 0);
    let compressed = session.get("idat")[0];
    let mut bytes = [0u8; 5];
    session.read_field(compressed.id, 3, &mut bytes)?;
    println!("IDAT 3..8 = {bytes:02X?}");
    for r in compressed.source_ranges(3, 5)? {
        println!("original file {}..{}", r.offset, r.end())
    }
    Ok(())
}
