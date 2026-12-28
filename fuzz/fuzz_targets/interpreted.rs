#![no_main]
use libfuzzer_sys::fuzz_target;
use prism::{
    Limits, Memory, run,
    schema::{Expansion, Schema},
};
use std::sync::LazyLock;

static SCHEMAS: LazyLock<Vec<Schema>> = LazyLock::new(|| {
    [
        "executable/elf",
        "image/png",
        "network/ipv4_packet",
        "network/tcp_segment",
    ]
    .iter()
    .map(|name| {
        Schema::load(format!(
            "{}/../formats/ksy/{name}.ksy",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
        .with_expansion(Expansion::All)
    })
    .collect()
});
fuzz_target!(|data: &[u8]| {
    let l = Limits {
        max_depth: 20,
        max_fields: 4096,
        max_steps: 65000,
        max_read: 1 << 20,
        max_text: 1 << 20,
        max_decoded: 32 << 10,
        max_diagnostics: 32,
    };
    for parser in SCHEMAS.iter() {
        let r = run(&Memory(data), parser, l);
        assert!(r.data.fields().len() <= l.max_fields as usize);
        for n in r
            .data
            .fields()
            .iter()
            .filter(|n| n.kind == "bytes")
            .take(32)
        {
            let mut prefix = [0u8; 8];
            let length = n.byte_len().min(8) as usize;
            if r.exit_code == 0 {
                r.data
                    .read_field(&Memory(data), n.id, 0, &mut prefix[..length])
                    .unwrap();
                let ranges = n.source_ranges(0, length as u64).unwrap();
                assert!(ranges.iter().all(|x| x.end() <= data.len() as u64));
            }
        }
        assert!(
            r.data
                .fields()
                .iter()
                .flat_map(|f| &f.spans)
                .all(|s| s.end() <= data.len() as u64)
        );
    }
});
