#![no_main]
use libfuzzer_sys::fuzz_target;
use prism::{Limits, Memory, PROBE_LIMIT, Parser as _, formats, run};

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_fields: 1024,
        max_depth: 24,
        max_steps: 65536,
        max_read: 256 << 10,
        max_text: 64 << 10,
        max_decoded: 64 << 10,
        max_diagnostics: 32,
    };
    if data.len() <= 260 {
        for (id, count) in [("modbus-rtu", 3), ("modbus-tcp", 4)] {
            let Some(reader) = formats::find(id) else {
                continue;
            };
            for direction in [1, 2, 3] {
                let args = [
                    ("direction", direction),
                    ("request_unit", 1),
                    ("request_count", 2),
                    ("request_transaction", 18),
                ];
                let _ = run(
                    &Memory(data),
                    &reader.with_parameters(&args[..count]),
                    limits,
                );
            }
        }
    }
    for p in formats::EMBEDDED {
        let probe = p.probe(&data[..data.len().min(PROBE_LIMIT)], data.len() as u64);
        assert!(p.capabilities().probe || probe.is_none());
        let r = run(&Memory(data), p, limits);
        for n in r.data.fields() {
            assert!(n.id > n.parent);
            assert!(n.spans.iter().all(|s| s.end() <= data.len() as u64));
        }
        if !data.is_empty() {
            let _ = r.data.locate(data.len() as u64 / 2, None);
        }
    }
});
