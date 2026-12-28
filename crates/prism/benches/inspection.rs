//! A dependency-free smoke benchmark. Run cargo bench -p prism --bench inspection.
//! Values are for the current machine and workload only, not pass/fail thresholds.
use prism::{
    Context, Event, Limits, Memory, Parser, formats, inspect_bytes, run,
    schema::{Expansion, Schema},
};
use std::{hint::black_box, time::Instant};
fn measure<T>(label: &str, mut n: u32, mut f: impl FnMut() -> T) {
    // Short trials on cold cores were dominated by scheduler and clock
    // changes. Calibrate batches before collecting the seven timed samples.
    loop {
        let warm = Instant::now();
        for _ in 0..n {
            black_box(f());
        }
        if warm.elapsed().as_millis() >= 10 || n >= 1_000_000 {
            break;
        }
        n *= 2;
    }
    let mut samples = [0u128; 7];
    for t in &mut samples {
        let start = Instant::now();
        for _ in 0..n {
            black_box(f());
        }
        *t = start.elapsed().as_nanos() / u128::from(n);
    }
    samples.sort_unstable();
    println!("{label:<35}  {:>10} ns/op    median of 7 × {n}", samples[3])
}
fn main() {
    let cases: [(&str, &[u8]); 6] = [
        ("modbus-rtu", include_bytes!("../../../samples/request.rtu")),
        ("ipv4", include_bytes!("../../../samples/ipv4-tcp.bin")),
        ("png", include_bytes!("../../../samples/split.png")),
        ("elf", include_bytes!("../../../fixtures/ksy/full64le.elf")),
        ("mach-o", include_bytes!("../../../samples/universal.macho")),
        ("json", include_bytes!("../../../samples/log.json")),
    ];
    for (name, data) in cases {
        let reader = formats::find(name).unwrap();
        let loops = if matches!(name, "elf" | "mach-o") {
            100
        } else {
            1000
        };
        measure(
            &format!("direct / {name} / {} B", data.len()),
            loops,
            || {
                let mut sink = |v: Event<'_>| {
                    black_box(v);
                    Ok(())
                };
                let input = Memory(black_box(data));
                let mut c = Context::new(&input, &mut sink, Limits::default());
                reader.parse(&mut c).unwrap();
                c.stats()
            },
        );
        measure(
            &format!("report / {name} / {} B", data.len()),
            loops / 5,
            || {
                let r = run(&Memory(black_box(data)), reader, Limits::default());
                assert_eq!(r.exit_code, 0);
                r
            },
        )
    }
    let doc = serde_json::to_vec(&(0..5000).collect::<Vec<_>>()).unwrap();
    measure("JSON array / 5000 values", 15, || {
        inspect_bytes(&doc, Some("json"))
    });
    let report = inspect_bytes(&doc, Some("json"));
    assert_eq!(report.data.get("[3200]").len(), 1);
    measure("indexed path / 5000 values", 5000, || {
        report.data.get(black_box("[3200]"))
    });
    measure("indexed byte / 5000 values", 5000, || {
        report.data.locate(black_box(11000), None)
    });
    let spec = include_str!("../../../samples/frame.ksy");
    let schema = Schema::from_ksy(spec)
        .unwrap()
        .with_expansion(Expansion::All);
    measure("KSY compile / sample", 100, || {
        Schema::from_ksy(black_box(spec)).unwrap()
    });
    measure("KSY static read / sample", 1000, || {
        run(&Memory(b"\xa2AB\xff"), &schema, Limits::default())
    });
}
