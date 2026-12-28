#![no_main]
// Exercise checked decoding of malformed instructions as well as partial
// mutations of valid programs. Normal applications load source descriptions.
use libfuzzer_sys::fuzz_target;
use prism::{Context, Event, Limits, Memory, formats};
use prism_layout::Program;

fn exercise(code: &[u8], bytes: &[u8]) {
    let program = Program::new(code);
    let _ = program.probe(bytes, bytes.len() as u64);
    let limits = Limits {
        max_fields: 64,
        max_steps: 4096,
        max_read: 8192,
        max_diagnostics: 12,
        max_depth: 16,
        ..Limits::default()
    };
    let mut sink = |event: Event<'_>| {
        if let Event::Field(f) = event {
            assert!(f.span.end() <= bytes.len() as u64);
            assert!(f.id > f.parent);
        }
        Ok(())
    };
    let input = Memory(bytes);
    let mut ctx = Context::new(&input, &mut sink, limits);
    let _ = program.read(&mut ctx, &[]);
    assert!(ctx.stats().steps <= limits.max_steps);
}

fuzz_target!(|data: &[u8]| {
    exercise(data, data);
    let Some((&seed, rest)) = data.split_first() else {
        return;
    };
    let entry = &formats::EMBEDDED[seed as usize % formats::EMBEDDED.len()];
    let mut code = entry.bytes().to_vec();
    for triple in rest.chunks_exact(3).take(12) {
        let at = u16::from_le_bytes([triple[0], triple[1]]) as usize % code.len();
        code[at] ^= triple[2];
    }
    exercise(&code, rest);
    if rest.len() >= 2 {
        let n = u16::from_le_bytes([rest[0], rest[1]]) as usize % code.len();
        exercise(&code[..n], rest);
    }
});
