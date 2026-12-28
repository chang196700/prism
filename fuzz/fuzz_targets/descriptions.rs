#![no_main]
use libfuzzer_sys::fuzz_target;
use prism::{
    Limits, Memory, run,
    schema::{Expansion, Schema},
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    for parsed in [Schema::from_ksy(s), Schema::from_dsl(s)] {
        let Ok(mut schema) = parsed else { continue };
        schema.set_expansion(Expansion::All);
        let _ = run(
            &Memory(data),
            &schema,
            Limits {
                max_depth: 16,
                max_fields: 256,
                max_steps: 8192,
                max_read: 65536,
                max_text: 65536,
                max_decoded: 65536,
                max_diagnostics: 16,
            },
        );
    }
});
