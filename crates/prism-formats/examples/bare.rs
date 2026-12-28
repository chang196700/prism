//! Link and execution test for one reader without std, alloc or a global allocator.
//! The Cortex-M entry uses the test machine's semihosted exit.
#![cfg_attr(target_os = "none", no_std, no_main)]
use prism_core::{Context, Limits, Memory, Parser};

fn inspect() -> u32 {
    let mut fields = 0;
    let mut samples: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/samples.bin"));
    for reader in prism_formats::EMBEDDED {
        let len = u32::from_le_bytes(samples[..4].try_into().unwrap()) as usize;
        let (bytes, rest) = samples[4..].split_at(len);
        samples = rest;
        if bytes.is_empty() {
            continue;
        }
        let mut sink = |_: prism_core::Event<'_>| Ok(());
        let memory = Memory(core::hint::black_box(bytes));
        let mut c = Context::new(&memory, &mut sink, Limits::default());
        if reader.parse(&mut c).is_err() || c.stats().errors != 0 || c.stats().fields == 0 {
            return 0;
        }
        fields += c.stats().fields;
        let short = Memory(&bytes[..bytes.len() / 2]);
        let mut c = Context::new(&short, &mut sink, Limits::default());
        if reader.parse(&mut c).is_ok() && c.stats().errors == 0 {
            return 0;
        }
        let mut c = Context::new(
            &memory,
            &mut sink,
            Limits {
                max_fields: 1,
                ..Limits::default()
            },
        );
        if !matches!(reader.parse(&mut c), Err(f) if f.kind == prism_core::Category::Limit) {
            return 0;
        }
    }
    fields
}
#[cfg(target_os = "none")]
#[unsafe(no_mangle)]
pub extern "C" fn Reset() -> ! {
    finish(u32::from(core::hint::black_box(inspect()) == 0))
}
#[cfg(target_os = "none")]
fn finish(status: u32) -> ! {
    #[cfg(target_arch = "arm")]
    {
        // ARM semihosting SYS_EXIT_EXTENDED with ADP_Stopped_ApplicationExit.
        let block = [0x20026u32, status];
        // SAFETY: in the MPS2 test VM the debugger trap reads these two words
        // synchronously and terminates the VM. This example has no board I/O.
        unsafe {
            core::arch::asm!("bkpt 0xab", inout("r0") 0x20u32 => _, in("r1") block.as_ptr(), options(nostack));
        }
    }
    let _ = status;
    loop {
        core::hint::spin_loop()
    }
}
#[cfg(target_os = "none")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    finish(2)
}
#[cfg(not(target_os = "none"))]
fn main() {
    assert!(prism_formats::EMBEDDED.is_empty() || inspect() > 0)
}
