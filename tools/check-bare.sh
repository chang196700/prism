#!/bin/sh
set -eu
target=thumbv7em-none-eabi
for feature in elf png net ipv4 tcp modbus json macho \
    pe wasm zip gzip tar jpeg bmp gif wav webp ethernet arp ipv6 udp icmp icmpv6 \
    dns pcap pcapng modbus-tcp uf2 dtb uimage; do
    cargo rustc --locked --profile embedded -p prism-formats --example bare \
        --target "$target" --no-default-features --features "$feature" \
        -- -C "link-arg=-T$PWD/tools/mps2.ld"
    echo "Linked $feature for $target without alloc"
    if command -v qemu-system-arm >/dev/null; then
        python3 - "${CARGO_TARGET_DIR:-target}/$target/embedded/examples/bare" <<'PY'
import subprocess
import sys
subprocess.run([
    "qemu-system-arm", "-M", "mps2-an386", "-cpu", "cortex-m4",
    "-nographic", "-monitor", "none", "-serial", "none", "-no-reboot",
    "-semihosting-config", "enable=on,target=native", "-kernel", sys.argv[1],
], check=True, timeout=15)
PY
        echo "Ran $feature on emulated Cortex-M4"
    fi
    cargo rustc --locked -p prism-capi --lib --crate-type staticlib \
        --profile embedded --no-default-features --features "$feature" --target "$target"
    echo "Built $feature C archive for $target without alloc"
done
