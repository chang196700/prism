#!/bin/sh
set -eu
case "$(uname -s)" in
  Darwin) gc=-Wl,-dead_strip ;;
  *) gc=-Wl,--gc-sections ;;
esac
cargo build --locked -p prism-capi --no-default-features --features modbus --profile embedded
cc -std=c11 -Wall -Wextra -Werror -Iinclude "$gc" examples/direct.c \
    target/embedded/libprism_capi.a -o target/direct-smoke
target/direct-smoke
cargo build --locked -p prism-capi
cc -std=c11 -Wall -Wextra -Werror -Iinclude -Ltarget/debug \
    "-Wl,-rpath,$PWD/target/debug" examples/session.c -lprism_capi -o target/session-smoke
target/session-smoke
