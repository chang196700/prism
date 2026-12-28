#!/bin/sh
set -eu
# Use a scratch corpus. Mutation must never change checked-in samples or descriptions.
mkdir -p fuzz/corpus/program fuzz/corpus/embedded fuzz/corpus/descriptions fuzz/corpus/interpreted
cp samples/* fuzz/corpus/embedded/
cp samples/* fuzz/corpus/program/
cp formats/*.prism samples/frame.prism samples/frame.ksy formats/ksy/network/*.ksy fuzz/corpus/descriptions/
cp fixtures/ksy/*.bin fixtures/ksy/*.elf fixtures/ksy/*.png fuzz/corpus/interpreted/
for target in embedded descriptions interpreted program; do
    cargo +nightly fuzz run "$target" -- -runs="${1:-2000}" -max_len=8192 -timeout=10 -rss_limit_mb=1536
done
