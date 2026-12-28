#!/bin/sh
# POSIX builds use the same pinned sources as build.ps1 and build-wasm.ps1.
set -eu
cd "$(dirname "$0")"
mkdir -p build/deps
fetch() {
    file=build/deps/$1
    if [ ! -f "$file" ]; then
        curl --fail --show-error --silent --location --proto '=https' "$2" -o "$file.part"
        mv "$file.part" "$file"
    fi
    if command -v sha256sum >/dev/null; then
        hash=$(sha256sum "$file")
    else
        hash=$(shasum -a 256 "$file")
    fi
    [ "$(printf %s "$hash" | cut -c 1-64 | tr a-f A-F)" = "$3" ] || { echo "Hash mismatch: $file" >&2; exit 1; }
    if [ "$#" -eq 4 ] && [ ! -d "build/deps/$4" ]; then
        tar -xzf "$file" -C build/deps "$4"
    fi
}
mono=https://raw.githubusercontent.com/LoupVaillant/Monocypher/4.0.2/src
fetch monocypher.c "$mono/monocypher.c" 02174117935699D418443C75A558A287DEB06EF8CF7C1ADCED61D9047D2F323D
fetch monocypher.h "$mono/monocypher.h" FCAF6ED771358BB4F40FBA016F6518AE86EC02B1B877D2CC35AD92D3A26FD7B3
fetch z.tar.gz https://codeload.github.com/madler/zlib/tar.gz/refs/tags/v1.3.2 B99A0B86C0BA9360EC7E78C4F1E43B1CBDF1E6936C8FA0F6835C0CD694A495A1 zlib-1.3.2
fetch xml.tar.gz https://codeload.github.com/libexpat/libexpat/tar.gz/refs/tags/R_2_8_1 C999C8E5A345C70C7EBC2E1BCF5F156F98D363243F594660582691DA0F423504 libexpat-R_2_8_1/expat
fetch bearssl-0.6.tar.gz https://www.bearssl.org/bearssl-0.6.tar.gz 6705BBA1714961B41A728DFC5DEBBE348D2966C117649392F8C8139EFC83FF14 bearssl-0.6
out=build/$(uname -s | tr A-Z a-z)
cmake -S . -B "$out" -DCMAKE_BUILD_TYPE=Release
cmake --build "$out" --target lazykdbx --parallel 4
