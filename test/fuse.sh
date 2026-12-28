#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
flags=(-std=gnu11 -Wall -Wextra -Werror -O2)
gcc "${flags[@]}" test/read_gate.c -o build/read_gate
build/read_gate
if pkg-config --exists fuse3; then
    read -ra fuse_flags <<< "$(pkg-config --cflags --libs fuse3)"
else
    lib=$(ldconfig -p | awk '/libfuse3\.so\.[0-9]+ / && !found {print $NF;found=1}')
    fuse_flags=(-Ibuild/fuse-sdk/usr/include/fuse3 "$lib")
fi
gcc "${flags[@]}" -pthread test/fuse_probe.c "${fuse_flags[@]}" -o build/fuse_probe
python3 test/mount_probe.py
