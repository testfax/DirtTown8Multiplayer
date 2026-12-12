#!/usr/bin/env bash
set -euo pipefail
sdk=$(realpath "${1:-sdk}")
test -f "$sdk/modloader.h" || { echo "Supply the Mod Loader 2.4.0 SDK folder." >&2; exit 1; }
cd "$(dirname "$0")"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
out=mods/DirtTown8Player
x86_64-w64-mingw32-windres src/DirtTown8Player.rc -O coff -o "$temp/info.o"
x86_64-w64-mingw32-clang++ -std=c++17 -Os -fno-exceptions -fno-rtti -ffreestanding -funwind-tables -Wall -Wextra -Werror -Wno-ignored-attributes -I"$sdk" -shared -nostdlib -Wl,--entry,DllMain,--no-insert-timestamp,--nxcompat,--dynamicbase -s src/DirtTown8Player.cpp "$temp/info.o" -lkernel32 -o "$out/DirtTown8Player.dll"
zip -q -X "$temp/DirtTown8Player.zip" "$out/mod.toml" "$out/DirtTown8Player.dll"
mv "$temp/DirtTown8Player.zip" DirtTown8Player.zip
