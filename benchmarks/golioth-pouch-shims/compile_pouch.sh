#!/usr/bin/env bash
set -eu
shim_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$shim_dir/../.." && pwd)"
build_name="$(basename "$PWD")"
flags=(-std=gnu11 -I"$shim_dir" -Iinclude -Ilib/pouch_gatt_common/include)
cc "${flags[@]}" -c src/transport/gatt/server_cert_characteristic.c -o "$repo_root/.cache/$build_name-cert.o"
cc "${flags[@]}" -c lib/pouch_gatt_common/packetizer.c -o "$repo_root/.cache/$build_name-packetizer.o"
