#!/usr/bin/env bash
set -eu

# Run from a sparse ESP-IDF checkout; dependencies are supplied explicitly.
# This builds a single host object for static extraction only, never a device image.
deps_root="${1:?fixed dependency checkout required}"
shim_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$shim_dir/../.." && pwd)"
object_path="$repo_root/.cache/esp-idf-$(basename "$PWD").o"

cc -std=gnu11 -D_DEFAULT_SOURCE -DCONFIG_ESP_PROTOCOMM_SUPPORT_SECURITY_VERSION_2=1 \
  -I"$shim_dir" -Icomponents/esp_common/include \
  -Icomponents/protocomm/include/security -Icomponents/protocomm/include/crypto/srp6a \
  -Icomponents/protocomm/proto-c -I"$deps_root/components/protobuf-c/protobuf-c" \
  -I"$deps_root/components/mbedtls/mbedtls/include" \
  -I"$deps_root/components/mbedtls/mbedtls/tf-psa-crypto/include" \
  -I"$deps_root/components/mbedtls/mbedtls/tf-psa-crypto/drivers/builtin/include" \
  -c components/protocomm/src/security/security2.c -o "$object_path"
