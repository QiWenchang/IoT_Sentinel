#!/usr/bin/env bash
# Build inadyn with the OpenSSL backend (src/openssl.c, the ssl_open path) for CodeQL.
# Run from the snapshot's source root. Always a clean build; does not build any dependency.
# Dependencies (sysroot-local/inadyn-ssl-8e790b896690):
#   - OpenSSL 1.0.2u (troglobit-era; OpenSSL_1_0_2u tag, static, built into .../openssl102).
#     OpenSSL 3 makes X509_STORE_CTX opaque, so the fix's verify_callback (ctx->current_cert)
#     does not compile against it.
#   - libite v1.6.0 (troglobit/libite tag, 2016-05-13, closest release before the fix commit),
#     built from source into .../prefix. The Ubuntu libite 2.5.1 has no UNUSED() macro that
#     inadyn 2.0.0-beta4 uses in its parameter lists, so it cannot compile the old sources.
#   - libconfuse 3.3 (Ubuntu noble .deb), extracted into .../usr. Its .pc file carries
#     prefix=/usr, hence --define-prefix.
set -euo pipefail

: "${IOT_BENCH_SYSROOT:?needs the dependency prefix}"
SYS="$IOT_BENCH_SYSROOT/inadyn-ssl-8e790b896690"
PREFIX="$SYS/prefix"
OSSL="$SYS/openssl102"
DEPS="$SYS/usr"
DEPS_LIBDIR="$DEPS/lib/x86_64-linux-gnu"

# Clean state: drop all build products and autotools output from a previous run.
if [ -f Makefile ]; then
  make distclean >/dev/null 2>&1 || true
fi
git clean -fdxq

export PKG_CONFIG_PATH="$OSSL/lib/pkgconfig:$PREFIX/lib/pkgconfig:$DEPS_LIBDIR/pkgconfig"
export CPPFLAGS="-I$OSSL/include -I$PREFIX/include -I$DEPS/include"
export LDFLAGS="-L$OSSL/lib -L$PREFIX/lib -L$DEPS_LIBDIR -Wl,-rpath-link,$OSSL/lib:$PREFIX/lib:$DEPS_LIBDIR"

./autogen.sh

./configure --enable-openssl \
  PKG_CONFIG="pkg-config --define-prefix"

# Keep going past a link-only failure so that all object files (including
# src/inadyn-openssl.o) are compiled; the compile step itself must succeed.
make -k -j"$(nproc)" || true

for obj in src/inadyn-openssl.o src/inadyn-main.o src/inadyn-http.o; do
  if [ ! -f "$obj" ]; then
    echo "build.sh: object $obj was not produced" >&2
    exit 1
  fi
done
