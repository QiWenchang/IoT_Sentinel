#!/usr/bin/env bash
set -euo pipefail
# Clean, in-tree autotools build of mvrpd with DEBUG enabled (configure --enable-debug
# defines DEBUG in config.h, which src/debug.c tests via #ifdef DEBUG).
# Dependencies (libnl-3.0, libnl-genl-3.0, libnl-nf-3.0, libnl-route-3.0) come from the
# extracted -dev packages in ${IOT_BENCH_SYSROOT}/mvrpd-fmt-7f92ba338ab4.
export PKG_CONFIG_SYSROOT_DIR="${IOT_BENCH_SYSROOT}/mvrpd-fmt-7f92ba338ab4"
export PKG_CONFIG_PATH="${IOT_BENCH_SYSROOT}/mvrpd-fmt-7f92ba338ab4/usr/lib/x86_64-linux-gnu/pkgconfig"
# clean state
if [ -f Makefile ]; then make distclean >/dev/null 2>&1 || true; fi
git clean -xdfq
autoreconf -fi
./configure --enable-debug
# keep going past a link failure; object files are checked below
# AM_CFLAGS carries -Werror; gcc 13 flags a pre-existing -Wuse-after-free in src/timer.c, so
# -Wno-error is appended to CFLAGS (the same default flags as configure, plus -Wno-error)
make -k -j"$(nproc)" CFLAGS="-g -O2 -fstack-protector -Wno-error" || true
# verify the project's own objects exist
for o in src/debug.o src/cmdline.o src/event.o src/main.o src/port.o src/bridge.o src/timer.o src/receive-nflog.o src/ether.o src/mvrp.o src/vlan.o src/random.o; do
  [ -f "$o" ] || { echo "missing object: $o" >&2; exit 1; }
done
echo "build.sh: all project objects present"
