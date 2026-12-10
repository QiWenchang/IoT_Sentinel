#!/usr/bin/env bash
# Build script for CodeQL C/C++ database creation (net-snmp snapshot).
# Run from the snapshot's source root (the directory containing configure).
# Builds the snmplib directory, which contains snmplib/read_config.c.
set -euo pipefail

[ -f configure ] || { echo "build.sh: no configure in $(pwd)" >&2; exit 1; }

# Clean build: distclean if a previous configure left a Makefile.
if [ -f Makefile ]; then
  make distclean || true
fi

./configure --with-defaults --disable-embedded-perl --without-perl-modules \
  --disable-manuals --disable-scripts --disable-mibs --with-mib-modules="" \
  --disable-applications

# Compile the snmplib directory (keep going so every object is attempted).
make -k -j"$(nproc)" -C snmplib || echo "build.sh: make reported errors; checking object files" >&2

if [ ! -f snmplib/read_config.o ]; then
  echo "build.sh: snmplib/read_config.o missing" >&2
  exit 1
fi
echo "build.sh: snmplib built; snmplib/read_config.o present"
