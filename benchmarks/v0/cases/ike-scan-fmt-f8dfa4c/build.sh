#!/usr/bin/env bash
# Clean autotools build of the ike-scan snapshot, run from the snapshot source root.
# Workarounds for this 2000s-era tree:
#  - no configure script is committed: it is generated with autoreconf;
#  - md5.c/md5.h are listed in Makefile.am but are absent from this tree, so they are
#    taken from the repository's own history (parent of 582a0155, which still has them).
#    They are untracked build inputs (removed again by the git clean below).
set -euo pipefail

SRC_ROOT="$(pwd)"
cd "${SRC_ROOT}"

# Clean build: drop every untracked/ignored file (previous autoreconf/configure/make output, md5 copies).
git clean -fdxq

git show "582a0155a68bc74f25bfe9c090b6533e3d6c1495^:md5.c" > md5.c
git show "582a0155a68bc74f25bfe9c090b6533e3d6c1495^:md5.h" > md5.h

autoreconf -fi
./configure
# Keep going past a failing link step; the object files are checked below.
make -k -j"$(nproc)" || true

test -f error.o
test -f ike-scan.o
test -f md5.o

# The committed ike-scan binary is overwritten by the link step; restore the tracked file.
git checkout -- ike-scan 2>/dev/null || true
