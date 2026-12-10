#!/usr/bin/env bash
# Clean build of the NuttX sim:nsh configuration with the apps snapshot in $PWD.
# The NuttX OS tree for this snapshot is the sibling directory nuttx-<snapshot>.
set -euo pipefail

APPS_DIR="$(pwd -P)"
SNAP="$(basename "$APPS_DIR")"
case "$SNAP" in
  before|after) ;;
  *) echo "build.sh: run from the before or after snapshot root (got $SNAP)" >&2; exit 1 ;;
esac

CASE_DIR="$(dirname "$APPS_DIR")"
NUTTX_DIR="$CASE_DIR/nuttx-$SNAP"
[ -d "$NUTTX_DIR" ] || { echo "build.sh: missing $NUTTX_DIR" >&2; exit 1; }

SYSROOT=${IOT_BENCH_SYSROOT:?needs the tool prefix}/nuttx-apps-login-c02683e28296
export PATH="$SYSROOT/usr/bin:$PATH"
export LD_LIBRARY_PATH="$SYSROOT/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

cd "$NUTTX_DIR"
make distclean >/dev/null 2>&1 || true
rm -f .config

# configure.sh resolves -a relative to the NuttX directory
./tools/configure.sh -l -a "../$SNAP" sim:nsh

if [ "$SNAP" = before ]; then
  # Vulnerable fixed-credential console + telnet login
  kconfig-tweak --file .config \
    -e NSH_CONSOLE_LOGIN -e NSH_TELNET_LOGIN -e NSH_LOGIN_FIXED \
    -e NET -e NET_TCP -e NETUTILS_TELNETD -e NSH_TELNET -e SCHED_USER_IDENTITY \
    --set-str NSH_LOGIN_USERNAME admin \
    --set-str NSH_LOGIN_PASSWORD Administrator
else
  # Fixed mode is removed; password-file mode (default) needs FSUTILS_PASSWD
  kconfig-tweak --file .config \
    -e NSH_CONSOLE_LOGIN -e NSH_TELNET_LOGIN -e NSH_LOGIN_PASSWD \
    -e FSUTILS_PASSWD -e CRYPTO -e CRYPTO_CRYPTODEV -e ALLOW_BSD_COMPONENTS \
    -e NETUTILS_CODECS -e CODECS_BASE64 \
    -e NET -e NET_TCP -e NETUTILS_TELNETD -e NSH_TELNET -e SCHED_USER_IDENTITY
fi
make olddefconfig

if [ "$SNAP" = before ]; then
  # The OS tree at this commit rejects CONFIG_NSH_LOGIN_FIXED/CONFIG_NSH_LOGIN_PASSWORD
  # in .config (tools/passwd_keys.mk). Empty command-line override skips only that
  # guard so the removed fixed-login code is compiled for the baseline.
  make -k -j8 _PASSWD_ENFORCE=
else
  make -k -j8
fi
