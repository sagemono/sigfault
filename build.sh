#!/bin/sh
set -eu

MODE="${1:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOL="${TOOL:-$HOME/ps3-toolchains/sdk420/host-linux/ppu/bin}"
SDK="${SDK:-$HOME/ps3-toolchains/sdk420/target.sdk475-only/ppu}"
SCETOOL="${SCETOOL:-$HOME/ps3-toolchains/scetool/src/scetool}"
TMP="${TMP:-/tmp/ppubuild-$(id -u)}"

mkdir -p "$TMP/bin" "$TMP/stublib"
if [ ! -x "$TMP/bin/ps3ppuld" ]; then
    cat > "$TMP/bin/ps3ppuld" <<'EOF'
#!/bin/sh
exec wine "$HOME/ps3-toolchains/dl/sdk475/cell/host-win32/sn/bin/ps3ppuld.exe" "$@"
EOF
    chmod +x "$TMP/bin/ps3ppuld"
fi

[ -f "$TMP/stublib/libsupc++.a" ] || ar rcs "$TMP/stublib/libsupc++.a"

DEF=""
[ -n "$MODE" ] && DEF="-DDEFAULT_ARGS=\"$MODE\""



SCR_SRC=""
SCR_LIBS=""
if [ "${SCREEN:-0}" = 1 ]; then
    DEF="$DEF -DWITH_SCREEN"
    SCR_SRC="probe/screen.c"
    SCR_LIBS="-ldbgfont_gcm -lgcm_cmdasm -lgcm_sys_stub -lsysutil_stub -lsysmodule_stub -lio_stub -lfs_stub -lm"
fi

cd "$HERE"
rm -f lv1poc.elf


"$TOOL/ppu-lv2-gcc" -m64 -std=gnu99 ${OPT:--O1} -Wall \
    $DEF ${EXTRADEF:-} \
    -B"$TMP/bin/" -I"$SDK/include" \
    -I"$HERE/erkdump/evilnat" -I"$HERE/erkdump/shim" \
    -L"$SDK/lib" -L"$TMP/stublib" \
    -o lv1poc.elf "${SRC:-probe/probe_metldr2.c}" $SCR_SRC $SCR_LIBS -lfs_stub 2>&1 | grep -v "fixme:" || true
[ -f lv1poc.elf ] || { echo "compile failed" >&2; exit 1; }


"$SCETOOL" -p "$HOME/ps3-toolchains/scetool/PS3/data" \
    -0 SELF -5 APP -1 FALSE -2 00 -3 1010000001000003 -4 01000002 \
    -A 0001000000000000 -6 0004006000000000 \
    -e lv1poc.elf lv1poc.self >/dev/null


echo "built $(strings lv1poc.elf | grep -m1 'build 2026')"
echo "mode  ${MODE:-<none: loader argv only>}"
ls -la lv1poc.self
