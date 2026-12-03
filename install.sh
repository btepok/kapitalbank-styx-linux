#!/bin/bash
# Sets up Kapitalbank StyxClient in its own Wine prefix and hooks it to localhost:6210.
# usage: ./install.sh /path/to/styx-client-install-4.0.3.zip   (or the .exe from inside it)
#
# env: STYX_PREFIX  wine prefix to create (default ~/.local/share/wineprefixes/styx,
#                   the systemd units and styx-run assume the default)
#      NO_SYSTEMD=1 only build the prefix, do not install styx-run and the units
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
PREFIX=${STYX_PREFIX:-$HOME/.local/share/wineprefixes/styx}
src=${1:-}
[ -f "$src" ] || { echo "usage: $0 /path/to/styx-client-install-4.0.3.zip"; exit 1; }
src=$(realpath "$src")

say() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

for t in wine wineserver wineboot 7z make python3 dotnet x86_64-w64-mingw32-gcc x86_64-w64-mingw32-objdump; do
    command -v "$t" >/dev/null || die "$t not found, see the packages list in README"
done
python3 -c 'import dnfile' 2>/dev/null || die "python module dnfile not found (pip install --user dnfile)"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

say "unpacking the installer"
exe=$src
if [[ "${src,,}" == *.zip ]]; then
    7z x -y -o"$work/zip" "$src" >/dev/null
    exe=$(find "$work/zip" -iname 'StyxClient-install*.exe' | head -1)
    [ -n "$exe" ] || die "no StyxClient-install*.exe inside the zip"
fi
7z x -y -o"$work/nsis" "$exe" >/dev/null
[ -f "$work/nsis/StyxTokenManager.exe" ] || die "this does not look like the StyxClient installer"
7z x -y -o"$work/ep" "$work/nsis/ePass2003-Setup.exe" >/dev/null
p11=$(find "$work/ep" -name eps2003csp1164.dll | head -1)
[ -n "$p11" ] || die "eps2003csp1164.dll (64 bit PKCS#11 of the token) not found in ePass2003-Setup.exe"

say "building helper DLLs"
make -C "$here" >/dev/null
say "building the StyxCrypto patcher"
DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet build -c Release -v q "$here/patch/cecil-patch" >/dev/null
patcher=$(find "$here/patch/cecil-patch/bin/Release" -name cecil-patch.dll | head -1)
[ -n "$patcher" ] || die "cecil-patch did not build"

say "creating wine prefix $PREFIX"
export WINEPREFIX=$PREFIX WINEDEBUG=-all
mkdir -p "$PREFIX"
wineboot -i >/dev/null 2>&1
wineserver -w
grep -q "Wine Mono" "$PREFIX/system.reg" 2>/dev/null || echo "warning: wine-mono did not get into the prefix, Styx is a .NET app and will not start without it"
app="$PREFIX/drive_c/Program Files (x86)/StyxClient"
sys="$PREFIX/drive_c/windows/system32"

say "copying StyxClient"
mkdir -p "$app"
( cd "$work/nsis" && cp -r ./*.dll ./*.exe ./*.config ./*.dat ./*.db Documentation runtimes x64 Win32 SysWOW64 "$app"/ )
rm -f "$app/ePass2003-Setup.exe" "$app/Uninstall.exe"

# wine-mono wants iconv.dll and some wine builds do not find the mingw one
for f in /usr/x86_64-w64-mingw32/sys-root/mingw/bin/iconv.dll /usr/x86_64-w64-mingw32/bin/iconv.dll /usr/x86_64-w64-mingw32/bin/libiconv-2.dll; do
    [ -f "$f" ] && { cp "$f" "$sys/iconv.dll"; break; }
done

say "installing helper DLLs and patched Styx libraries"
cp "$here"/build/{WinSCshm,bcrypx,ncrypx,crypt3x}.dll "$sys/"
# token PKCS#11: smart card calls go through our winscard shim
python3 "$here/patch/rename-imports.py" "$p11" "$sys/eps2003csp11.dll" WinSCard=WinSCshm
# Styx CNG providers and the crypt32 extension: CNG and crypt32 calls go through our DLLs
cp "$app/x64/StyxCpB.dll" "$sys/StyxCpB.dll"
python3 "$here/patch/rename-imports.py" "$app/x64/StyxCpN.dll" "$sys/StyxCpN.dll" bcrypt=bcrypx ncrypt=ncrypx crypt32=crypt3x
python3 "$here/patch/rename-imports.py" "$app/x64/StyxExt.dll" "$sys/styxext.dll" bcrypt=bcrypx ncrypt=ncrypx crypt32=crypt3x

# managed side
[ -f "$app/StyxCrypto.dll.orig" ] || cp "$app/StyxCrypto.dll" "$app/StyxCrypto.dll.orig"
dotnet "$patcher" "$app/StyxCrypto.dll.orig" "$app/StyxCrypto.dll"
[ -f "$app/StyxTokenManager.exe.orig" ] || cp "$app/StyxTokenManager.exe" "$app/StyxTokenManager.exe.orig"
python3 "$here/patch/patch-styxtokenmanager.py" "$app"

say "registering Styx algorithms (their own SxRegCNG tool)"
( cd "$app/x64" && wine ./SxRegCNG.exe -register 2>/dev/null | grep -c -E "SUCCESS|: OK" | sed 's/^/  registered entries: /' )
wineserver -k 2>/dev/null || true

if [ -z "${NO_SYSTEMD:-}" ]; then
    say "installing styx-run and systemd user units"
    install -D -m 755 "$here/bin/styx-run" "$HOME/.local/bin/styx-run"
    mkdir -p "$HOME/.config/systemd/user"
    cp "$here"/systemd/styx.service "$here"/systemd/styx-proxy.service "$here"/systemd/styx-proxy.socket "$HOME/.config/systemd/user/"
    systemctl --user daemon-reload
    systemctl --user enable --now styx-proxy.socket
fi

say "done"
echo "plug the token in and open the bank site, Styx will pop up and ask for the PIN on the first request"
