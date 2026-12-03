#!/bin/bash
# builds crypt3x.def: our own functions + a forwarder for every other export of Wine's crypt32.dll
# usage: gen-def.sh /path/to/wine/x86_64-windows/crypt32.dll > crypt3x.def
set -e
here=$(dirname "$0")
echo "LIBRARY crypt3x.dll"
echo "EXPORTS"
cat "$here/own-exports.txt"
x86_64-w64-mingw32-objdump -p "$1" \
  | awk '/\[Ordinal\/Name Pointer\]/{f=1;next} f&&/^$/{f=0} f&&/^\t\[/{print $NF}' \
  | grep -v -x -e Name -e DllMain \
  | grep -v -x -F -f "$here/own-exports.txt" \
  | sed 's/.*/&=crypt32.&/'
