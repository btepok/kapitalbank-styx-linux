#!/usr/bin/env python3
# Points a native Styx DLL at our helper DLLs by renaming entries of its import table.
# The new names have the same length, so this is a plain in-place byte swap.
# usage: rename-imports.py in.dll out.dll old=new [old=new ...]     (names without .dll)
import re, sys

src, dst, pairs = sys.argv[1], sys.argv[2], sys.argv[3:]
data = open(src, "rb").read()
for pair in pairs:
    old, new = pair.split("=")
    assert len(old) == len(new), pair
    pat = re.compile(rb"(?i)(?<![0-9a-z_])" + re.escape(old.encode()) + rb"\.dll\0")
    data, n = pat.subn(new.encode() + b".dll\0", data)
    print(f"  {old}.dll -> {new}.dll: {n}")
open(dst, "wb").write(data)
