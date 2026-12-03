import dnfile, sys, os
# Neutralise WMI USB watchers (unsupported under wine-mono):
# every call/callvirt to ManagementEventWatcher::Start/Stop -> pop + 4x nop
d = sys.argv[1]
src = os.path.join(d, "StyxTokenManager.exe.orig")
dst = os.path.join(d, "StyxTokenManager.exe")
pe = dnfile.dnPE(src)
data = open(src, "rb").read()
b = bytearray(data)
md = pe.net.mdtables

tokens = set()
for i, mr in enumerate(md.MemberRef.rows, 1):
    try:
        cls = mr.Class.row
        cname = str(getattr(cls, "TypeName", ""))
    except Exception:
        cname = None
    if cname == "ManagementEventWatcher" and mr.Name in ("Start", "Stop"):
        tokens.add((0x0A000000 | i, str(mr.Name)))
print("tokens", [(hex(t), n) for t, n in tokens])

count = 0
for t in md.TypeDef.rows:
    for m in t.MethodList:
        r = m.row
        if not r.Rva:
            continue
        off = pe.get_offset_from_rva(r.Rva)
        hdr = data[off]
        if hdr & 3 == 3:
            fl = int.from_bytes(data[off:off + 2], "little")
            size = int.from_bytes(data[off + 4:off + 8], "little")
            code_off = off + (fl >> 12) * 4
        else:
            size = hdr >> 2
            code_off = off + 1
        body = data[code_off:code_off + size]
        for tok, name in tokens:
            tb = tok.to_bytes(4, "little")
            for op in (0x28, 0x6F):
                pat = bytes([op]) + tb
                i = body.find(pat)
                while i != -1:
                    p = code_off + i
                    b[p:p + 5] = bytes([0x26, 0, 0, 0, 0])  # pop instance; nops
                    count += 1
                    print(f"  {t.TypeName}.{r.Name}: {name} @+{i:#x}")
                    i = body.find(pat, i + 5)
open(dst, "wb").write(b)
print("patched calls:", count)

# Move the HTTP listener 6210 -> 6211; systemd socket-activates 6210 and proxies to it
old = "http://localhost:6210/".encode("utf-16-le"); new = "http://localhost:6211/".encode("utf-16-le")
k = bytes(b).count(old); print("port strings:", k)
b2 = bytes(b).replace(old, new); open(dst, "wb").write(b2)

# Accept any Host header (browser sends Host: localhost:6210): "http://localhost:6211/" -> "http://*:6211/"
# #US heap entry = compressed length byte + UTF-16 + 1 flag byte; shrink in place, rest becomes unreferenced
b3 = bytearray(b2)
o_new = "http://localhost:6211/".encode("utf-16-le")
i = bytes(b3).find(o_new)
assert i > 0 and b3[i-1] == len(o_new) + 1, hex(b3[i-1])
s = "http://*:6211/".encode("utf-16-le")
b3[i-1] = len(s) + 1
b3[i:i+len(s)] = s
b3[i+len(s)] = 0
open(dst, "wb").write(b3); print("prefix -> http://*:6211/")
