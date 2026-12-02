#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_zloader.py — 对源码重编产物做静态验收（纯离线，不碰设备）"""
import os, struct, subprocess, sys, zipfile, hashlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "src", "zloader", "target")
OUT = os.path.join(TARGET, "aarch64-linux-android", "release")
EBPF = os.path.join(TARGET, "bpfel-unknown-none", "release", "zloader-ebpf")
fails = []


def sha(b): return hashlib.sha256(b).hexdigest()


def elf_hdr(b):
    if b[:4] != b"\x7fELF": return None
    return b[4], struct.unpack_from("<H", b, 18)[0]  # class, e_machine


def maps_section(path):
    d = open(path, "rb").read()
    shoff, = struct.unpack_from("<Q", d, 0x28)
    se, sn, sx = struct.unpack_from("<HHH", d, 0x3a)
    sh = lambda i: struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * se)
    st = sh(sx)[4]
    for i in range(sn):
        s = sh(i)
        n = d[st + s[0]:d.index(b"\0", st + s[0])]
        if n == b"maps":
            return d[s[4]:s[4] + s[5]]
    return None


def readelf(path, *args):
    try:
        return subprocess.run(["llvm-readelf", *args, path], capture_output=True, text=True).stdout
    except FileNotFoundError:
        return ""


print("=" * 72)
print("ZLoader 源码重编产物 · 静态验收")
print("=" * 72)

# 0. 产物齐备
BINS = ["zloader", "liblsposed_loader.so", "zl_companion", "zl_scope_sync", "libzygisk_compat.so", "zygiskd"]
data = {}
for f in BINS:
    p = os.path.join(OUT, f)
    if not os.path.isfile(p):
        fails.append(f"缺产物 {f}")
        continue
    data[f] = open(p, "rb").read()
print(f"[0] 产物齐备: {len(data)}/{len(BINS)}  " + ", ".join(f"{f}={len(data[f])}B" for f in data))

# 1. ELF 架构 = ELF64/AArch64 (class=2, machine=183)
print("[1] ELF 架构校验 (期望 ELF64/AArch64 = (2,183))")
for f, b in data.items():
    h = elf_hdr(b)
    ok = h == (2, 183)
    print(f"    {'OK ' if ok else 'BAD'} {f:<26} {h}")
    if not ok: fails.append(f"{f} 架构错误 {h}")

# 2. zloader 内嵌 eBPF maps 段
print("[2] zloader 内嵌 eBPF maps 段")
m = maps_section(EBPF)
assert m, "eBPF maps section 提取失败"
recs = [struct.unpack_from("<7I", m, o) for o in range(0, len(m), 28)]
pid, child = recs[1], recs[2]
print(f"    eBPF maps: {len(m)}B, 记录数={len(recs)}")
print(f"    ZYGOTE_PID      type={pid[0]} max_entries={pid[3]} (期望 9/1024)")
print(f"    ZYGOTE_CHILDREN type={child[0]} max_entries={child[3]} (期望 9/2048)")
if pid[0] != 9 or pid[3] != 1024: fails.append("ZYGOTE_PID 参数不符")
if child[0] != 9 or child[3] != 2048: fails.append("ZYGOTE_CHILDREN 参数不符")
embedded = m in data.get("zloader", b"")
print(f"    maps 段完整内嵌于 zloader: {embedded}")
if not embedded: fails.append("zloader 未内嵌 eBPF maps 段")

# 3. zloader 关键字符串
print("[3] zloader 行为特征字符串")
zl = data.get("zloader", b"")
checks = {
    "stack LR @": (b"stack LR @", 1),
    "继续监听，不退出": ("继续监听，不退出".encode(), 2),
    "旧退出串(应为0)": (b"zygote crashed too many times", 0),
    "参数写回": (b"args write-back", 1),
}
for k, (pat, want) in checks.items():
    n = zl.count(pat)
    ok = (n == want) if k != "参数写回" else (n >= want)
    print(f"    {'OK ' if ok else 'BAD'} {k:<20} ×{n} (期望 {'≥' if k=='参数写回' else ''}{want})")
    if not ok: fails.append(f"zloader 字符串 {k} 不符")

# 4. liblsposed_loader.so 红线
print("[4] liblsposed_loader.so 红线")
lo = data.get("liblsposed_loader.so", b"")
n_def, n_vec = lo.count(b"deferred entry"), lo.count(b"org.matrix.vector.manager")
print(f"    deferred entry ×{n_def} (期望0)  org.matrix.vector.manager ×{n_vec} (期望≥1)")
if n_def: fails.append("loader.so 含 deferred entry")
if n_vec < 1: fails.append("loader.so 缺 Vector 包名")

# 5. zl_scope_sync SQL 特征
print("[5] zl_scope_sync 作用域同步特征")
ss = data.get("zl_scope_sync", b"")
sc = {
    "SQL modules": b"SELECT module_pkg_name FROM modules WHERE enabled = 1",
    "SQL scope": b"SELECT DISTINCT s.app_pkg_name FROM scope s",
    "fallback db": b"modules_config_lsposed.db",
    # v1.3.1 源码明确不做包名过滤（GMS/GSF/vending 照常写入），故不校验 blk gms
    "runtime list": b"/data/adb/zloader-vector/allow.list",
    "summary": b"ZL_SYNC added=",
}
for k, v in sc.items():
    ok = v in ss
    print(f"    {'OK ' if ok else 'BAD'} {k}")
    if not ok: fails.append(f"zl_scope_sync 缺 {k}")

# 6. 符号表 / 调试段
print("[6] 符号Strip审计")
for f in ("zloader", "liblsposed_loader.so", "libzygisk_compat.so"):
    p = os.path.join(OUT, f)
    hdr = readelf(p, "-h")
    symtab = "symtab" in readelf(p, "-S").lower()
    print(f"    {f:<26} symtab={'YES' if symtab else 'no'}  (profile=release strip=symbols)")
    if symtab: fails.append(f"{f} 含 symtab（未 strip）")

# 7. eBPF 目标架构
print("[7] eBPF 字节码架构 (期望 BPF / e_machine=247)")
eb = open(EBPF, "rb").read()
print(f"    eBPF ELF: class={eb[4]} machine={struct.unpack_from('<H', eb, 18)[0]} size={len(eb)}B")
if struct.unpack_from("<H", eb, 18)[0] != 247: fails.append("eBPF 不是 BPF 架构")

print("=" * 72)
for f in BINS:
    if f in data:
        print(f"    {f:<26} sha256={sha(data[f])}")
print(f"    zloader-ebpf               sha256={sha(eb)}")
print("=" * 72)
if fails:
    print("!! 失败项:")
    for x in fails: print("   -", x)
    sys.exit(1)
print("全部静态验收通过")
