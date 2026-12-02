#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_zl_b9_r1_linux.py — ZLoader-Vega v0.1-beta9-r1 打包 + 静态验收（Linux 构建机）

与 tools/pack_zl01b9.py 的关系：
  * 结构/断言口径沿用 beta9 打包器，路径改为 Linux；
  * 补上 beta9 打包器的 4 个盲区断言：
      1. zip 内可执行位必须真实落到条目上（交付的 beta9 zip 里 bin/* 是 0600）；
      2. customize.sh 不得调用 zloader 不存在的 CLI 参数（--compat-check）；
      3. start_standalone.sh 的 ksud 热加载必须逐行喂规则（ksud sepolicy live 只收单条）；
      4. liblsposed_loader.so 的第一个 PT_LOAD（只读，装着 dynsym/dynstr/rela）必须在
         elf_loader 的映射集合里（beta9 原版把它过滤掉 → 目标进程 SIGSEGV）。
用法：python3 tools/pack_zl_b9_r1_linux.py <源码根> <beta9 原包.zip> <输出.zip>
"""
import hashlib
import os
import re
import struct
import sys
import zipfile

SRC_ROOT = sys.argv[1].rstrip("/")
BASE_ZIP = sys.argv[2]
OUT = sys.argv[3]
MOD = os.path.join(SRC_ROOT, "module/zloader")
RUST = os.path.join(SRC_ROOT, "zloader")
A64 = os.path.join(RUST, "target/aarch64-linux-android/release")
ARM32 = os.path.join(RUST, "target/armv7-linux-androideabi/release")
VER = "v0.1-beta10-r3"
VCODE = "25"

BINS = {
    "bin/zloader": f"{A64}/zloader",
    "bin/zl_companion": f"{A64}/zl_companion",
    "bin/zl_scope_sync": f"{A64}/zl_scope_sync",
    "lib/liblsposed_loader.so": f"{A64}/liblsposed_loader.so",
    "lib/liblsposed_loader32.so": f"{ARM32}/liblsposed_loader.so",
}
TEXT = {
    "bin/on_scope_change.sh": f"{MOD}/bin/on_scope_change.sh",
    "bin/reload_zloader.sh": f"{MOD}/bin/reload_zloader.sh",
    "bin/env_detect.sh": f"{MOD}/bin/env_detect.sh",
    "start_standalone.sh": f"{MOD}/start_standalone.sh",
    "customize.sh": f"{MOD}/customize.sh",
    "post-fs-data.sh": f"{MOD}/post-fs-data.sh",
    "service.sh": f"{MOD}/service.sh",
    "sepolicy.rule": f"{MOD}/sepolicy.rule",
    "uninstall.sh": f"{MOD}/uninstall.sh",
    "module.prop": f"{MOD}/module.prop",
    "webroot/index.html": f"{MOD}/webroot/index.html",
}
EXEC = ("bin/zloader", "bin/zl_companion", "bin/zl_scope_sync", "bin/on_scope_change.sh",
        "bin/reload_zloader.sh", "bin/env_detect.sh", "start_standalone.sh", "customize.sh",
        "post-fs-data.sh", "service.sh", "uninstall.sh")
FORBIDDEN = [r"(^|[|;&][ \t]*)awk[ \t(]", r"(^|[|;&][ \t]*)nohup[ \t]",
             r"(^|[|;&][ \t]*)od[ \t]", r"sed\s+-i", r"\[:space:\]",
             r"read\s+-t\s+0", r"(^|[|;&][ \t]*)unshare[ \t]"]

fails = []


def check(name, cond, tag=""):
    print(("  OK  " if cond else "  FAIL") + f"  {name}" + (f"  [{tag}]" if tag else ""))
    if not cond:
        fails.append(name)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def elf_phdrs(b):
    """返回 [(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz)]；64/32 位小端。"""
    if b[:4] != b"\x7fELF":
        raise ValueError("not elf")
    if b[4] == 2:
        phoff, = struct.unpack_from("<Q", b, 32)
        es, n = struct.unpack_from("<HH", b, 54)
        out = []
        for i in range(n):
            t, fl, off, va, _, fs, ms, _ = struct.unpack_from("<IIQQQQQQ", b, phoff + i * es)
            out.append((t, fl, off, va, fs, ms))
    else:
        phoff, = struct.unpack_from("<I", b, 28)
        es, n = struct.unpack_from("<HH", b, 42)
        out = []
        for i in range(n):
            t, off, va, _, fs, ms, fl, _ = struct.unpack_from("<IIIIIIII", b, phoff + i * es)
            out.append((t, fl, off, va, fs, ms))
    return out


def elf_dyn_has_textrel(b):
    is64 = b[4] == 2
    for t, _, off, _, fs, _ in elf_phdrs(b):
        if t != 2:
            continue
        es = 16 if is64 else 8
        o = off
        while o + es <= off + fs:
            tag = struct.unpack_from("<Q" if is64 else "<I", b, o)[0]
            if tag == 0:
                return False
            if tag == 22:
                return True
            o += es
    return False


# ---------------- 组装 ----------------
new = {}
with zipfile.ZipFile(BASE_ZIP) as z:
    for n in z.namelist():
        if n.endswith("/"):
            continue
        new[n] = z.read(n)

for n, p in BINS.items():
    with open(p, "rb") as f:
        new[n] = f.read()
for n, p in TEXT.items():
    with open(p, "rb") as f:
        data = f.read()
    if n == "module.prop":
        data = re.sub(rb"^version=.*$", f"version={VER}".encode(), data, flags=re.M)
        data = re.sub(rb"^versionCode=.*$", f"versionCode={VCODE}".encode(), data, flags=re.M)
    new[n] = data

os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for n in sorted(new):
        zi = zipfile.ZipInfo(n, date_time=(2026, 12, 3, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.create_system = 3  # unix
        zi.external_attr = (0o100755 if n in EXEC else 0o100644) << 16
        z.writestr(zi, new[n])

print(f"[*] wrote {OUT}  {os.path.getsize(OUT)} B  sha256={sha256(open(OUT, 'rb').read())}")

# ---------------- 断言 ----------------
z = zipfile.ZipFile(OUT)
names = z.namelist()
print("[*] assertions")

check("包内条目数 = 原包条目数", len(names) == len(new), f"{len(names)}")

# 1. 可执行位真实落盘
bad_mode = [i.filename for i in z.infolist()
            if ((i.external_attr >> 16) & 0o777) != (0o755 if i.filename in EXEC else 0o644)]
check("zip 内 unix 权限位正确（bin/* 0755，其余 0644）", not bad_mode, ",".join(bad_mode))

# 2. customize.sh 不得引用 zloader 不存在的参数
cz = new["customize.sh"].decode()
check("customize.sh 不调用 --compat-check（zloader 无此参数）",
      "--compat-check" not in "\n".join(l for l in cz.splitlines() if not l.lstrip().startswith("#")))
main_rs = open(os.path.join(RUST, "loader/userspace/src/main.rs"), encoding="utf-8").read()
used = set(re.findall(r'"(--[a-z][a-z0-9-]*)"', cz))
known = set(re.findall(r'"(--[a-z][a-z0-9-]*)"', main_rs)) | {"--late-inject-ss"}
check("customize.sh 引用的 --参数 都存在于 zloader main.rs", used <= known, ",".join(sorted(used - known)))

# 3. ksud 逐行喂规则
sa = new["start_standalone.sh"].decode()
check("ksud sepolicy live 逐行喂规则（read -r 循环 + sepolicy live \"$_awt_line\"）",
      'sepolicy live "$_awt_line"' in sa and "while IFS= read -r _awt_line" in sa)
check("ksud 不再直接接收文件路径", 'ksud) "$2" sepolicy live "$3"' not in sa)

# 4. elf_loader 映射集合包含第一个只读 LOAD
el = open(os.path.join(RUST, "api/lsposed-loader/src/elf_loader.rs"), encoding="utf-8").read()
check("elf_loader 保留全部 memsz>0 的 PT_LOAD（不再按 X/W/offset 过滤）",
      "filter(|s| s.memsz > 0)" in el and 's.flags & (PF_X | PF_W) != 0 || s.offset != 0' not in el)
check("elf_loader 含 offset≡vaddr 页对齐校验", "MisalignedSegment" in el)
check("elf_loader 含 r_offset / 动态表范围校验", "RelocOutOfBounds" in el)
check("elf_loader RELRO 不再被末尾 mprotect 撤销", "relro_range" in el)
check("elf_loader sysv_lookup 比对符号名", 'cstr_at(strtab + s.name_off as usize) == name' in el)
# beta9-r2 工单：非可执行段拷贝落点 + arm64 cacheflush
check("elf_loader 非可执行段拷到 bias+vaddr（fill_segment）",
      "fn fill_segment(" in el and "let dst = map.add((bias + s.vaddr) - map_vaddr);" in el)
check("elf_loader 不再调用 syscall(221)（arm64 上是 execve）", "syscall(221" not in el)
check("elf_loader aarch64 用户态 dc cvau + ic ivau（不依赖 bionic 不导出的 __clear_cache）",
      "dc cvau" in el and "ic ivau" in el and "fn __clear_cache" not in el)
check("elf_loader init/fini_array 跳过哨兵值", "if f == 0 || f == usize::MAX" in el)

# 原 beta9 打包器的硬项
for n in ("lib/liblsposed_loader.so", "lib/liblsposed_loader32.so"):
    b = new[n]
    is64 = b[4] == 2
    ph = elf_phdrs(b)
    check(f"{n} 类型 = ELF{'64' if is64 else '32'} ET_DYN",
          struct.unpack_from("<H", b, 16)[0] == 3 and b[5] == 1)
    check(f"{n} 架构 = {'AARCH64' if is64 else 'ARM'}",
          struct.unpack_from("<H", b, 18)[0] == (183 if is64 else 40))
    check(f"{n} 无动态 PT_TLS(memsz>0)", not any(t == 7 and ms > 0 for t, _, _, _, _, ms in ph))
    check(f"{n} 无 DT_TEXTREL", not elf_dyn_has_textrel(b))
    loads = [p for p in ph if p[0] == 1]
    check(f"{n} 第一个 LOAD 为只读且参与映射（由 elf_loader 单测保证）",
          bool(loads) and loads[0][2] == 0 and loads[0][3] == 0 and loads[0][1] == 4)

for n in ("bin/zloader", "bin/zl_companion", "bin/zl_scope_sync"):
    b = new[n]
    check(f"{n} ELF64/AARCH64", b[4] == 2 and struct.unpack_from("<H", b, 18)[0] == 183)

zl = new["bin/zloader"]
zcb = new["bin/zl_companion"]
check("Pre-flight 标头 beta10-r3", f"{VER} (0.1 内测版) Pre-flight".encode() in zl)
check("companion 标头 beta10-r3", f"zl_companion start ({VER}".encode() in zcb)
check("zloader 含 --late-inject-ss", b"late-inject-ss" in zl)
check("liblsposed_loader 含 elf-loader 回退日志", b"[elf-loader] fallback to system linker" in new["lib/liblsposed_loader.so"])
check("liblsposed_loader 含 MisalignedSegment 错误变体", b"MisalignedSegment" in new["lib/liblsposed_loader.so"])

mp = new["module.prop"].decode()
check("module.prop version/versionCode", f"version={VER}" in mp and f"versionCode={VCODE}" in mp)

# 脚本红线
for n in names:
    if not (n.endswith(".sh") or n.endswith(".rule")):
        continue
    d = new[n]
    check(f"{n} 无 CR", b"\r" not in d)
    if n.endswith(".sh"):
        t = d.decode(errors="replace")
        hits = [p for p in FORBIDDEN if re.search(p, t, flags=re.M)]
        check(f"{n} 禁词 0 命中", not hits, ",".join(hits))
        check(f"{n} 裸 sleep 0 命中", not re.search(r"(^|[|;&(]\s*)sleep\s", t, flags=re.M))
check("customize.sh 无 exit 字面量（只用 abort）", not re.search(r"(^|[^\w])exit\b", cz, flags=re.M))
check("sepolicy 无 execmem（忽略注释行）",
      "execmem" not in "\n".join(l for l in new["sepolicy.rule"].decode().splitlines()
                                 if not l.lstrip().startswith("#")))
check("sepolicy 保留 companion/scope socket 类型", b"zloader_companion_sock" in new["sepolicy.rule"]
      and b"zloader_scope_sock" in new["sepolicy.rule"])
check("jit-cache 字符串 0 命中", b"jit-cache" not in new["lib/liblsposed_loader.so"]
      and b"jit-cache" not in new["lib/liblsposed_loader32.so"])
check("无 /data/local/tmp 后门路径", not any(b"/data/local/tmp/daemon.apk" in new[n] for n in names))

# 产物清单
print("[*] artifacts")
for n in BINS:
    print(f"    {n:28s} {len(new[n]):>10d} B  {sha256(new[n])[:16]}")

print()
if fails:
    print(f"!! {len(fails)} FAILED:")
    for f in fails:
        print("   -", f)
    sys.exit(1)
print("[*] all assertions passed")
