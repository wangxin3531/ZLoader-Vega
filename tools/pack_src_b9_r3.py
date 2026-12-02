#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_src_b9_r1_linux.py — 源码包打包（Linux），修正 pack_src_b9.py 的结构性缺陷。

beta9 的 pack_src_b9.py 只拷 vector-zd / zloader / module / tools，**从不拷 third_party**，
而 zloader/Cargo.toml 与 loader/ebpf/Cargo.toml 已经改成 `../third_party/aya/*` 相对路径，
交付的源码包解出来 `cargo build` 第一步就失败。27 条源码包断言里没有一条检查路径依赖
能否解析，所以"全通过"。

本脚本：
  1. 拷贝 vector-zd / zloader / module / tools / third_party（排除 target、产物、密钥）；
  2. 断言：Cargo.toml 里每一条 `path = ...` 都能在暂存树里解析到 Cargo.toml；
  3. 断言：module/zloader/bin/* 与 *.sh 在 zip 里是 0755；
  4. 断言：零明文口令 / 零 .jks / 零 .keystore；
  5. 断言：elf_loader.rs 含 beta9-r1 的四项修复标记。
用法：python3 tools/pack_src_b9_r1_linux.py <源码根> <beta9 原源码包.zip（取 module 基线，可省）> <输出.zip>
"""
import hashlib
import os
import re
import sys
import zipfile

SRC = sys.argv[1].rstrip("/")
OUT = sys.argv[2]
ROOTNAME = "ZLoader-Vega-Source-v0.1-beta10-r2"
EXEC_RE = re.compile(r"(^|/)(bin/[^/]+|[^/]+\.sh)$")

SKIP_DIRS = {"target", ".git", "__pycache__", ".idea"}
SKIP_EXT = {".kpm", ".o", ".pyc", ".jks", ".keystore", ".pass"}
SKIP_FILE_RE = re.compile(r"(keystore\.pass|\.jks$|\.keystore$|id_rsa|\.p12$)")

fails = []


def check(name, cond, tag=""):
    print(("  OK  " if cond else "  FAIL") + f"  {name}" + (f"  [{tag}]" if tag else ""))
    if not cond:
        fails.append(name)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


files = {}
for sub in ("vector-zd", "zloader", "module", "tools", "third_party"):
    root = os.path.join(SRC, sub)
    if not os.path.isdir(root):
        continue
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            if os.path.splitext(fn)[1] in SKIP_EXT or SKIP_FILE_RE.search(fn):
                continue
            if fn.endswith(".rs") and fn.endswith(".rs.bak"):
                continue
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, SRC).replace("\\", "/")
            with open(p, "rb") as f:
                files[rel] = f.read()
if os.path.exists(os.path.join(SRC, "README.md")):
    with open(os.path.join(SRC, "README.md"), "rb") as f:
        files["README.md"] = f.read()

print(f"[*] staged {len(files)} files, third_party entries = "
      f"{sum(1 for k in files if k.startswith('third_party/'))}")

# 1. 路径依赖全部可解析
missing = []
for rel, data in files.items():
    if not rel.endswith("Cargo.toml"):
        continue
    for m in re.finditer(rb'path\s*=\s*"([^"]+)"', data):
        dep = os.path.normpath(os.path.join(os.path.dirname(rel), m.group(1).decode())).replace("\\", "/")
        if dep not in files and (dep + "/Cargo.toml") not in files:
            missing.append(f"{rel} -> {dep}")
check("Cargo.toml 全部 path= 依赖在包内可解析", not missing, "; ".join(missing[:3]))
check("third_party/aya 存在（13 条 aya 路径依赖的前提）", "third_party/aya/aya/Cargo.toml" in files)

# 2. 可执行位
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for rel in sorted(files):
        zi = zipfile.ZipInfo(f"{ROOTNAME}/{rel}", date_time=(2026, 12, 2, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.create_system = 3
        is_exec = bool(EXEC_RE.search(rel)) and rel.startswith("module/")
        zi.external_attr = (0o100755 if is_exec else 0o100644) << 16
        z.writestr(zi, files[rel])

z = zipfile.ZipFile(OUT)
bad = [i.filename for i in z.infolist()
       if i.filename.startswith(f"{ROOTNAME}/module/") and EXEC_RE.search(i.filename)
       and ((i.external_attr >> 16) & 0o777) != 0o755]
check("module/ 下 bin/* 与 *.sh 在 zip 内为 0755", not bad, ",".join(bad[:3]))

# 3. 零明文口令 / 零密钥
leak = [k for k in files if SKIP_FILE_RE.search(k)]
check("无 .jks / .keystore / keystore.pass", not leak, ",".join(leak))
hits = [k for k, v in files.items() if re.search(rb"(storepass|keypass)\s*[=:]\s*\S{4,}", v)]
check("源码/脚本无 storepass/keypass 明文", not hits, ",".join(hits[:3]))

# 4. beta9-r1 修复标记
el = files.get("zloader/api/lsposed-loader/src/elf_loader.rs", b"").decode(errors="replace")
check("elf_loader.rs 含 MisalignedSegment / RelocOutOfBounds / relro_range",
      all(s in el for s in ("MisalignedSegment", "RelocOutOfBounds", "relro_range")))
check("elf_loader.rs 不再按 X/W/offset 过滤 PT_LOAD",
      's.flags & (PF_X | PF_W) != 0 || s.offset != 0' not in el)
# beta9-r2 工单
check("elf_loader.rs 非可执行段拷到 bias+vaddr（P0-1）",
      "fn fill_segment(" in el and "let dst = map.add((bias + s.vaddr) - map_vaddr);" in el)
check("elf_loader.rs 不再调用 syscall(221)（P0-2）",
      "syscall(221" not in el and "dc cvau" in el and "ic ivau" in el and "fn __clear_cache" not in el)
mp = files.get("module/zloader/module.prop", b"").decode(errors="replace")
check("module.prop 为 v0.1-beta10-r2 / 24", "version=v0.1-beta10-r2" in mp and "versionCode=24" in mp)
sa = files.get("module/zloader/start_standalone.sh", b"").decode(errors="replace")
check("start_standalone.sh ksud 逐行喂规则", 'sepolicy live "$_awt_line"' in sa)
cz = files.get("module/zloader/customize.sh", b"").decode(errors="replace")
check("customize.sh 不调用 --compat-check 作为命令",
      "--compat-check" not in "\n".join(l for l in cz.splitlines() if not l.lstrip().startswith("#")))

print(f"[*] wrote {OUT}  {os.path.getsize(OUT)} B  sha256={sha256(open(OUT, 'rb').read())}")
if fails:
    print(f"!! {len(fails)} FAILED")
    sys.exit(1)
print("[*] all assertions passed")
