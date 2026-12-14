#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_zl_v020.py — ZLoader-Vega v0.4.5 打包 + 静态验收（Linux 构建机）

用法：
    python3 tools/pack_zl_v020.py <源码根> <基线模块包.zip> <输出.zip>

脚本负责：生成 26 条目模块包、校验版本/脚本/WebUI、执行源码红线门禁、
扫描五份 AArch64 产物的 BTI 着陆垫，任一断言失败即中止。
"""
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

SRC_ROOT = sys.argv[1].rstrip("/")
BASE_ZIP = sys.argv[2]
OUT = sys.argv[3]
# v0.6.0：第 4 个参数选目标架构，缺省 arm64（老调用方式不受影响）。
# x86_64 包跳过 AArch64 的 BTI 着陆垫门禁，但保留 0x1000/0x4000 页对齐校验。
TARGET_ARCH = (sys.argv[4] if len(sys.argv) > 4 else "arm64").lower()
if TARGET_ARCH not in ("arm64", "x86_64"):
    raise SystemExit(f"unknown target arch: {TARGET_ARCH}")
MOD = os.path.join(SRC_ROOT, "module/zloader")
RUST = os.path.join(SRC_ROOT, "zloader")
A64 = os.path.join(RUST, "target/aarch64-linux-android/release")
ARM32 = os.path.join(RUST, "target/armv7-linux-androideabi/release")
X64 = os.path.join(RUST, "target/x86_64-linux-android/release")
X86 = os.path.join(RUST, "target/i686-linux-android/release")
ARCH64 = A64 if TARGET_ARCH == "arm64" else X64
ARCH32 = ARM32 if TARGET_ARCH == "arm64" else X86
VER = "v0.6.0"
PKG_VER = "v0.6.0"
VCODE = "600"

# ---------------- v0.5.9 M4：webroot_src 单文件内联 ----------------
WEB_SRC = os.path.join(MOD, "webroot_src")
WEB_OUT = os.path.join(MOD, "webroot/index.html")


def build_webroot():
    tpl = open(os.path.join(WEB_SRC, "index.template.html"), encoding="utf-8").read()
    css = open(os.path.join(WEB_SRC, "style.css"), encoding="utf-8").read()
    js = open(os.path.join(WEB_SRC, "app.js"), encoding="utf-8").read()
    assert "{{ZL_STYLE}}" in tpl and "{{ZL_SCRIPT}}" in tpl, "模板占位符缺失"
    out = tpl.replace("{{ZL_STYLE}}", css).replace("{{ZL_SCRIPT}}", js)
    assert "{{" not in out and "ZL_STYLE" not in out and "ZL_SCRIPT" not in out, "占位符未全部替换"
    os.makedirs(os.path.dirname(WEB_OUT), exist_ok=True)
    with open(WEB_OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(out)


build_webroot()

BINS = {
    "bin/zloader": f"{ARCH64}/zloader",
    # v0.5.9：不再是 ELF，而是 <=10 行 mksh 转发壳，转发到 zloader --sync-scope。
    "bin/zl_scope_sync": f"{MOD}/bin/zl_scope_sync",
    "lib/liblsposed_loader.so": f"{ARCH64}/liblsposed_loader.so",
    "lib/liblsposed_loader32.so": f"{ARCH32}/liblsposed_loader.so",
}
TEXT = {
    "bin/on_scope_change.sh": f"{MOD}/bin/on_scope_change.sh",
    "bin/reload_zloader.sh": f"{MOD}/bin/reload_zloader.sh",
    "bin/common_lib.sh": f"{MOD}/bin/common_lib.sh",
    "bin/env_detect.sh": f"{MOD}/bin/env_detect.sh",
    "bin/export_diag.sh": f"{MOD}/bin/export_diag.sh",
    "bin/seed_enabled_modules.sh": f"{MOD}/bin/seed_enabled_modules.sh",
    "bin/soft_reboot_prep.sh": f"{MOD}/bin/soft_reboot_prep.sh",
    # v0.6.0：早启动漏注一次性自检（service.sh 尾段调用，非法常驻）。
    "bin/early_boot_check.sh": f"{MOD}/bin/early_boot_check.sh",
    "start_standalone.sh": f"{MOD}/start_standalone.sh",
    "customize.sh": f"{MOD}/customize.sh",
    "post-fs-data.sh": f"{MOD}/post-fs-data.sh",
    "service.sh": f"{MOD}/service.sh",
    "action.sh": f"{MOD}/action.sh",
    "sepolicy.rule": f"{MOD}/sepolicy.rule",
    "uninstall.sh": f"{MOD}/uninstall.sh",
    "module.prop": f"{MOD}/module.prop",
    "webroot/index.html": f"{MOD}/webroot/index.html",
    "config/zygiskd.compat": f"{MOD}/config/zygiskd.compat",
    "config/allow.list": f"{MOD}/config/allow.list",
    "META-INF/com/google/android/update-binary": f"{MOD}/META-INF/com/google/android/update-binary",
    "META-INF/com/google/android/updater-script": f"{MOD}/META-INF/com/google/android/updater-script",
}
EXEC = ("bin/zloader", "bin/zl_scope_sync", "bin/on_scope_change.sh",
        "bin/reload_zloader.sh", "bin/env_detect.sh", "bin/export_diag.sh",
        "bin/seed_enabled_modules.sh", "bin/soft_reboot_prep.sh", "bin/early_boot_check.sh", "bin/common_lib.sh", "start_standalone.sh", "customize.sh",
        "post-fs-data.sh", "service.sh", "action.sh", "uninstall.sh",
        "META-INF/com/google/android/update-binary")
FORBIDDEN = [r"(^|[|;&][ \t]*)awk[ \t(]", r"(^|[|;&][ \t]*)nohup[ \t]",
             r"(^|[|;&][ \t]*)od[ \t]", r"sed\s+-i", r"\[:space:\]",
             r"read\s+-t\s+0", r"(^|[|;&][ \t]*)unshare[ \t]"]

fails = []

def read_src_tree(rel):
    """v0.5.9：四个巨石已拆为目录，门禁按目录拼接全部 *.rs 后检索。"""
    root = os.path.join(RUST, rel)
    if os.path.isfile(root):
        with open(root, encoding="utf-8") as f:
            return f.read()
    chunks = []
    for dp, _, fs in os.walk(root):
        for fn in sorted(fs):
            if fn.endswith(".rs"):
                with open(os.path.join(dp, fn), encoding="utf-8") as f:
                    chunks.append(f.read())
    return "\n".join(chunks)


def check(name, cond, tag=""):
    print(("  OK  " if cond else "  FAIL") + f"  {name}" + (f"  [{tag}]" if tag else ""))
    if not cond:
        fails.append(name)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def elf_has_aarch64_bti(path):
    """v0.3.6：调用 readelf 读取真实 GNU property，不接受伪造标记。"""
    exe = os.environ.get("ZL_READELF") or shutil.which("llvm-readelf") or shutil.which("readelf")
    if not exe or not os.path.exists(path):
        return False
    try:
        out = subprocess.check_output([exe, "-n", path], text=True, stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError):
        return False
    low = out.lower()
    return "aarch64 feature:" in low and "bti" in low


def elf64_load_aligns(b):
    """返回 AArch64 ELF64 的全部 PT_LOAD p_align；非 AArch64 返回 None。

    16 KB 页设备要求每个 PT_LOAD 的 p_align >= 0x4000，否则系统 linker
    会拒绝或错位映射。这里直接读程序头，不依赖 readelf 文本。
    """
    if len(b) < 64 or b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        return None
    if struct.unpack_from("<H", b, 18)[0] != 183:  # EM_AARCH64
        return None
    phoff, = struct.unpack_from("<Q", b, 32)
    es, n = struct.unpack_from("<HH", b, 54)
    if es < 56 or phoff + es * n > len(b):
        raise ValueError("invalid program header table")
    aligns = []
    for i in range(n):
        p_type, _flags, _off, _va, _pa, _fs, _ms, p_align = struct.unpack_from(
            "<IIQQQQQQ", b, phoff + i * es)
        if p_type == 1:  # PT_LOAD
            aligns.append(p_align)
    return aligns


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


# v0.3.7：BTI 着陆垫白名单。只认 AArch64 合法的间接调用/带 PAC 的入口首指令。
BTI_LANDING_PADS = {
    0xd503245f: "bti c",
    0xd50324df: "bti jc",
    0xd503233f: "paciasp",
    0xd503237f: "pacibsp",
}


def elf64_sections(b):
    """解析 ELF64 小端节头，供重定位级 BTI 门禁用。"""
    if b[:4] != b"\x7fELF" or b[4] != 2 or b[5] != 1:
        raise ValueError("only ELF64 little-endian is supported")
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x3a)
    if shentsize < 64 or shnum == 0 or shoff + shentsize * shnum > len(b):
        raise ValueError("invalid section header table")
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        name, typ, flags, addr, off, size, link, info, align, entsize = \
            struct.unpack_from("<IIQQQQIIQQ", b, o)
        secs.append({
            "index": i, "name_off": name, "type": typ, "flags": flags,
            "addr": addr, "offset": off, "size": size,
            "link": link, "info": info, "entsize": entsize,
        })
    if shstrndx:
        shstr = secs[shstrndx]
        names = b[shstr["offset"]:shstr["offset"] + shstr["size"]]
        for sec in secs:
            end = names.find(b"\0", sec["name_off"])
            sec["name"] = names[sec["name_off"]:end].decode("latin1") if end >= 0 else ""
    else:
        for sec in secs:
            sec["name"] = ""
    return secs


def elf64_landing_word(b, secs, vaddr):
    """把虚拟地址映射到文件偏移并读取首条 32-bit 指令。"""
    for sec in secs:
        if not (sec["flags"] & 0x4) or sec["type"] == 8:
            continue
        if sec["addr"] <= vaddr < sec["addr"] + sec["size"]:
            off = sec["offset"] + (vaddr - sec["addr"])
            if off + 4 <= len(b):
                return struct.unpack_from("<I", b, off)[0]
            return None
    return None


def verify_all_bti_landing_pads(elf_path):
    """v0.3.7：扫描全部 R_AARCH64_RELATIVE 代码指针与 .dynsym 导出 STT_FUNC。

    elf_path 可以是路径，也可以直接传 ELF 字节；返回 dict，MISSING_BTI_C 为
    两类缺失之和。只对 AArch64 ELF64 调用。
    """
    if isinstance(elf_path, (bytes, bytearray)) and elf_path[:4] == b"\x7fELF":
        blob = bytes(elf_path)
    else:
        with open(elf_path, "rb") as _f:
            blob = _f.read()
    secs = elf64_sections(blob)
    execs = [s for s in secs if (s["flags"] & 0x4) and s["type"] != 8 and s["size"]]
    if not execs:
        raise ValueError("no executable sections")

    def target_in_exec(va):
        return any(s["addr"] <= va < s["addr"] + s["size"] for s in execs)

    rel_code = 0
    rel_missing = []
    # R_AARCH64_RELATIVE = 1027；扫所有 SHT_RELA 节，覆盖 .rela.dyn 等。
    for sec in secs:
        if sec["type"] != 4 or sec["size"] < 24:
            continue
        entsize = sec["entsize"] or 24
        if entsize < 24:
            continue
        for i in range(0, sec["size"] - 23, entsize):
            _r_offset, r_info, r_addend = struct.unpack_from(
                "<QQq", blob, sec["offset"] + i)
            if (r_info & 0xffffffff) != 1027:
                continue
            if not target_in_exec(r_addend):
                continue
            rel_code += 1
            word = elf64_landing_word(blob, secs, r_addend)
            if word not in BTI_LANDING_PADS:
                rel_missing.append((r_addend, word))

    func_exported = 0
    func_missing = []
    dyn = next((s for s in secs if s["name"] == ".dynsym"), None)
    if dyn:
        entsize = dyn["entsize"] or 24
        for i in range(0, dyn["size"] - 23, entsize):
            _st_name, st_info, _st_other, st_shndx, st_value, _st_size = \
                struct.unpack_from("<IBBHQQ", blob, dyn["offset"] + i)
            bind = st_info >> 4
            stt = st_info & 0xf
            # 只统计已定义、非 local 的 STT_FUNC；SHN_UNDEF / SHN_ABS 跳过。
            if stt != 2 or bind not in (1, 2) or st_shndx in (0, 0xfff1) or not st_value:
                continue
            if not target_in_exec(st_value):
                continue
            func_exported += 1
            word = elf64_landing_word(blob, secs, st_value)
            if word not in BTI_LANDING_PADS:
                func_missing.append((st_value, word))

    return {
        "rel_code": rel_code,
        "rel_missing": rel_missing,
        "func_exported": func_exported,
        "func_missing": func_missing,
        "MISSING_BTI_C": len(rel_missing) + len(func_missing),
    }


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

# v0.3.2：基线 v0.3.0 里仍带独立 bin/zl_companion；合并后必须从成品包剔除。
new.pop("bin/zl_companion", None)

for n, p in BINS.items():
    with open(p, "rb") as f:
        new[n] = f.read()
for n, p in TEXT.items():
    with open(p, "rb") as f:
        data = f.read()
    if n == "module.prop":
        data = re.sub(rb"^version=.*$", f"version={PKG_VER}".encode(), data, flags=re.M)
        data = re.sub(rb"^versionCode=.*$", f"versionCode={VCODE}".encode(), data, flags=re.M)
    new[n] = data

# v0.5.0 修订版：安装器会以 -x 'META-INF/*' 解压，因此内置清单只覆盖
# 会实际落在 $MODPATH 的 22 个载荷文件；不得包含 verify.sha256 自身与 META-INF。
_verify_payloads = sorted(
    n for n in new
    if n != "verify.sha256" and n != "verify.meta.sha256"
    and not n.startswith("META-INF/")
)
_verify_lines = [
    f"{hashlib.sha256(new[n]).hexdigest()}  {n}\n"
    for n in _verify_payloads
]
new["verify.sha256"] = "".join(_verify_lines).encode("utf-8")

# v0.5.1：META-INF 不落在 $MODPATH，单独内置 verify.meta.sha256 供 customize 流式校验 $ZIPFILE。
_meta_paths = sorted(n for n in new if n.startswith("META-INF/"))
_meta_lines = [
    f"{hashlib.sha256(new[n]).hexdigest()}  {n}\n"
    for n in _meta_paths
]
new["verify.meta.sha256"] = "".join(_meta_lines).encode("utf-8")

os.makedirs(os.path.dirname(OUT) or ".", exist_ok=True)
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for n in sorted(new):
        zi = zipfile.ZipInfo(n, date_time=(2026, 12, 4, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.create_system = 3  # unix
        zi.external_attr = (0o100755 if n in EXEC else 0o100644) << 16
        z.writestr(zi, new[n])

print(f"[*] wrote {OUT}  {os.path.getsize(OUT)} B  sha256={sha256(open(OUT, 'rb').read())}")

# ---------------- 断言 ----------------
z = zipfile.ZipFile(OUT)
names = z.namelist()
print("[*] assertions")

check("v0.6.0 成品包条目数 = 27（23 载荷 + 2 META-INF + verify.sha256 + verify.meta.sha256）",
      len(names) == 27, f"{len(names)}")
_verify = new["verify.sha256"].decode("utf-8")
_verify_rows = [ln for ln in z.read("verify.sha256").decode("utf-8").splitlines()
                if ln.strip() and not ln.startswith("#")]
check("v0.6.0 verify.sha256 纯 LF、条目数 23、逐行哈希与 zip 实际字节匹配",
      b"\r" not in z.read("verify.sha256")
      and len(_verify_rows) == 23
      and all(ln.split("  ", 1)[0] == hashlib.sha256(z.read(ln.split("  ", 1)[1])).hexdigest()
              for ln in _verify_rows)
      and "verify.sha256" not in [ln.split("  ", 1)[1] for ln in _verify_rows]
      and not any(ln.split("  ", 1)[1].startswith("META-INF/") for ln in _verify_rows))
check("v0.5.2 META-INF 引导文件权限与纯 LF",
      z.getinfo("META-INF/com/google/android/update-binary").external_attr >> 16 & 0o777 == 0o755
      and z.getinfo("META-INF/com/google/android/updater-script").external_attr >> 16 & 0o777 == 0o644
      and z.getinfo("verify.sha256").external_attr >> 16 & 0o777 == 0o644
      and z.getinfo("verify.meta.sha256").external_attr >> 16 & 0o777 == 0o644
      and b"\r" not in z.read("META-INF/com/google/android/update-binary")
      and b"\r" not in z.read("META-INF/com/google/android/updater-script")
      and b"\r" not in z.read("verify.sha256"))
_meta_rows = [ln for ln in z.read("verify.meta.sha256").decode("utf-8").splitlines()
              if ln.strip() and not ln.startswith("#")]
check("v0.5.2 verify.meta.sha256 纯 LF、2 条 META-INF、逐行哈希与 zip 实际字节匹配",
      b"\r" not in z.read("verify.meta.sha256")
      and len(_meta_rows) == 2
      and all(ln.split("  ", 1)[1].startswith("META-INF/")
              and hashlib.sha256(z.read(ln.split("  ", 1)[1])).hexdigest() == ln.split("  ", 1)[0]
              for ln in _meta_rows))
_r = subprocess.run(["sh", "-n", os.path.join(MOD, "META-INF/com/google/android/update-binary")], capture_output=True, text=True)
check("v0.5.2 update-binary sh -n", _r.returncode == 0, (_r.stderr or "")[:120])
_web_r2 = new["webroot/index.html"].decode()
check("v0.5.2：四预设深/浅双态变量、彩色首字兜底与真机图标管线",
      all(x in _web_r2 for x in (
          'html[data-theme="dark"][data-preset="night"]',
          'html[data-theme="light"][data-preset="night"]',
          'html[data-theme="dark"][data-preset="glass"]',
          'html[data-theme="light"][data-preset="glass"]',
          'html[data-theme="dark"][data-preset="monet"]',
          'html[data-theme="light"][data-preset="monet"]',
          'html[data-theme="dark"][data-preset="compact"]',
          'html[data-theme="light"][data-preset="compact"]',
          "--bg:#0a0f0d", "--card:#161c19", "--bg:#f3f6fa", "--text:#111827",
          "--text:#f3f5f8", "--text-2:#9ca6b8", "--glass-bar:rgba(19,22,27,0.92)",
          "--glass-sheet:rgba(24,28,35,0.96)",
          ".app-icon-fallback{display:flex", "naturalWidth === 0", "getPackagesIcon",
          "window.zlIconLoaded = zlIconLoaded", "appearance:none", "ICON_TONES"))
      and "scope-selected-chips" not in _web_r2
      and "scopeSelectedChips" not in _web_r2
      and "?fallback=1" not in _web_r2
      and 'themeDark:"深色 (暗夜翡翠)"' in _web_r2)
check("v0.5.2：WebUI 外观偏好双层持久化（localStorage + webui_prefs.conf）",
      all(x in _web_r2 for x in ("webui_prefs.conf", "loadDiskPrefs", "saveDiskPrefs", "_prefsDirty")))
_sh = [new[x].decode("utf-8", "replace") for x in ("post-fs-data.sh", "start_standalone.sh", "bin/reload_zloader.sh", "bin/soft_reboot_prep.sh")]
check("v0.5.0 五脚本 + service 统一 source common_lib、五脚本总行数 ≤1650",
      "bin/common_lib.sh" in names
      and all('. "$MODDIR/bin/common_lib.sh"' in x for x in _sh)
      and sum(len(new[x].splitlines()) for x in ("post-fs-data.sh", "start_standalone.sh", "bin/reload_zloader.sh", "bin/soft_reboot_prep.sh", "bin/common_lib.sh")) <= 1650,
      str(sum(len(new[x].splitlines()) for x in ("post-fs-data.sh", "start_standalone.sh", "bin/reload_zloader.sh", "bin/soft_reboot_prep.sh", "bin/common_lib.sh"))))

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
common_txt = new.get("bin/common_lib.sh", b"").decode()
check("ksud sepolicy live 逐行喂规则（read -r 循环 + sepolicy live \"$_awt_line\"）",
      'sepolicy live "$_awt_line"' in common_txt and "while IFS= read -r _awt_line" in common_txt)
check("ksud 不再直接接收文件路径", 'ksud) "$2" sepolicy live "$3"' not in common_txt)

# 4. elf_loader 映射集合包含第一个只读 LOAD
el = read_src_tree("api/lsposed-loader/src/elf_loader")
check("elf_loader 保留全部 memsz>0 的 PT_LOAD（不再按 X/W/offset 过滤）",
      "filter(|s| s.memsz > 0)" in el and 's.flags & (PF_X | PF_W) != 0 || s.offset != 0' not in el)
check("elf_loader 含 offset≡vaddr 页对齐校验", "MisalignedSegment" in el)
check("elf_loader 含 r_offset / 动态表范围校验", "RelocOutOfBounds" in el)
check("elf_loader RELRO 不再被末尾 mprotect 撤销", "relro_range" in el)
check("elf_loader sysv_lookup 比对符号名（bounded_cstr）",
      'bounded_cstr(strtab, strtab_size, s.name_off as usize) == Some(name)' in el)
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

b = new["bin/zloader"]
check("bin/zloader ELF64/AARCH64", b[4] == 2 and struct.unpack_from("<H", b, 18)[0] == 183)

zl = new["bin/zloader"]
check("Pre-flight 标头 v0.3.2", f"{VER} · Pre-flight".encode() in zl)
check("内置 companion 标头 v0.3.2", f"zloader companion start ({VER}".encode() in zl)
check("成品包不再包含独立 bin/zl_companion", "bin/zl_companion" not in names)
check("zloader 含 --late-inject-ss", b"late-inject-ss" in zl)
check("liblsposed_loader 含默认私有/强制系统回退日志",
      b"custom ELF load ok (bypass system linker)" in new["lib/liblsposed_loader.so"]
      and b"force system linker via anonymous memfd" in new["lib/liblsposed_loader.so"]
      and b"private load failed, fallback to system linker" in new["lib/liblsposed_loader.so"])
check("liblsposed_loader 含 MisalignedSegment 错误变体", b"MisalignedSegment" in new["lib/liblsposed_loader.so"])

check("v0.1-beta10-r3 版本串 0 残留", b"v0.1-beta10-r3" not in zl and b"v0.1-beta10-r3" not in new["lib/liblsposed_loader.so"])
check("载荷导出 ZLB_BOOT_CFG（单批配置结构）",
      b"ZLB_BOOT_CFG" in new["lib/liblsposed_loader.so"] and b"ZLB_BOOT_CFG" in new["lib/liblsposed_loader32.so"])
check("loader 走单批写入（boot cfg written 文案存在）", b"boot cfg written" in zl)
check("v0.5.0 废弃 TraceProbe 链路已清理",
      b"handle_sys_exit_setresuid_probe" not in zl and b"probe_tp" not in zl
      and b"tp_probe.log" not in zl
      and "read_proc_uid" not in read_src_tree("loader/userspace/src/monitor"))
check("eBPF 精准 setresgid 钩子仍在（kretprobe + fexit）",
      b"handle_kretprobe_setresgid" in zl and b"handle_fexit_setresgid" in zl)
check("载荷导出 zlb_tp_specialize / zlb_tp_after（tracepoint 注入入口）",
      all(all(x in new[n] for x in (b"zlb_tp_specialize", b"zlb_tp_after"))
          for n in ("lib/liblsposed_loader.so", "lib/liblsposed_loader32.so")))
check("eBPF 内嵌正式 tracepoint 程序 handle_sys_exit_setresuid",
      b"handle_sys_exit_setresuid\x00" in zl)
check("monitor 写实际档位 trigger_mode（WebUI 按它显示）", b"trigger_mode" in zl)
check("tracepoint 默认档 + use_uprobe.flag 回退开关", b"use_uprobe.flag" in zl)
check("reload_zloader.sh 优先 pidfile 判活（zloader_pid 函数 + RUNNING 输出）",
      b"zloader_pid" in new["bin/reload_zloader.sh"] and b"RUNNING" in new["bin/reload_zloader.sh"]
      and b'''pgrep -af '[b]in/zloader' || echo "NOT_RUNNING"''' not in new["bin/reload_zloader.sh"])
check("WebUI 读 runtime_state 的 mode 显示档位", b"runtime_state" in new["webroot/index.html"] and b"TM" in new["webroot/index.html"])
check("tracepoint 档复用 companion 通道 + boot cfg 单批（同一套 broker 逻辑）",
      b"boot cfg done" in zl and b"companion socketpair ready" in zl)
check("tracepoint 档外部 dlclose 自卸载 + 保留 no_self_unload.flag 开关",
      b"self-unload done" in zl and b"no_self_unload.flag" in zl)
check("uid==1000 按 comm/cmdline 区分 system_server", b"system_server" in zl)
check("载荷 tp_after 返回 i32（1 卸载/0 常驻）+ JNIEnv 空指针防护",
      b"JNIEnv" in new["lib/liblsposed_loader.so"]
      and b"JNIEnv" in new["lib/liblsposed_loader32.so"])
br_src = open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read()
lr_src = read_src_tree("loader/userspace/src/loader")
check("attach_env 走 env_from_vm 强类型虚表（GetEnv 优先，EDETACHED 才 Attach）",
      "fn env_from_vm" in br_src and "v1_2.GetEnv" in br_src
      and "v1_1.AttachCurrentThread" in br_src)
check("new_jstring 用真实 JNIEnv* 调函数表（table = *env）", "let table = *env;" in br_src)
check("uid==1000 扫描 /proc 补判 system_server", "other_system_server_alive" in lr_src)
check("use_uprobe.flag 支持 ZLOADER_VARDIR 持久路径 + /dev 临时路径",
      b"use_uprobe.flag" in zl and b"/dev/zloader-lsposed/use_uprobe.flag" in zl and b"ZLOADER_VARDIR" in zl)
zy_src = open(os.path.join(RUST, "common/src/zygote.rs"), encoding="utf-8").read()
check("tp_specialize 传扁平值数组（无 slots 二级指针）",
      "SpecializeArgs::from(vals.as_mut_ptr());" in br_src
      and "&mut vals[i] as *mut u64" not in br_src)
check("zygote 提供 from_with_sdk 与扁平布局回归单测",
      "pub fn from_with_sdk" in zy_src and "specialize_args_flat_layout_roundtrip" in zy_src)
br_code = "\n".join(l for l in br_src.splitlines() if not l.lstrip().startswith("//"))
check("bridge 禁用手算 vtbl.add 下标（注释外 0 命中）",
      "vtbl.add(" not in br_code and "v1_2.GetEnv" in br_code)
check("JNIInvokeInterface 偏移回归单测存在",
      "jni_invoke_interface_offsets_lock_strong_typed" in zy_src)
st_src = open(os.path.join(RUST, "common/src/stack.rs"), encoding="utf-8").read()
check("Build8：符号解析走 symbols::resolve_vaddr_and_size（含 .gnu_debugdata）",
      "fn elf64_find_symbol" not in lr_src and "fn spec_range" in lr_src
      and "symbols::resolve_vaddr_and_size" in lr_src
      and "_ZN12_GLOBAL__N_116SpecializeCommonE" in lr_src
      and "/system/lib64/libandroid_runtime.so" in lr_src
      and "uprobe_register" not in lr_src)
sy_src = open(os.path.join(RUST, "loader/userspace/src/symbols.rs"), encoding="utf-8").read()
check("Build8：symbols.rs 复用 .dynsym → .symtab → .gnu_debugdata 解压链并返回虚拟地址",
      "pub fn resolve_vaddr_and_size" in sy_src
      and '.gnu_debugdata' in sy_src and "xz_decompress" in sy_src
      and "symbol.address() as usize" in sy_src and "symbol.size() as usize" in sy_src)
check("Build8：spec_range 用 OnceLock 缓存 + size==0 按 0x2000 兜底",
      "static SPEC: OnceLock<Option<(usize, usize)>>" in lr_src
      and "0x2000" in lr_src and "get_or_init" in lr_src)
check("Build8：符号命中日志在二进制里", "SpecializeCommon 符号命中".encode() in zl)
check("Build7：无 libandroid_runtime.so 写盘/CoW（代码区无 poke 到 spec 区间）",
      "fn is_exec_addr" in lr_src and "fn module_base" in lr_src)
check("Build7：FP 链定位抽到 common/stack.rs 且有 3 类场景单测",
      "pub fn walk_spec_lr" in st_src
      and "leaf_lr_inside_spec_uses_x29" in st_src
      and "nested_one_frame_walks_to_parent" in st_src
      and "rejects_unaligned_out_of_range_and_cycle" in st_src
      and "rejects_orig_lr_still_inside_spec" in st_src)
check("Build7：loader 复用 common 帧链逻辑（bounded walk，不再手写帧链）",
      "use common::stack::" in lr_src and "walk_spec_lr_bounded" in lr_src and "if !armed {" in lr_src)
check("Build7：post 走 SpecializeCommon 栈 LR → ZLB_TRAMPOLINE（仅兜底同步 post）",
      "fn arm_trampoline" in lr_src and "tracee.poke(lr_slot, target as u64)" in lr_src
      and "ZLB_TRAMPOLINE" in lr_src and "sign_lr(wrapper, library, tramp, pac, fp_spec)" in lr_src)
check("Build7：PAC 形态首指令探测（paciasp/pacibsp）", "fn detect_pac_at" in lr_src and "0xD503_233F" in lr_src)
check("Build7：spec 帧日志 + 兜底告警文案在二进制里",
      b"tp: spec frame" in zl and b"trampoline armed" in zl
      and "退回同步 post".encode() in zl and "x29 链未命中".encode() in zl)
check("Build9：customize.sh 重置旧的 boot_guard / trying 保护状态",
      "boot_guard.cnt" in cz and "boot_guard.tripped" in cz and "$VAR_DIR/trying" in cz)
check("Build9/13：系统 uid 走 selinux_android_setcontext 一次性 GOT 拦截（仅 64 位安装）",
      "mod setcontext_hook" in br_src and "selinux_android_setcontext" in br_src
      and "hook_setcontext" in br_src and "is_server == 0 && (uid < 10000 || uid == 2000)" in br_src
      and "fn write_ptr" in br_src and "fn find_got_cb" in br_src)
check("Build9：拦截失败回退原同步 pre 路径", "回退同步 pre" in br_src)
check("Build9：钩子还原 GOT + 改写/恢复 pkgname + 读回模块 jstring",
      "let _ = write_ptr(slot, orig);" in br_src and "GetStringUTFChars" in br_src
      and "com.android.shell" in br_src)
check("Build9/13：setcontext 钩子日志与符号名进入载荷二进制",
      b"setcontext hook armed" in new["lib/liblsposed_loader.so"]
      and b"selinux_android_setcontext" in new["lib/liblsposed_loader.so"]
      and b"tp: setcontext" in new["lib/liblsposed_loader.so"])
check("Build10：gids 槽填真实空 int[]（new_empty_int_array + NewIntArray(env, 0)）",
      "fn new_empty_int_array(env: *mut jni_sys::JNIEnv) -> jni_sys::jintArray" in br_src
      and "NewIntArray)(env, 0)" in br_src)
check("Build10：常规 64/32 位与 uid2000 钩子三处都填 vals[3]/flat[tbl[3]]",
      ("let gids = new_empty_int_array(env);" in br_src
       or "let gids = new_int_array_from(env, &current_process_groups());" in br_src)
      and "vals[3] = gids as u64;" in br_src
      and "flat[tbl[3]] = gids as u32;" in br_src
      and br_src.count("new_empty_int_array(env)") >= 1)
# ---------------- Build 11 ----------------
zy_tests = open(os.path.join(RUST, "common/src/zygote.rs"), encoding="utf-8").read()
check("Build11：packages.list 解析 pkg/dataDir/seInfo（@null 与空值回退）",
      "fn package_of_uid(uid: u32) -> Option<(String, String, String)>" in lr_src
      and "data.starts_with('/')" in lr_src and "se.starts_with('@')" in lr_src)
check("Build11：resolve_tp_target 四元组 + seinfo 写进目标栈并作为第 6 个实参",
      "-> (String, String, String, bool)" in lr_src
      and "seinfo_addr" in lr_src and "seinfo_c.as_bytes_with_nul()" in lr_src
      and "seinfo_addr as u64" in lr_src)
check("Build11：桥接 zlb_tp_specialize 收 se_info，64/32 位都填 se_info 与 instruction_set",
      "seinfo: *const std::ffi::c_char," in br_src
      and "vals[10] = se as u64;" in br_src and "vals[14] = iset as u64;" in br_src
      and "flat[tbl[f_se]] = se as u32;" in br_src
      and "flat[tbl[f_iset]] = iset as u32;" in br_src)
check("Build11：instruction_set 按位宽填 arm64 / arm，uid2000 钩子口径一致",
      b"arm64" in new["lib/liblsposed_loader.so"] and b"arm" in new["lib/liblsposed_loader32.so"]
      and "vals[14] = new_jstring(env, b\"arm64\\0\"" in br_src)
check("Build11：se_info/instruction_set 槽位偏移单测存在",
      "se_info_and_instruction_set_offsets_are_stable" in zy_tests)

web = new["webroot/index.html"].decode()
_tpl_web = open(os.path.join(WEB_SRC, "index.template.html"), encoding="utf-8").read()
check("v0.2.6 D：WebUI 三区底栏（概览/模块/设置）",
      all(f'id="view-{i}"' in web for i in ("home", "modules", "settings"))
      and all(f'data-tab="{i}"' in web for i in ("home", "modules", "settings"))
      and 'data-tab="scope"' not in web and "tabbar" in web)
check("v0.2.6 D：WebUI 四语言词典齐备，纯 LF 无外链 CDN",
      all(f'"{k}"' in web for k in ("zh-CN", "zh-TW", "en", "ja"))
      and 'I18N' in web and "cdn" not in web.lower() and "\r" not in web)
# ---------------- Build 12 ----------------
ebpf_src = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
formal = ebpf_src.split("pub fn handle_sys_exit_setresuid(ctx: TracePointContext)", 1)[1].split("/// v0.2.0（任务 1 只读探针）", 1)[0]
check("Build12：正式档改停 setresgid（arm64 149 / arm32 210 / x86_64 119）",
      "setresgid: arm64 149" in formal and "210" in formal and "arch_select!(119, 149)" in formal
      and "setresuid: arm64 147" not in formal)
check("Build12：高 32 位取 gid、低 32 位校验 uid==0，查表/上报都用 gid",
      "(ug >> 32) as i32" in formal and "cur_uid != 0 || gid <= 0" in formal
      and "gid | UID_KEY_TAG" in formal and "RequireInjectTp(pid, gid)" in formal)

lsp_src = open(os.path.join(RUST, "api/lsposed-loader/src/lib.rs"), encoding="utf-8").read()
stack_src = open(os.path.join(RUST, "common/src/stack.rs"), encoding="utf-8").read()
check("p14-fd：lsposed post 两条路径仍无条件关 fd，child_zygote 强卸载分支已移除",
      lsp_src.count("abi::close_companion_fd();") >= 2
      and lsp_src.index("abi::close_companion_fd();") < lsp_src.index("if can_unload")
      and "if child_zygote" not in lsp_src
      and "is_child_zygote_selinux" not in lsp_src
      and "force_dlclose" not in lsp_src)
check("p10-fd：bridge trampoline 兜底关 fd",
      "companion fd {} closed (trampoline)" in br_src)
check("p10-fd：addr_in_range 覆盖 PAC/TBI 掩码与边界单测",
      "pub fn addr_in_range" in stack_src
      and "addr_in_range_handles_pac_tbi_and_edges" in stack_src)

dlfcn_src = open(os.path.join(RUST, "api/lsposed-loader/src/dlfcn.rs"), encoding="utf-8").read()
api_src = open(os.path.join(RUST, "api/lsposed-loader/src/api.rs"), encoding="utf-8").read()
check("p12-fd：dlfcn 成功路径立即 drop memfd，0 处 std::mem::forget",
      "std::mem::forget(memfd)" not in dlfcn_src
      and "drop(memfd);" in dlfcn_src
      and "memfd_is_closed_immediately_after_drop" in dlfcn_src)
force_hits = []
lsp_src_dir = os.path.join(RUST, "api/lsposed-loader/src")
for dp, _, fs in os.walk(lsp_src_dir):
    for name in fs:
        path = os.path.join(dp, name)
        try:
            text = open(path, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        if "force_dlclose" in text:
            force_hits.append(os.path.relpath(path, RUST))
check("p14-fd：lsposed-loader/src 0 处 force_dlclose",
      not force_hits)
check("p14-fd：成品二进制 0 处 force_dlclose",
      all(b"force_dlclose" not in new[n] for n in
          ("bin/zloader", "lib/liblsposed_loader.so", "lib/liblsposed_loader32.so")))
# ---------------- Build 13 ----------------
check("Build13：uid<10000 系统/共享 UID 延迟到 setcontext 取真实包名（普通 App 仍同步 pre）",
      "is_server == 0 && (uid < 10000 || uid == 2000)" in br_src
      and "if setcontext_hook::arm(uid, gid, datadir)" in br_src)
check("Build13：datadir 按真实 pkgname 查 packages.list 第 4 列，查不到回退 CTX_DATADIR",
      "fn datadir_for_pkg" in br_src and "and_then(datadir_for_pkg)" in br_src
      and "CTX_DATADIR" in br_src)
check("Build13：仅 uid==2000 回落 com.android.shell，其余系统 uid 原样透传",
      "if target_uid == 2000" in br_src and "TARGET_UID = uid;" in br_src
      and b"tp: setcontext uid=" in new["lib/liblsposed_loader.so"])
# ---------------- Build 14 ----------------
mon = read_src_tree("loader/userspace/src/monitor")
sa = new["start_standalone.sh"].decode()
zc = read_src_tree("companion/src")
build_py = open(os.path.join(RUST, "xbuild/src/build.rs"), encoding="utf-8").read()
build_sh = open(os.path.join(RUST, "scripts/build_linux.sh"), encoding="utf-8").read()
check("Build14：tracepoint 启动失败自动回退 uprobe（load/attach 失败均捕获）",
      "fn start_tracepoint_engine" in mon and "fallback_reason = Some(reason)" in mon
      and "回退 uprobe 加载失败" in mon and "回退 uprobe attach 失败" in mon
      and b"uprobe_fallback" in zl and "自动回退 uprobe".encode() in zl)
check("Build14：uprobe 延迟加载（仅强制/手动档或回退时 load）",
      "tracepoint 档：跳过 uprobe load/attach" in mon and "fn load_uprobe" in mon
      and "match load_uprobe(&mut ebpf)" in mon
      and "if !uprobe_active" in mon)
check("Build14：trigger_mode 写 uprobe / uprobe_fallback / tracepoint，并落盘 fallback_reason",
      '"uprobe_fallback"' in mon and "fallback_reason" in mon and b"/fallback_reason" in zl)
check("Build14：RingBuf→PerfEventArray 双字节码（xbuild/build_linux 均产两份）",
      "perf-channel" in build_py and "zloader-ebpf-perf" in build_py
      and "perf-channel" in build_sh and "zloader-ebpf-perf" in build_sh
      and b"PerfEventArray" in zl and b"event channel backend" in zl)
check("Build14：PerfEventArray 消费不再 unwrap（AsyncPerfEventArray + mpsc 汇总）",
      "spawn_perf_consumers" in mon and "read_events" in mon and "AsyncPerfEventArray" in mon
      and "RingBuf::try_from(channel).unwrap()" not in mon)
check("Build14：APatch apd 探测与热策略（ksud → apd → magiskpolicy → supolicy）",
      "ksud apd magiskpolicy supolicy" in common_txt and "apd)" in common_txt
      and "/data/adb/ap/bin/apd" in common_txt and '"$2" policy apply' in common_txt)
check("Build14：ZLOADER_VARDIR 全链路（standalone 导出 + companion 读环境）",
      'export ZLOADER_VARDIR="$VARDIR"' in sa and "fn vardir()" in zc
      and "broker_sock_path()" in zc and "allow_list_path()" in zc)
check("Build14：镜像目录不可写回退 $VARDIR/mirror",
      'MIRROR_DIR="$VARDIR/mirror"' in sa and "tmpfs mirror unavailable" in sa)
check("Build14：临时 Root 自适应 VECTOR_VARDIR",
      'VECTOR_VARDIR="$VARDIR/vector_zd"' in sa and "_ZD_VV_EXPLICIT" in sa)
check("Build14：清理 LD_LIBRARY_PATH / LD_PRELOAD + 重置 PATH",
      "unset LD_LIBRARY_PATH LD_PRELOAD" in sa)
check("Build14：module.prop 定位为 eBPF Zygote 注入框架（0 Zygisk API v4/v5 文案）",
      "eBPF-based Zygote process injection framework" in new["module.prop"].decode()
      and "Zygisk API v4/v5 injection runtime" not in new["module.prop"].decode()
      and "Zygisk API v4/v5 runtime" not in new["service.sh"].decode())
# ---------------- Build 14 审计尾项 ----------------
zs = read_src_tree("loader/userspace/src/sync_scope.rs")
check("Build14尾项：enabled_module_ids 候选以 state_dir() 打头",
      "fn enabled_module_list_candidates" in mon
      and 'format!("{}/enabled_modules.list", state_dir())' in mon
      and "/debug_ramdisk/zloader-lsposed/enabled_modules.list" in mon)
check("Build14尾项：前置 tracepoint 挂载失败不中断（pre_tp_errors 统一归因）",
      "pre_tp_errors" in mon and "前置 tracepoint 挂载不完整" in mon
      and "attach_tracepoint(&mut ebpf, category, name)?" not in mon)
check("Build14尾项：zl_scope_sync 运行白名单跟随 ZLOADER_VARDIR",
      "fn vardir()" in zs and "fn runtime_list()" in zs
      and "format!(\"{}/allow.list\", vardir())" in zs
      and b"ZLOADER_VARDIR" in new["bin/zloader"])
check("v0.3.0 终版：zl_scope_sync 映射 com.android.shell -> uid:2000",
      '"com.android.shell" => "uid:2000".to_string()' in zs
      and "com_android_shell_maps_to_uid2000" in zs)
check("v0.3.0 decouple：zl_scope_sync 自动区块只收 raw 且 deny 仍生效",
      "fn compose_synced(raw: &[String], deny: &[String])" in zs
      and "vector_sync_only_contains_raw_scopes_and_deny_filters_them" in zs
      and "read_deny_entries" in zs
      and "common::scope::apply_deny_list" in zs
      and "external_scope_targets" not in zs
      and "manual_set.contains(\"uid:2000\")" not in zs)
check("Build14尾项：cmd_status 输出 ENGINE_MODE / FALLBACK_REASON + mirror 标记探测",
      "ENGINE_MODE:" in sa and "FALLBACK_REASON:" in sa
      and '"$VARDIR/mirror/use_system_linker.flag"' in sa
      and "/debug_ramdisk/zloader-lsposed/use_system_linker.flag" in sa)
check("Build14：env_detect 调用方 VARDIR 优先于外部 ZLOADER_VARDIR",
      'VARDIR="$_zd_caller_var"' in new["bin/env_detect.sh"].decode())
check("Build14：service.sh 动态描述读取 trigger_mode（含 uprobe_fallback）",
      "trigger_mode" in new["service.sh"].decode() and "uprobe_fallback" in new["service.sh"].decode())

# ---------------- v0.2.2 去 memfd / 私有 Linker ----------------
elf_src = read_src_tree("api/lsposed-loader/src/elf_loader")
_elf_root = os.path.join(RUST, "api/lsposed-loader/src/elf_loader")
elf_prod = "\n".join(
    open(os.path.join(dp, fn), encoding="utf-8").read()
    for dp, _, fs in sorted(os.walk(_elf_root))
    for fn in sorted(fs) if fn.endswith(".rs") and "/tests" not in dp
)
versioned_block = elf_prod.split("unsafe fn versioned_dlsym(", 1)[1].split("// 加载句柄", 1)[0]
ldr_src = read_src_tree("loader/userspace/src/loader")
lib_src = open(os.path.join(RUST, "api/lsposed-loader/src/lib.rs"), encoding="utf-8").read()
dlfcn_src = open(os.path.join(RUST, "api/lsposed-loader/src/dlfcn.rs"), encoding="utf-8").read()
abi_src = open(os.path.join(RUST, "api/lsposed-loader/src/abi.rs"), encoding="utf-8").read()
check("v0.2.2：elf_loader 补 DT_RELR / DT_ANDROID_REL[A] / SLEB128",
      "DT_RELR: i64 = 36" in elf_src and "DT_ANDROID_RELA" in elf_src
      and "fn decode_sleb128" in elf_src and "APS2" in elf_src)
check("v0.2.2：PT_TLS 不再拒绝（静态/动态 TLS + TLSDESC + DTPMOD/DTPREL/TPREL）",
      "return Err(ElfLoadError::UnsupportedTls" not in elf_prod and "out.tls = Some(seg)" in elf_src
      and "TLS_DESC" in elf_src and "tlsdesc_resolver" in elf_src
      and "private_tls_get_addr" in elf_src)
check("v0.2.2：私有模块表 + dl_iterate_phdr / __cxa_atexit 隔离",
      "static PRIVATE_MODULES" in elf_src and "fn private_dl_iterate_phdr" in elf_src
      and "fn private_cxa_atexit" in elf_src and "fn finalize_module_range" in elf_src
      and "fn system_dl_iterate_phdr" in elf_src)
check("v0.2.2 阶段二：独立 PF_X 段用密封空名 memfd 文件背书，非匿名可执行",
      "fn can_file_back_exec_segment" in elf_prod
      and "fn create_sealed_exec_memfd" in elf_prod
      and "::common::memfd::MEMFD_NAME_C" in elf_prod
      and "libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING" in elf_prod
      and "libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK" in elf_prod
      and "drop(exec_memfd);" in elf_prod
      and "forget(exec_memfd)" not in elf_prod
      and "file_backed_exec_starts.contains(&start)" in elf_prod)
check("v0.2.6：私有 ELF 装载为默认，use_system_linker.flag 明确回退",
      "fn remote_elf_load" in ldr_src and "use_elf_loader_enabled" in ldr_src
      and "default loader path: private ELF loader" in ldr_src
      and "use_system_linker.flag enabled, using standard linker" in ldr_src
      and "ZLOADER_USE_ELF_LOADER" in ldr_src
      and ldr_src.index("use_elf_loader_enabled()") < ldr_src.index("remote_dlopen_memfd(wrapper, bridge)")
      and "fallback to standard linker" in ldr_src)
check("v0.2.2：远程装载全程 mmap 匿名 + 私有重定位 + 权限收口",
      "libc::MAP_PRIVATE | libc::MAP_ANONYMOUS" in ldr_src
      and ("1027" in ldr_src and "23 /* R_ARM_RELATIVE */" in ldr_src)
      and "process_vm_writev" in ldr_src and "mprotect" in ldr_src)
check("v0.2.2：maps 自检改为私有模块表 + 回调握手（0 MEMFD_MAPS_PREFIX 计数）",
      "MEMFD_MAPS_PREFIX" not in ldr_src and "private_state" in ldr_src
      and "handshake" in ldr_src and "ZLB_TRAMPOLINE" in ldr_src)
check("v0.2.2：bridge 自身 cxa/phdr 导入指向自身私有实现（导出符号存在）",
      "zlb_private_cxa_atexit" in elf_src and "zlb_private_dl_iterate_phdr" in elf_src
      and "zlb_register_bootstrap_module" in elf_src
      and b"zlb_private_cxa_atexit" in new["lib/liblsposed_loader.so"]
      and b"zlb_register_bootstrap_module" in new["lib/liblsposed_loader.so"])
check("v0.2.2：open_payload 不再走 memfd",
      "open_as_memfd" not in lib_src and "memfd_load::open_as_memfd" not in lib_src)
check("v0.2.2 审计尾项：APS2 标准分组头（总数/组大小/四个标志位）",
      "APS2_GROUPED_BY_INFO" in elf_src and "APS2_GROUPED_BY_OFFSET_DELTA" in elf_src
      and "APS2_GROUPED_BY_ADDEND" in elf_src and "APS2_GROUP_HAS_ADDEND" in elf_src
      and "num_relocs - done" in elf_src and "let count = decode_sleb128" not in elf_src)
check("v0.2.2 审计尾项：TLSDESC 汇编垫片保存通用/向量寄存器并直接调用",
      "zlb_tlsdesc_resolver_trampoline" in elf_src and "stp     q0, q1" in elf_src
      and "stp     x1, x2" in elf_src and "bl      zlb_tlsdesc_resolver_body" in elf_src)
check("v0.2.2 审计尾项：调试开关探测对齐 state_dir / zloader_core",
      "crate::monitor::state_dir()" in ldr_src
      and "/debug_ramdisk/zloader-lsposed/use_system_linker.flag" in ldr_src
      and "/data/adb/modules/zloader_core/use_system_linker.flag" in ldr_src
      and "/data/adb/modules/zloader/use_system_linker.flag" not in ldr_src)
check("v0.2.2 紧急修复：maps 纯函数解析，offset 取 fields[1]",
      "fn parse_maps_libs" in elf_src and "fields[1] != \"00000000\"" in elf_src
      and "fields[4..].join(\" \")" in elf_src)
check("v0.2.2 紧急修复：dl_iterate_phdr 增加 RTLD_DEFAULT 兜底",
      "RTLD_DEFAULT" in elf_src and "dl_iterate_phdr\\0" in elf_src)
check("v0.2.2 收口：dlfcn 默认私有 ELF 加载，失败安全回退匿名 memfd + drop(memfd)",
      "force system linker via anonymous memfd" in dlfcn_src
      and "private load failed, fallback to system linker" in dlfcn_src
      and "select_dlopen_strategy" in dlfcn_src and "copy_to_memfd" in dlfcn_src
      and "SYS_memfd_create" in dlfcn_src and "drop(memfd)" in dlfcn_src
      and dlfcn_src.count("drop(memfd);") == 2
      and "forget(memfd)" not in dlfcn_src
      and "trace_api_err" in dlfcn_src
      and "pub(crate) fn trace_api_err" in abi_src)
check("v0.2.2 软重启：导出符号复用已加 bias 的 sym_count，不再解引用相对 gnu_hash",
      "for i in 0..sym_count" in elf_prod
      and "if symbols.is_empty()" not in elf_prod
      and "if let Some(h) = parsed.gnu_hash" not in elf_prod)
check("v0.2.2 软重启：maps 只收可读且以 .so 结尾的映射",
      "!fields[0].starts_with('r')" in elf_prod and "!path.ends_with(\".so\")" in elf_prod)
check("v0.2.2 软重启：STT_GNU_IFUNC 走 dlsym / resolver，external 用 min_load_vaddr 算 bias",
      "sym_type: info & 0x0f" in elf_prod and "s.sym_type == 10" in elf_prod
      and "fn min_load_vaddr" in elf_prod and "fn ifunc_addr" in elf_prod
      and "libc::AT_HWCAP" in elf_prod)
sym_addr_block = elf_prod.split("unsafe fn sym_addr(", 1)[1].split("// --- 私有模块表登记", 1)[0]
check("v0.2.2 软重启：sym_addr 私有符号后先版本 soname，再 dlsym(RTLD_DEFAULT)，最后磁盘 ELF 扫描",
      "private_symbol(&name)" in sym_addr_block
      and "versioned_dlsym(soname, &name, required_ver, libs)" in sym_addr_block
      and "libc::dlsym(libc::RTLD_DEFAULT" in sym_addr_block
      and sym_addr_block.index("private_symbol(&name)") < sym_addr_block.index("versioned_dlsym(soname, &name, required_ver, libs)")
      and sym_addr_block.index("versioned_dlsym(soname, &name, required_ver, libs)") < sym_addr_block.index("libc::dlsym(libc::RTLD_DEFAULT")
      and sym_addr_block.index("libc::dlsym(libc::RTLD_DEFAULT") < sym_addr_block.index("external_symbol(libs, &name, required, required_ver)"))
check("v0.2.2 软重启：mprotect 返回值检查，失败按加载失败清理",
      "if rc != 0" in elf_prod and "mprotect(start, end, libc::PROT_READ)?" in elf_prod)
check("v0.2.2 软重启：gnu_symbol_count 空 bucket 不读 chains.add(0)",
      "let mut last = 0usize" in elf_prod and "if last < symoffset || last == 0" in elf_prod)
check("v0.2.2 软重启：补真实 load() → find_symbol() → unload() 端到端回归",
      "fn load_minimal_elf_with_gnu_hash_end_to_end" in elf_src
      and "handle.find_symbol(\"foo\")" in elf_src)
# ---------------- v0.2.2 深度清雷（本轮 6 项） ----------------
check("清雷1：整块 PROT_NONE 预留 + 共享页 mprotect(RW)；MAP_FIXED 仅文件背书 PF_X 一次",
      "libc::PROT_NONE" in elf_prod
      and "libc::PROT_READ | libc::PROT_WRITE" in elf_prod
      and "load_shared_page_pt_loads_keep_first_segment" in elf_src
      and elf_prod.count("libc::MAP_FIXED") == 1)
check("清雷1：共享页 PT_LOAD 端到端单测存在",
      "load_shared_page_pt_loads_keep_first_segment" in elf_src)
check("清雷1：deferred_ifuncs 收集 IRELATIVE / 已定义 IFUNC",
      "struct DeferredIfunc" in elf_prod and "deferred_ifuncs.push" in elf_prod
      and "s.shndx != 0 && s.sym_type == 10" in elf_prod)
check("清雷1：IRELATIVE 分支只入队，不直接调用 resolver",
      "deferred_ifuncs.push" in elf_prod.split("reloc::IRELATIVE", 1)[1].split("other =>", 1)[0]
      and "call_ifunc_resolver" not in elf_prod.split("reloc::IRELATIVE", 1)[1].split("other =>", 1)[0])
check("清雷1：PF_X 先 RX + clear_cache，再统一执行 deferred IFUNC",
      "for &(start, end) in &exec_ranges" in elf_prod
      and "apply_deferred_ifuncs(" in elf_prod
      and "unsafe { clear_cache(start, end); }" in elf_prod)
check("清雷1：AArch64 IFUNC 双参数 ABI（hwcap | 1<<62 + IfuncArg）",
      "AT_HWCAP2" in elf_prod and "1u64 << 62" in elf_prod
      and "struct IfuncArg" in elf_prod)
check("清雷1：已定义 IFUNC 漏 defer 时 sym_addr 直接 MissingSymbol",
      "如果被直接调用说明调用方漏了 defer" in elf_prod and "return Err(ElfLoadError::MissingSymbol(name.to_string()).into());" in elf_prod)
check("清雷1：deferred 顺序/addend 单测存在",
      "deferred_ifuncs_apply_in_order" in elf_src)
check("清雷2：DT_NEEDED 动态项收集 + 纯文件名 dlopen(RTLD_NOW|RTLD_GLOBAL) + 刷新 libs",
      "let needed_offsets" in elf_prod and "DT_NEEDED" in elf_prod
      and "libc::dlopen(c_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL)" in elf_prod
      and "libs = loaded_libraries()" in elf_prod)
check("清雷2：跳过含 /、非 .so、自身 loader/bridge 的依赖",
      'name.contains(\'/\')' in elf_prod and 'name.ends_with(".so")' in elf_prod
      and 'name == "liblsposed.so"' in elf_prod and 'name == "liblsposed_loader.so"' in elf_prod)
check("清雷3：relro_bounds 尾页冲突回退 align_down",
      "fn relro_bounds" in elf_prod and "align_down(raw_end, ps)" in elf_prod
      and "writable_in_tail" in elf_prod and "relro_bounds_keeps_writable_data_page_writable" in elf_src)
check("清雷4：private_dl_iterate_phdr 快照持有 CString 克隆",
      "fn private_modules_snapshot" in elf_prod and "m.name.clone()" in elf_prod
      and "let name_ptr = name.as_ptr();" in elf_prod
      and "private_module_snapshot_keeps_cstring_alive" in elf_src)
check("清雷5：TlsNode 保存 raw mmap 地址，析构 munmap(raw)",
      "raw: usize" in elf_prod and "(*new_node).raw = raw as usize;" in elf_prod
      and "libc::munmap((*node).raw as *mut c_void, (*node).size)" in elf_prod
      and "tls_node_keeps_original_mmap_address" in elf_src)
check("清雷6：已定义 IFUNC 导出值也在 RX 后解析",
      "已定义 IFUNC 的导出值也要在 .text RX 之后解析" in elf_prod)

# ---------------- v0.2.2 external_symbol 精准修复 ----------------
ext_block = elf_prod.split("unsafe fn external_symbol", 1)[1].split("// ---------------------------------------------------------------------------\n// 加载句柄", 1)[0]
sys_block = elf_prod.split("fn system_dl_iterate_phdr", 1)[1].split("/// 快照必须", 1)[0]
slice_block = elf_prod.split("fn slice_cstr", 1)[1].split("fn read_sym_bytes", 1)[0]
check("external_symbol 新增纯 bytes 切片解析链路",
      "fn vaddr_to_file_offset" in elf_prod and "fn slice_cstr" in elf_prod
      and "fn read_sym_bytes" in elf_prod and "fn gnu_lookup_bytes" in elf_prod
      and "fn sysv_lookup_bytes" in elf_prod and "fn find_symbol_in_elf_bytes" in elf_prod)
check("external_symbol 不再对进程内存做 bias+parsed.* / cstr_at 解引用",
      "fn scan_library_symbol" in elf_prod
      and "find_symbol_in_elf_bytes(bytes, parsed, name, want_ver)" in elf_prod
      and "gnu_lookup(bias +" not in ext_block and "cstr_at(strtab +" not in ext_block
      and "gnu_lookup(" not in ext_block and "sysv_lookup(" not in ext_block)
check("slice_cstr 全程零 unsafe / 零 CStr::from_ptr",
      "unsafe" not in slice_block and "CStr::from_ptr" not in slice_block
      and "std::str::from_utf8" in slice_block)
check("system_dl_iterate_phdr 先 dlsym(RTLD_DEFAULT)，再 external_symbol 兜底",
      "libc::dlsym(libc::RTLD_DEFAULT" in sys_block
      and sys_block.index("libc::dlsym(libc::RTLD_DEFAULT") < sys_block.index("external_symbol(&libs")
      and "private_dl_iterate_phdr as usize" in sys_block
      and "zlb_private_dl_iterate_phdr as usize" in sys_block)
check("system_dl_iterate_phdr 兜底只扫 libc.so / libdl.so",
      'l.soname == "libc.so" || l.soname == "libdl.so"' in sys_block)
check("external_symbol 两项纯切片安全单测存在",
      "find_symbol_in_elf_bytes_resolves_without_live_memory" in elf_src
      and "find_symbol_in_elf_bytes_rejects_corrupt_name_offset" in elf_src)

# ---------------- v0.2.2 DT_ANDROID_RELR / APS2 / init guard ----------------
check("DT_ANDROID_RELR 三常量已定义并在 parse_elf 中处理",
      "0x6fff_e000" in elf_prod and "DT_ANDROID_RELRSZ" in elf_prod
      and "DT_ANDROID_RELRENT" in elf_prod
      and "DT_ANDROID_RELR => out.android_relr" in elf_prod
      and "DT_ANDROID_RELRSZ => out.android_relr_sz" in elf_prod
      and "DT_ANDROID_RELRENT => out.android_relr_ent" in elf_prod)
check("android_relr 范围校验 + RELR helper checked_add",
      'check_range!("android_relr"' in elf_prod
      and "fn apply_relr_table" in elf_prod
      and "checked_mul(ptr_sz)" in elf_prod)
check("DT_RELR / DT_ANDROID_RELR 同址去重",
      "let duplicate = parsed.relr.map_or" in elf_prod
      and "old == r && parsed.relr_sz == parsed.android_relr_sz" in elf_prod)
check("APS2 addend 跨组持久差分 + RELA 允许省略 HAS_ADDEND",
      "let mut addend: i128 = 0;" in elf_prod
      and "addend = addend.checked_add" in elf_prod
      and "let has_addend = is_rela && flags & APS2_GROUP_HAS_ADDEND != 0;" in elf_prod
      and "DT_ANDROID_RELA 必须声明组内带 addend" not in elf_prod)
check("DT_INIT / DT_INIT_ARRAY / DT_FINI / DT_FINI_ARRAY 落点守卫",
      "let guard_entry = |f: usize" in elf_prod
      and 'guard_entry(f, "DT_INIT"' in elf_prod
      and 'guard_entry(f, "DT_INIT_ARRAY", Some(i))' in elf_prod
      and 'guard_entry(f, "DT_FINI_ARRAY", Some(i))' in elf_prod
      and 'guard_entry(f, "DT_FINI"' in elf_prod
      and "0xb9350" in elf_src)
check("DT_ANDROID_RELR / APS2 / 未重定位 init 四项单测存在",
      "load_applies_dt_android_relr_to_init_array" in elf_src
      and "load_deduplicates_identical_dt_relr_and_dt_android_relr" in elf_src
      and "decode_android_relocs_aps2_delta_addend_and_zero_addend_group" in elf_src
      and "load_rejects_unrelocated_init_array_entry" in elf_src)

# ---------------- v0.2.2 全仓 ELF 字符串裸读清零 / 崩溃栈增强 ----------------
check("elf_loader：生产代码零 cstr_at / 零裸 C 字符串解引用",
      "cstr_at" not in elf_prod and "CStr::from_ptr" not in elf_prod
      and "libc::strlen" not in elf_prod)
check("elf_loader：bounded_cstr 边界检查与无 NUL 测试",
      "fn bounded_cstr" in elf_prod
      and "if strtab == 0 || off >= strtab_size" in elf_prod
      and "bytes.iter().position(|&b| b == 0)" in elf_prod
      and "bounded_cstr_rejects_out_of_bounds_and_unterminated" in elf_src)
check("elf_loader：gnu/sysv 查询带 strtab_size 与 sym_count",
      "strtab_size: usize" in elf_prod and "sym_count: usize" in elf_prod
      and "if idx >= sym_count" in elf_prod
      and "bounded_cstr(strtab, strtab_size, s.name_off as usize)" in elf_prod)
pl_src = open(os.path.join(RUST, "api/lsposed-loader/src/plthook.rs"), encoding="utf-8").read()
check("plthook：零 strtab 裸 C 字符串解引用",
      "CStr::from_ptr((strtab +" not in pl_src)
check("plthook：可读 PT_LOAD + DT_STRSZ + bounded_strtab",
      "const PF_R: u32 = 4;" in pl_src and "const DT_STRSZ" in pl_src
      and "let in_loaded_seg = |addr: usize, len: usize|" in pl_src
      and "fn bounded_strtab" in pl_src
      and "if strsz != 0 { strsz.min(str_remain) } else { str_remain.min(4096) }" in pl_src)
check("bridge：零 strtab 裸 C 字符串解引用 + 可读段/STRSZ 校验",
      "CStr::from_ptr((strtab +" not in br_src
      and "const DT_STRSZ" in br_src and "const PF_R: u32 = 4;" in br_src
      and "let in_loaded_seg = |addr: usize, len: usize|" in br_src
      and "fn bounded_strtab" in br_src)
check("zloader：CRASH 后打印 6 层 AArch64 FP 回溯",
      "CRASH bt:" in ldr_src
      and "regs.regs.regs[29]" in ldr_src
      and "for _ in 0..6" in ldr_src
      and "next - fp > 0x100000" in ldr_src
      and "module_bounds(pid, loader)" in ldr_src)

check("署名红线：0 DaDiovo / 0 XtrLumen",
      all(b"DaDiovo" not in new[n] and b"XtrLumen" not in new[n]
          for n in names if not n.endswith(".html")))
mp = new["module.prop"].decode()
check("module.prop version/versionCode", f"version={PKG_VER}" in mp and f"versionCode={VCODE}" in mp)

# v0.3.0：脚本 sh -n 与 WebUI node --check
for n, src in TEXT.items():
    if n.endswith(".sh"):
        r = subprocess.run(["sh", "-n", src], capture_output=True, text=True)
        check(f"v0.3.0：{n} sh -n", r.returncode == 0, (r.stderr or "")[:120])
_js_parts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", web, re.S)
_js_ok = len(_js_parts) == 1 and len(_js_parts[0].strip()) >= 1000
check("v0.3.0：WebUI 脚本非空且闭合", _js_ok,
      f"parts={len(_js_parts)} bytes={len(_js_parts[0].strip()) if _js_parts else 0}")
if _js_ok:
    _js_tmp = tempfile.NamedTemporaryFile(suffix=".js", delete=False)
    _js_tmp.write(_js_parts[0].strip().encode())
    _js_tmp.close()
    _r = subprocess.run(["node", "--check", _js_tmp.name], capture_output=True, text=True)
    check("v0.3.0：WebUI node --check", _r.returncode == 0, (_r.stderr or "")[:160])
    os.unlink(_js_tmp.name)
else:
    check("v0.3.0：WebUI node --check", False, "script part missing/empty; node --check skipped")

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
active_sepolicy = [l for l in new["sepolicy.rule"].decode().splitlines()
                   if l.strip() and not l.lstrip().startswith("#")]
check("sepolicy 活跃规则 0 条（仅允许注释）", not active_sepolicy)
check("sepolicy 保留 companion/scope socket 类型", b"zloader_companion_sock" in new["sepolicy.rule"]
      and b"zloader_scope_sock" in new["sepolicy.rule"])
check("jit-cache 字符串 0 命中", b"jit-cache" not in new["lib/liblsposed_loader.so"]
      and b"jit-cache" not in new["lib/liblsposed_loader32.so"])
check("无 /data/local/tmp 后门路径", not any(b"/data/local/tmp/daemon.apk" in new[n] for n in names))

# v0.2.2 稳定性熔断 / 兼容性加固硬项
mon_src = read_src_tree("loader/userspace/src/monitor")
circuit_src = open(os.path.join(RUST, "common/src/circuit.rs"), encoding="utf-8").read()
check("common 实现 CircuitBreaker（窗口阈值 + 强制打开 + 显式复位）",
      "pub struct CircuitBreaker" in circuit_src and "observe_crash_at" in circuit_src and "pub fn reset(&mut self)" in circuit_src)
check("monitor 300s/3 次熔断并写 circuit_open.state",
      "circuit_open.state" in mon_src and "write_circuit_state" in mon_src and "BOOTLOOP_DETECT_THRESHOLD: usize = 3" in mon_src)
check("monitor 熔断期间跳过两类注入并 SIGCONT 放行",
      "skip RequireInject" in mon_src and "skip RequireInjectTp" in mon_src and "Signal::SIGCONT" in mon_src
      and "if circuit.is_open()" in mon_src)
check("monitor runtime_state 原子发布（临时文件 + rename）",
      "runtime_state" in mon_src and "write_atomic" in mon_src and "std::fs::rename(&tmp, path)" in mon_src)
check("monitor 删除 circuit_open.state 后自动恢复注入",
      "状态文件已删除，熔断解除" in mon_src
      and ("circuit.reset()" in mon_src or "circuit.try_close_after_cooldown" in mon_src
           or "CIRCUIT_OPEN.store(false" in mon_src))
check("common 含宿主熔断单测（2 次不熔断/第 3 次熔断/窗口重置）",
      "circuit_breaker_trips_on_third_crash_in_window" in circuit_src
      and "circuit_breaker_window_expires_and_resets_count" in circuit_src)

check("loader 默认私有 ELF 装载，保留标准 linker 回退",
      "use_elf_loader_enabled()" in lr_src and "match remote_elf_load" in lr_src
      and "default loader path: private ELF loader" in lr_src)
check("loader 支持 use_system_linker.flag 与 ZLOADER_USE_ELF_LOADER=0 回退",
      "use_system_linker.flag" in lr_src and "ZLOADER_USE_ELF_LOADER" in lr_src
      and "ZLOADER_USE_SYSTEM_LINKER" in lr_src)
check("loader 私有装载失败安全回退标准路径（不中断启动）",
      "fallback to standard linker" in lr_src and "private ELF load failed" in lr_src)
check("loader 写回远程 pc 前清 PSTATE.BTYPE",
      "clear_btype" in lr_src and "raw.pstate = clear_btype(raw.pstate)" in lr_src)
check("loader 读取 maps 中 sp 所在 rw 栈区间并调用 bounded walk",
      "rw_stack_range" in lr_src and "walk_spec_lr_bounded" in lr_src and "可读写栈区间" in lr_src)

stack_src = open(os.path.join(RUST, "common/src/stack.rs"), encoding="utf-8").read()
check("stack 提供 clear_btype + 帧边界校验",
      "pub const fn clear_btype" in stack_src and "walk_spec_lr_bounded" in stack_src
      and "stack_lo" in stack_src and "stack_hi" in stack_src)
check("stack 单测覆盖正常链/越界/非对齐/循环",
      "bounded_normal_chain" in stack_src and "bounded_rejects_fp_outside_stack" in stack_src
      and "bounded_rejects_unaligned_without_peek" in stack_src and "bounded_rejects_cycle" in stack_src)
check("stack 单测覆盖 clear_btype 位掩码", "clear_btype_only_clears_bits_10_11" in stack_src)

abi_src = open(os.path.join(RUST, "api/lsposed-loader/src/abi.rs"), encoding="utf-8").read()
check("abi hookJniNativeMethods 校验 env/class/methods/num",
      "fn api_hook_jni" in abi_src and "num <= 0" in abi_src and "MAX_JNI_METHODS" in abi_src)
check("abi 用安全只读复制校验 JNI 方法表/字符串",
      "process_vm_readv" in abi_src and "read_self_cstr" in abi_src and "RawNativeMethod" in abi_src)
check("abi 通过 RegisterNatives 回写，失败不破坏原表",
      "RegisterNatives" in abi_src and "原表未改" in abi_src)
check("abi 含 JNI 空参数/非法 num/结构布局单测",
      "hook_jni_rejects_null_and_bad_num" in abi_src and "jni_native_method_layout_matches_standard" in abi_src)

check("包内含 action.sh 且为 0755", "action.sh" in names and "action.sh" in EXEC)
action_info = next((i for i in z.infolist() if i.filename == "action.sh"), None)
check("p10：customize.sh 补 action.sh 0755，zip 条目外部属性 0755",
      'set_perm "$MODPATH/action.sh" 0 0 0755' in cz
      and action_info is not None
      and ((action_info.external_attr >> 16) & 0o777) == 0o755)
check("action.sh 读同一 runtime_state 并支持 clear",
      b"/dev/zloader-lsposed" in new["action.sh"]
      and b"/debug_ramdisk/zloader-lsposed" in new["action.sh"]
      and b"runtime_state" in new["action.sh"] and b"circuit_open.state" in new["action.sh"])
check("service.sh 的 module.prop 描述读 runtime_state",
      b"runtime_state" in new["service.sh"] and b"loader_mode" in new["service.sh"]
      and b"Circuit Open" in new["service.sh"])
check("v0.2.6 D：WebUI 概览读取 runtime_state 的装载/熔断/作用域/崩溃字段",
      b"runtime_state" in new["webroot/index.html"] and b"circuit_open" in new["webroot/index.html"]
      and b"loader_mode" in new["webroot/index.html"] and b"home-loader" in new["webroot/index.html"])
check("runtime_state 字段完整（version/mode/loader_mode/circuit_open/scope_count/crash_count）",
      all(x in mon_src for x in ("version={RUNTIME_VERSION}", "mode={mode}", "loader_mode=", "circuit_open=", "scope_count=", "crash_count=")))
check("ZlbBootCfg 定长字段偏移已随 v0.3.0 自卸载字段后移到 72",
      "pub const CFG_OFF_MODS_BUF: usize = 72;" in br_src
      and "pub enabled_mods_buf: [u8; ZLB_BOOT_CFG_MODS_CAP]" in br_src)
check("p14：dlfcn 强制系统 linker 应急开关与 loader 路径对齐（VARDIR/vector/probe/三处 flag）",
      "ZLOADER_USE_SYSTEM_LINKER" in dlfcn_src
      and "/dev/zloader-lsposed/use_system_linker.flag" in dlfcn_src
      and "/debug_ramdisk/zloader-lsposed/use_system_linker.flag" in dlfcn_src
      and "/data/adb/modules/zloader_core/use_system_linker.flag" in dlfcn_src
      and "/data/adb/zloader-vector/use_system_linker.flag" in dlfcn_src
      and "/data/adb/zloader-probe/use_system_linker.flag" in dlfcn_src
      and "ZLOADER_VARDIR" in dlfcn_src)
check("p14：dlfcn 策略单测覆盖默认私有/强制系统，且保留 memfd 关闭单测",
      "default_uses_private_elf_loader" in dlfcn_src
      and "force_system_overrides_default" in dlfcn_src
      and "memfd_is_closed_immediately_after_drop" in dlfcn_src)
check("p10：abi 短读分块与 JNI 异常/局部引用清理",
      "read_self_mem_partial" in abi_src and "buf[..n]" in abi_src
      and "(table.ExceptionClear)(env_ptr)" in abi_src and "(table.DeleteLocalRef)(env_ptr, class)" in abi_src)
check("p10：abi 新增短读与 JNI 清理单测",
      "cstr_accepts_short_read_at_page_boundary" in abi_src
      and "hook_jni_find_class_null_clears_exception" in abi_src
      and "DELETE_CALLS" in abi_src)
check("v0.2.6 D：WebUI 冲突/熔断横幅与装载路径单一状态源",
      "banner-conflict" in web and "banner-boot" in web
      and "conflict.state" in web and "boot_guard.tripped" in web
      and 'id="home-loader"' in web)
check("v0.2.6 D：WebUI 触发模式优先 runtime_state mode，兼容 uprobe",
      "runtime_state" in web and "loader_mode" in web
      and "uprobe" in web and "trigger" in web)
check("p10：源码开关路径没有 /data/adb/zloader 旧笔误",
      "/data/adb/zloader/use_elf_loader.flag" not in dlfcn_src
      and "/data/adb/zloader/use_elf_loader.flag" not in ldr_src)
check("版本推进至 v0.3.0 / 300", f"version={PKG_VER}".encode() in new["module.prop"] and f"versionCode={VCODE}".encode() in new["module.prop"])

# 产物清单
print("[*] artifacts")
for n in BINS:
    print(f"    {n:28s} {len(new[n]):>10d} B  {sha256(new[n])[:16]}")

print()
# ---------------- v0.2.2 阶段二：PF_X 文件背书 / GNU 版本表 / TLS 收口 ----------------
check("阶段二 A：can_file_back_exec_segment 仅独立 RX 段可文件背书",
      "fn can_file_back_exec_segment(seg: &Segment, loads: &[Segment], ps: usize) -> bool" in elf_prod
      and "seg.flags & PF_X == 0 || seg.flags & PF_W != 0" in elf_prod
      and "seg.memsz == 0 || seg.memsz > seg.filesz" in elf_prod
      and "start < other_end && other_start < end" in elf_prod)
check("阶段二 A：密封空名 memfd 写完整 bytes + ftruncate 整页 + F_SEAL_*",
      "fn create_sealed_exec_memfd(bytes: &[u8], ps: usize) -> Result<OwnedFd>" in elf_prod
      and "libc::SYS_memfd_create" in elf_prod
      and "libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING" in elf_prod
      and "libc::ftruncate(fd.as_raw_fd(), page_len as libc::off_t)" in elf_prod
      and "libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK" in elf_prod)
check("阶段二 A：load 仅对文件背书段 MAP_FIXED，并在重定位前 drop exec_memfd",
      "libc::MAP_PRIVATE | libc::MAP_FIXED" in elf_prod
      and "p as usize != start" in elf_prod
      and "drop(exec_memfd);" in elf_prod
      and "file_backed_exec_starts.contains(&start)" in elf_prod
      and "unsafe { clear_cache(start, end); }" in elf_prod)
check("阶段二 A：4 项 PF_X 文件背书面单测存在",
      "can_file_back_exec_segment_allows_isolated_rx_and_rejects_overlap_or_rwx" in elf_src
      and "create_sealed_exec_memfd_closes_immediately_on_drop" in elf_src
      and "load_minimal_elf_with_file_backed_pf_x_is_not_anonymous_exec" in elf_src
      and "load_shared_page_pt_loads_keep_first_segment" in elf_src)
check("阶段二 B：DT_VERSYM / DT_VERNEED / DT_VERNEEDNUM 三常量与 Parsed 字段",
      "DT_VERSYM: i64 = 0x6fff_fff0" in elf_prod
      and "DT_VERNEED: i64 = 0x6fff_fffe" in elf_prod
      and "DT_VERNEEDNUM: i64 = 0x6fff_ffff" in elf_prod
      and "versym_vaddr: Option<usize>" in elf_prod
      and "verneed_num: usize" in elf_prod
      and "DT_VERSYM => out.versym_vaddr" in elf_prod
      and "DT_VERNEED => out.verneed_vaddr" in elf_prod
      and "DT_VERNEEDNUM => out.verneed_num" in elf_prod)
check("阶段二 B：parse_symbol_versions 边界/防环/版本映射",
      "fn parse_symbol_versions(" in elf_prod
      and "checked_mul(2)" in elf_prod
      and "verneed_num > 256" in elf_prod
      and "vn_cnt > 256" in elf_prod
      and "next_aux <= aux" in elf_prod
      and "next_need <= cur" in elf_prod
      and "other & VERSYM_VERSION_MASK" in elf_prod
      and "verdef_num > 256" in elf_prod
      and "fn parse_verdef_table(" in elf_prod
      and "required_soname" in elf_prod)
check("阶段二 B：sym_addr 先定向 soname，再 RTLD_DEFAULT，再 external 匹配 libs",
      "fn versioned_dlsym(" in elf_prod and "libs: &[LoadedLib]" in elf_prod
      and "libc::dlopen(c_soname.as_ptr(), RTLD_NOLOAD | libc::RTLD_LAZY)" in elf_prod
      and "libc::dlclose(h);" in elf_prod
      and "version_soname_is_safe" in elf_prod
      and "preferred_soname: Option<&str>" in elf_prod
      and "for lib in libs.iter().filter(|l| l.soname == preferred)" in elf_prod
      and "external_symbol(libs, &name, required, required_ver)" in elf_prod)
check("阶段二 B：TLS_KEY 为 OnceLock<Option<key>>，创建失败不写 0",
      "static TLS_KEY: std::sync::OnceLock<Option<libc::pthread_key_t>>" in elf_prod
      and "fn tls_key() -> Option<libc::pthread_key_t>" in elf_prod
      and "if rc == 0 { Some(key) } else { None }" in elf_prod)
check("阶段二 B：PT_TLS 对齐归一 + total 溢出检查 + setspecific 失败回滚",
      "fn normalize_tls_align(align: usize) -> usize" in elf_prod
      and "let total = size.max(1).checked_add(align)?" in elf_prod
      and "libc::pthread_setspecific(key, new_node as *const c_void) != 0" in elf_prod
      and "libc::munmap(raw, total);" in elf_prod
      and "libc::free(new_node as *mut c_void);" in elf_prod)
check("阶段二 B：4 项版本表/TLS 单测存在",
      "parse_symbol_versions_maps_versym_to_soname_and_version" in elf_src
      and "parse_symbol_versions_rejects_out_of_bounds_and_cycle" in elf_src
      and "normalize_tls_align_handles_zero_and_non_power_of_two" in elf_src
      and "verdef_matches_exact_version_and_skips_hidden_by_default" in elf_src
      and "tls_multithread_alloc_and_reclaim_zero_leak" in elf_src
      and "tls_destructor_safe_after_module_unload" in elf_src
      and "dl_iterate_phdr_exposes_valid_eh_frame_and_tracks_adds_subs" in elf_src)

# ---------------- v0.2.3：底层内核与工程质量收口 ----------------
zygisk_src = open(os.path.join(RUST, "api/zygisk-compat/src/abi.rs"), encoding="utf-8").read()
check("v0.2.3：required_soname 只跳过 idx==0，保留 idx==1 合法导入",
      "if idx == 0" in elf_prod and "if idx <= 1" not in elf_prod
      and "VERSYM_HIDDEN: u16 = 0x8000" in elf_prod
      and "fn is_hidden_export(&self, idx: usize) -> bool" in elf_prod)
check("v0.2.3：ElfLoadError::kind_tag 与 dlfcn 结构化回退日志",
      "fn kind_tag(&self) -> &'static str" in elf_prod
      and "TextReloc" in elf_prod and "MissingSymbol" in elf_prod
      and "[kind={kind}]" in dlfcn_src
      and "downcast_ref::<elf_loader::ElfLoadError>()" in dlfcn_src)
check("v0.2.3：zygisk ModuleAbi 逻辑非空修复 + 5 项宿主单测",
      "self.pras as usize & self.poas as usize" not in zygisk_src
      and "(self.pras as usize) != 0" in zygisk_src
      and "abi_struct_sizes_match_c_layout" in zygisk_src
      and "app_specialize_args_dispatches_v1_v2_and_v3_v4" in zygisk_src
      and "server_specialize_args_dispatches_v1_to_v4" in zygisk_src
      and "module_abi_is_valid_uses_logical_nonzero_not_bitwise_and" in zygisk_src
      and "api_abi_register_rejects_null_and_accepts_valid_module" in zygisk_src)
scope_src = open(os.path.join(RUST, "common/src/scope.rs"), encoding="utf-8").read()
monitor_src = read_src_tree("loader/userspace/src/monitor")

check("v0.2.3 E：扩白策略常量 / 三个纯函数 / 4 项单测",
      "AUTO_EXPAND_EXTERNAL_FLAG: &str" in scope_src
      and "/data/adb/zloader-vector/expand_external_scope.flag" in scope_src
      and 'DENY_LIST_NAME: &str = "deny.list"' in scope_src
      and "pub fn parse_scope_entries(text: &str) -> Vec<String>" in scope_src
      and "pub fn external_app_scope(expand: bool, targets: &[String]) -> Vec<String>" in scope_src
      and "pub fn apply_deny_list(" in scope_src
      and "external_app_scope_defaults_to_empty_when_flag_absent" in scope_src
      and "external_app_scope_expands_and_dedups_when_enabled" in scope_src
      and "apply_deny_list_removes_denied_packages_and_uids" in scope_src
      and "parse_scope_entries_ignores_comments_and_blanks" in scope_src)
check("v0.2.3 E：monitor 统一扩白入口 / deny.list 高优先级过滤",
      "fn extra_scope_entries(modules: &[String], expand_external: bool) -> Vec<ScopeExtra>" in monitor_src
      and "common::scope::apply_deny_list(" in monitor_src
      and "common::scope::AUTO_EXPAND_EXTERNAL_FLAG" in monitor_src
      and "expand_external || omk_expand" in monitor_src
      and 'format!("{state}/{}", common::scope::DENY_LIST_NAME)' in monitor_src
      and "scope_plan(&allow_text, expand_external)" in monitor_src
      and "scope_plan(&entries.join(\"\\n\"), expand_external)" in monitor_src
      and "parse_scope_entries(&entries, &packages_text)" not in monitor_src)
check("v0.2.3 E：seed.log 首行 scope policy 与三类来源标注",
      'scope policy: expand_external=' in monitor_src
      and 'deny_count=' in monitor_src
      and 'extra({}): {}' in monitor_src
      and "e.origin.label()" in monitor_src
      and "ScopeOrigin::System" in monitor_src
      and "ScopeOrigin::External" in monitor_src
      and 'denied:' in monitor_src)
check("v0.2.3 E（v0.5.3 迁移）：热重载摘要纳入 deny.list、umount.list 与 umount.mode",
      "hotreload_digest(" in monitor_src
      and "fnv1a64_field(hash, b'D', deny_text.as_bytes())" in monitor_src
      and "fnv1a64_field(hash, b'U', umount_text.as_bytes())" in monitor_src
      and "fnv1a64_field(hash, b'M', umount_mode_text.as_bytes())" in monitor_src
      and "let mut last_sig: Option<u64>" in monitor_src
      and "expand_external, omk_expand, allow_all_flag" in monitor_src)

# ---------------- v0.2.4：ELF 装载器健壮性修复与 dladdr 支持 ----------------
ldr_remote = ldr_src.split("fn remote_elf_load", 1)[-1].split("/// bridge 自己的 cxa", 1)[0]
check("v0.2.4 A：ELF32 p_flags 从 +24、ELF64 从 +4，且 PT_LOAD 页对齐检查",
      "let flags = if is64 { le32(b, o + 4)? } else { le32(b, o + 24)? };" in ldr_src
      and "offset % ps != vaddr % ps" in ldr_src
      and "remote_image_reads_arm32_p_flags_at_offset_24" in ldr_src)
check("v0.2.4 A：符号数优先 GNU/SysV hash，越界 r_sym 安全拒绝，RELR 解码与单测",
      "fn gnu_hash_symbol_count" in ldr_src
      and "img.syms.get(r.sym)" in ldr_src
      and "fn parse_relr_entries" in ldr_src
      and "0x6fff_ff00 => relr = val" in ldr_src
      and "remote_image_rejects_out_of_bounds_reloc_sym_index" in ldr_src
      and "remote_image_decodes_relr_entries" in ldr_src)
check("v0.2.4 B：本地缓冲重定位 + process_vm_writev 批量写，无逐条 poke",
      "let mut local = vec![0u8; total];" in ldr_remote
      and "process_vm_writev" in ldr_remote
      and "tracee.poke" not in ldr_remote)
check("v0.2.4 B：PF_X 独立段 memfd 文件背书 + 立即 close + 全部 mprotect 返回值检查",
      "fn remote_file_back_page" in ldr_src
      and "fn remote_memfd_create" in ldr_src
      and "libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK" in ldr_src
      and "wrapper.call(close_addr" in ldr_src
      and "mprotect RW 返回" in ldr_remote
      and "mprotect 收口返回" in ldr_remote
      and "RELRO mprotect 返回" in ldr_remote)
check("v0.2.4 C：私有模块 size/exports、private_dladdr、v2 注册与 dladdr 覆盖",
      "size: usize," in elf_prod
      and "exports: Vec<(usize, std::ffi::CString)>" in elf_prod
      and "fn private_dladdr" in elf_prod
      and "zlb_private_dladdr" in elf_prod
      and "fn zlb_register_bootstrap_module_v2" in elf_prod
      and '"dladdr" => Some(private_dladdr as usize)' in elf_prod
      and '"dladdr" => Some("zlb_private_dladdr")' in ldr_src
      and "private_dladdr_resolves_registered_module_and_nearest_symbol" in elf_src)
check("v0.2.6 A：默认私有 ELF 装载，use_system_linker.flag 一键回退",
      "default loader path: private ELF loader" in ldr_src
      and "use_system_linker.flag enabled, using standard linker" in ldr_src
      and "private ELF load failed (private ELF loader enabled), fallback to standard linker" in ldr_src)

# ---------------- v0.2.5：第一层 ELF 装载性能优化与收口 ----------------
ldr_fb = ldr_src.split("fn remote_file_back_page", 1)[-1].split("fn remote_elf_load", 1)[0]
check("v0.2.5 A：coalesce_page_prots 合并连续同权限页，文件背书空洞自动拆分",
      "fn coalesce_page_prots(pages: &[(usize, u64)], ps: usize) -> Vec<(usize, usize, u64)>" in ldr_src
      and "coalesce_page_prots(&page_prots, ps)" in ldr_remote
      and "coalesce_page_prots_merges_adjacent_ranges_and_splits_gaps" in ldr_src)
check("v0.2.5 A：init_array 槽位从重定位后的 local 缓冲读取",
      "local_read_u64(&local, local_off)" in ldr_remote
      and "local_read_u32(&local, local_off)" in ldr_remote
      and "tracee.peek(bias + *slot)" not in ldr_remote)
check("v0.2.5 B：PF_X 段整段 process_vm_writev + 目标侧 write 短写推进，无 16K 栈分块",
      "process_vm_writev" in ldr_fb
      and "PF_X 段 process_vm_writev" in ldr_fb
      and "while written < page_len" in ldr_fb
      and "untag(start).wrapping_add(written)" in ldr_fb
      and "const CHUNK: usize = 16 * 1024;" not in ldr_src)
check("v0.2.5 B：ARM32 只使用 libc ftruncate，A64 才允许 ftruncate64 回退",
      "let ftruncate_addr = if img.is64" in ldr_remote
      and 'wrapper.find_symbol_addr("libc.so", "ftruncate")' in ldr_remote
      and 'wrapper.find_symbol_addr("libc.so", "ftruncate64")' in ldr_remote
      and "32 位目标只使用 libc 导出的 ftruncate" in ldr_src)
check("v0.2.5 C：DT_NEEDED 本地符号优先，远程 dlsym 只做兜底",
      "let mut probe_libs = img.needed.clone();" in ldr_remote
      and "for lib in &probe_libs" in ldr_remote
      and "wrapper.find_symbol_addr(lib, name)" in ldr_remote
      and "let addr = wrapper.call(dlsym_addr" in ldr_remote)
check("v0.2.5 C：CachedBridge 与载荷缓存共用 (mtime,len) 指纹并在失效时重解析",
      "struct CachedBridge" in ldr_src
      and "static BRIDGE_CACHE: OnceLock<Mutex<HashMap<String, CachedBridge>>>" in ldr_src
      and "fn cached_bridge(path: &str)" in ldr_src
      and "fn payload_stamp(path: &str)" in ldr_src
      and "Arc::ptr_eq(&entry.data, &data)" in ldr_src
      and "remote_image_records_dt_needed_libraries" in ldr_src)
check("v0.2.5 C：装载成功日志包含 elapsed=...ms",
      "elapsed={}ms private_bridge=true" in ldr_src)
check("v0.2.5 C：符号缓存跳过 undefined/0 地址条目，IFUNC 回退远程 dlsym",
      "sym.is_undefined()" in sy_src
      and "sym.address() == 0" in sy_src
      and "map.entry(sym_name.to_string()).or_insert(" in sy_src
      and "Some((_, 10)) => bail!" in sy_src
      and "resolve_skips_undefined_and_zero_addr_symbols" in sy_src)
check("v0.2.5 C：private_dladdr 未命中走 system_dladdr，生产代码无 libc::dladdr 调用",
      "fn system_dladdr" in elf_prod
      and "libc::dladdr(" not in elf_prod
      and "match system_dladdr()" in elf_prod)
check("v0.2.5 D：monitor hotreload 在 loader 开关变化时刷新 runtime_state",
      "let loader_mode = loader::use_elf_loader_enabled();" in monitor_src
      and "if loader_mode != last_loader_mode" in monitor_src
      and "publish_runtime_state();" in monitor_src
      and "last_loader_mode = loader_mode;" in monitor_src)
check("v0.2.6 A：默认私有 ELF 装载 + use_system_linker.flag 回退",
      "default loader path: private ELF loader" in ldr_src
      and "use_system_linker.flag enabled, using standard linker" in ldr_src
      and "ZLOADER_USE_ELF_LOADER" in ldr_src
      and "private ELF load failed (private ELF loader enabled), fallback to standard linker" in ldr_src)
check("v0.2.6 A：宿主单测覆盖默认私有与回退",
      "use_elf_loader_defaults_true_and_respects_system_linker_flag" in ldr_src)

# ---------------- v0.2.6：默认切档、WebUI 三区、防冲突与状态透明 ----------------
pfs = new["post-fs-data.sh"].decode()
check("v0.2.6 B：单次开机失败自动 disable + tripped + 复位计数",
      'touch "$MODDIR/disable"' in pfs
      and "reason=boot_failed_once" in pfs
      and 'echo 0 > "$BG_CNT"' in pfs
      and "boot_guard.tripped" in pfs
      and "triggered after 1 failed boot" in pfs)
check("v0.2.6 B：多 Xposed 框架冲突拦截与 conflict.state",
      all(x in pfs for x in ("vector_zd", "zygisk_lsposed", "lsposed", "jingmatrix_lsposed"))
      and "conflict.state" in pfs and "type=xp_framework" in pfs and "modules=%s" in pfs
      and "Multiple Xposed frameworks active" in pfs)
check("v0.6.0 B：成品包含 0644 的 zygiskd.compat 且 27 条目",
      "config/zygiskd.compat" in names
      and ((z.getinfo("config/zygiskd.compat").external_attr >> 16) & 0o777) == 0o644
      and new["config/zygiskd.compat"] == b"# ZLoader-Vega zygisk-compat installer marker\n"
      and len(names) == 27)
check("v0.2.6 C：monitor 元数据防抖（len,mtime）且不再每轮读 packages",
      "struct FileStamp" in monitor_src and "struct HotreloadWatch" in monitor_src
      and "md.len()" in monitor_src and "md.modified()" in monitor_src
      and "if !watch.changed()" in monitor_src
      and "PACKAGES_LIST.to_string()" in monitor_src)
check("v0.2.6 C：monitor 产出 scope_detail.state 且字段 pkg|uid|origin|modules",
      "scope_detail.state" in monitor_src and "pkg|uid|origin|modules" in monitor_src
      and "write_scope_detail(&plan, &packages" in monitor_src)
check("v0.2.6 C：loader 产出 module_status.state（ok/fail 两态）",
      "module_status.state" in ldr_src and "update_module_status" in ldr_src
      and "dlopen FAILED" in ldr_src and "|ok|" in ldr_src and "|fail|" in ldr_src)
check("v0.5.9：日志轮转收口原生，service.sh 不再含 companion.log/截断逻辑",
      b"companion.log" not in new["service.sh"]
      and all(x.encode() in new["bin/zloader"] for x in ("zloader.out", "inject.log", "seed.log"))
      and b"rotate_all_logs" in new["service.sh"])
check("v0.3.2 C：post-fs-data 日志策略已切到单守护（旧 companion 日志仅升级清理）",
      b"seed.log" in new["post-fs-data.sh"]
      and b"for _lf in \"$LOG\" \"$VARDIR/zloader.out\" \"$VARDIR/inject.log\" \"$VARDIR/seed.log\"" in new["post-fs-data.sh"])
check("v0.2.6 D：WebUI 三区底栏 + 四语言 + 换挡 + 安全清日志 + GitHub",
      all(f'data-tab="{i}"' in web for i in ("home", "modules", "settings"))
      and all(x in web for x in ("zh-CN", "zh-TW", "en", "ja"))
      and "use_system_linker.flag" in web
      and ": >" in web
      and "https://github.com/wangxin3531/ZLoader-Vega" in web
      and "https://github.com/wangxin3531/Vector-ZD" in web)
check("v0.2.6 D：WebUI 只当前 Tab 按需加载",
      "switchTab" in web and "loadHome()" in web and "loadModules()" in web
      and "loadSettings()" in web
      and "STATE.tab" in web)
omk_hits = len(re.findall(r"omk", web, re.I))
check("v0.2.7 WebUI 去 OMK：全文不区分大小写 0 命中", omk_hits == 0, f"{omk_hits}")
check("v0.2.7 WebUI 保留 MIUIX · Monet 品牌层", "MIUIX · Monet" in web)
m3_hits = web.count('html[data-ui="m3"]')
check("v0.2.7 WebUI M3 选择器 36 处", m3_hits == 36, f"{m3_hits}")
backdrop_hits = web.count("backdrop-filter:none")
check("v0.2.7 WebUI M3 关闭毛玻璃（全屏页新增 4 处）", backdrop_hits >= 4, f"{backdrop_hits}")
check("v0.2.7 WebUI M3 全宽底栏规则",
      "left:0;right:0;bottom:0;transform:none;width:100%;max-width:none;" in web
      and 'html[data-ui="m3"] .tabbar{' in web)
check("v0.2.7 符号版本：DT_VERDEF/VERDEFNUM 常量与 ElfVerdef/ElfVerdaux 结构",
      "DT_VERDEF: i64 = 0x6fff_fffc" in elf_prod
      and "DT_VERDEFNUM: i64 = 0x6fff_fffd" in elf_prod
      and "struct ElfVerdef" in elf_prod and "struct ElfVerdaux" in elf_prod
      and "fn parse_verdef_table(" in elf_prod
      and "verdef_num > 256" in elf_prod)
check("v0.2.7 符号版本：want_ver 贯通字节查找与磁盘库扫描",
      "fn find_symbol_in_elf_bytes(" in elf_prod
      and "want_ver: Option<&str>" in elf_prod
      and "unsafe fn scan_library_symbol(" in elf_prod
      and "fn versioned_dlsym(" in elf_prod and "libs: &[LoadedLib]" in elf_prod
      and "dlvsym" in elf_prod and "RTLD_NOLOAD" in elf_prod
      and "version_soname_is_safe" in elf_prod)
check("v0.2.7-R2 / v0.5.5：versioned_dlsym 复用现成 libs，单双 @ 版本拆分后扫描",
      "versioned_dlsym(soname, &name, required_ver, libs)" in elf_prod
      and "let libs = loaded_libraries();" not in versioned_block
      and versioned_block.index("scan_library_symbol(lib, base_name, effective_ver)")
          < versioned_block.index("parsed_has_version")
      and "saw_version_section |= parsed_has_version" in versioned_block)
check("v0.2.7 私有导出记录默认/隐藏版本",
      "export_versions: Vec<Option<String>>" in elf_prod
      and "export_hidden: Vec<bool>" in elf_prod
      and "symbol_versions: HashMap<String, Option<String>>" in elf_prod
      and "symbol_hidden: HashMap<String, bool>" in elf_prod)
check("v0.2.7 PT_TLS：TPREL 可诊断错误、tbss 与 modid 防回绕",
      "TlsRelocUnsupported" in elf_prod
      and "TLS_TPREL offset" in elf_prod
      and "normalize_tls_align" in elf_prod
      and "alloc_tls_modid" in elf_prod
      and "TLS_ALLOC_COUNT" in elf_prod and "TLS_FREE_COUNT" in elf_prod)
check("v0.2.7 异常展开：EH_FRAME/EXIDX、phdr 堆副本与 ARM32 查找",
      "PT_GNU_EH_FRAME: u32 = 0x6474_e550" in elf_prod
      and "PT_ARM_EXIDX: u32 = 0x7000_0001" in elf_prod
      and "phdr_copy: Option<std::sync::Arc<Vec<ElfPhdr>>>" in elf_prod
      and "fn copy_phdr_table(" in elf_prod
      and "PRIVATE_DLPI_ADDS" in elf_prod and "PRIVATE_DLPI_SUBS" in elf_prod
      and "zlb_private_unwind_find_exidx" in elf_src
      and "__gnu_Unwind_Find_exidx" in elf_src)
check("v0.2.6 热修：WebUI 应用名与图标（getPackagesInfo JSON + appLabel + ksu://icon）",
      "ksu.getPackagesInfo(JSON.stringify(request)" in web
      and "p.appLabel || p.label || p.appName" in web
      and 'class="app-icon"' in web and 'ksu://icon/' in web
      and 'loading="lazy"' in web and "onerror=" in web
      and "enabled_modules.list" in web and 'data-module-toggle' in web)
check("v0.3.8 任务1：late-trace 只保留 system_server，普通 App 首次同步读",
      "fn dump_trace_later(pid: i32, library: &str, trace_buf_addr: Option<usize>, trace_len_addr: Option<usize>)" in ldr_src
      and "fn schedule_late_trace_once" in ldr_src
      and "fn should_schedule_late_trace(is_server: bool)" in ldr_src
      and "should_schedule_late_trace(is_server)" in ldr_src
      and "trace read once in first injection window" in ldr_src
      and "trace_buf_addr: Option<usize>" in ldr_src
      and "Some(addr) => addr" in ldr_src
      and 'if id == "LSPosed" { primary_framework.as_str() } else { id }' in ldr_src)
check("v0.2.6 热修：monitor 监控 enabled_modules.list",
      "enabled_modules.list" in monitor_src and "enabled_path.clone()" in monitor_src)
check("v0.3.0 E：版本统一 v0.3.0 / 300",
      f"version={PKG_VER}".encode() in new["module.prop"] and f"versionCode={VCODE}".encode() in new["module.prop"]
      and f'"{VER}"' in monitor_src
      and VER in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and VER in read_src_tree("companion/src"))

# ---------------- v0.2.8：嵌套 Zygote / mount ns / late-load / SIGUSR1 ----------------
zyg_src = open(os.path.join(RUST, "common/src/zygote.rs"), encoding="utf-8").read()
ebpf_common_src = open(os.path.join(RUST, "loader/common/src/lib.rs"), encoding="utf-8").read()
ebpf_src = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
reload_sh = new["bin/reload_zloader.sh"].decode()
service_sh = new["service.sh"].decode()

check("v0.2.8 A：common 提供嵌套 Zygote 精确判定与隔离 UID 判定",
      "pub fn is_nested_zygote_comm" in zyg_src
      and all(x in zyg_src for x in ("app_zygote32", "app_zygote64", "webview_zygote32", "webview_zygote64"))
      and "pub fn is_isolated_app(uid: u32)" in zyg_src
      and "nested_zygote_comm_matches_app_and_webview_zygote_only" in zyg_src)
check("v0.2.8 A：eBPF 侧同一判定且主 zygote 仍精确放行",
      "pub fn is_nested_zygote_comm" in ebpf_common_src
      and "is_nested_zygote_comm" in ebpf_src
      and "is_nested_zygote_comm(&new_comm)" in ebpf_src
      and "is_nested_zygote_comm(&child_comm)" in ebpf_src
      and "ZYGOTE_NAME: &[u8] = b\"zygote64\"" in ebpf_src
      and "ZYGOTE_NAME_32: &[u8] = b\"zygote\\0\"" in ebpf_src)
check("v0.2.8 B：monitor seed 先跳过嵌套 Zygote，再 uid==0 + comm 精确 seed",
      "NESTED_ZYGOTE_SKIPPED" in mon_src
      and "common::zygote::is_nested_zygote_comm(comm_bytes)" in mon_src
      and "m.uid() == 0" in mon_src
      and 'comm == "zygote64" || comm == "zygote"' in mon_src
      and "argv0 == b\"zygote64\" || argv0 == b\"zygote\"" in mon_src)
check("v0.2.8 B：loader tracepoint 在 attach 前安全放行并 SIGCONT",
      "common::zygote::is_nested_zygote_comm(&comm)" in ldr_src
      and "common::zygote::is_nested_zygote_comm(&parent_comm)" in ldr_src
      and "common::zygote::is_isolated_app(uid)" in ldr_src
      and "Signal::SIGCONT" in ldr_src
      and ldr_src.index("skip nested/isolated", ldr_src.index("pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig, stop_ms: u32)")) < ldr_src.index("let tracee = Tracee::new_at(pid, stop_ms);", ldr_src.index("pub fn handle_proc_tp(pid: i32, uid: u32, config: &BridgeConfig, stop_ms: u32)")))
check("v0.3.0 热修：loader 严禁读取目标进程 /proc/<pid>/ns/*（防 proc_ns_instantiate 预实例化）",
      "/ns/mnt" not in ldr_src
      and "/proc/{pid}/ns/" not in ldr_src
      and "observe_mount_namespace" not in ldr_src
      and "setns(" not in ldr_src and "unshare(" not in ldr_src)
check("v0.3.0 热修：companion 严禁读取目标进程 /proc/<pid>/attr/current（防 attr inode 预实例化）",
      "/attr/current" not in zc and "peer_scontext" not in zc)
check("v0.2.8 C：载荷 fd 显式 O_CLOEXEC + FD 净增探针 + 单测",
      "custom_flags(libc::O_CLOEXEC)" in lib_src
      and "FdLeakProbe::new(\"after_specialize\")" in lib_src
      and "pub fn open_fd_count" in abi_src
      and "pub struct FdLeakProbe" in abi_src
      and "after_specialize_leaves_zero_leaked_fds" in lib_src)
check("v0.2.8 C：私有 ELF 装载后立即 drop memfd，磁盘库 FD 不驻留",
      "drop(exec_memfd)" in elf_prod
      and "memfd 只作为映射背书" in elf_prod)
check("v0.2.8 D：runtime_state 新字段 lifecycle/nested_zygote_skipped/reload_count 且值受限",
      all(x in mon_src for x in ("lifecycle={lifecycle}", "nested_zygote_skipped={nested_zygote_skipped}", "reload_count={reload_count}"))
      and all(x in mon_src for x in ('LIFECYCLE_POST_FS', 'LIFECYCLE_BOOT_WAIT', 'LIFECYCLE_ACTIVE',
                                     'LIFECYCLE_LATE_LOAD', 'LIFECYCLE_RELOADING', 'LIFECYCLE_CIRCUIT_OPEN'))
      and "runtime_state_formats_lifecycle_and_reload_counters" in mon_src)
check("v0.2.8 E：SIGUSR1 同进程刷新，SIGTERM 落盘后优雅退出",
      "SignalKind::user_defined1()" in mon_src
      and "SignalKind::terminate()" in mon_src
      and "handle_soft_reload" in mon_src and "handle_sigterm" in mon_src
      and "refresh_scope_from_disk" in mon_src
      and "tokio::select!" in mon_src)
check("v0.2.8 F：reload 支持 --soft，仅 USR1 不杀进程",
      "--soft" in reload_sh and "kill -USR1" in reload_sh
      and "SOFT_RELOAD" in reload_sh and "SOFT_RELOAD_FAILED" in reload_sh
      and "kill -9" in reload_sh and "kill -TERM" in reload_sh)
check("v0.2.8 F：reload 先 TERM 等 ≤2s 再 KILL，健康等待 ≤8s",
      "kill -TERM" in reload_sh and "kill -9" in reload_sh
      and "-lt 10" in reload_sh and "/system/bin/sleep 0.2" in reload_sh
      and "-lt 20" in reload_sh and "/system/bin/sleep 0.4" in reload_sh)
check("v0.2.8 G：late-load staging 幂等重建 loader/payload/list，不整体 rm -rf",
      "ensure_staging" in reload_sh and "late staging rebuilt" in reload_sh
      and "liblsposed_loader.so" in reload_sh and "liblsposed.so" in reload_sh
      and "enabled_modules.list" in reload_sh
      and "staging_ready" in reload_sh and "late_stage_last" in service_sh
      and "late_conflict_check" in reload_sh and "CONFLICT_ABORT" in reload_sh
      and "late_stage_ok" in reload_sh and "late_stage_ok" in service_sh
      and "boot_guard.cnt" in reload_sh
      and "ZLB_LATE_LOAD=1" in service_sh and "reload_zloader.sh" in service_sh)
check("v0.2.8 G：service 在 boot_completed 且 staging 缺失时自动拉起",
      "sys.boot_completed" in service_sh and "late-load: staging missing" in service_sh
      and "ZLB_LATE_LOAD=1" in service_sh)
check("v0.3.0 H：WebUI 版本串、零中断热刷按钮与 lifecycle/reload/nested 透出",
      web.count(VER) >= 5
      and "btn-soft" in web and "softReload" in web and "--soft" in web
      and "lifecycle" in web and "reload_count" in web and "nested_zygote_skipped" in web
      and "reload=" in web and "nested=" in web)
check("v0.4.5 H：module.prop 版本/作者正确，updateJson 指向稳定更新清单",
      f"version={PKG_VER}" in mp and f"versionCode={VCODE}" in mp
      and "author=wangxin3531 / Mufanc" in mp
      and "updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update.json" in mp
      and "LICENSE" not in mp)

check("v0.3.0 hotfix AppZygote：tracepoint 在 attach 前按 Groups 空指纹识别 child zygote",
      "pub(crate) fn is_child_zygote_status(status: &str, uid: u32) -> bool" in ldr_src
      and 'line.strip_prefix("Groups:")' in ldr_src
      and "rest.trim().is_empty()" in ldr_src
      and "is_child_zygote_status(&status, uid)" in ldr_src
      and "uid % 100_000 == 1053" in ldr_src
      and "skip child_zygote: empty Groups" in ldr_src
      and "empty_groups_marks_child_zygote_only_for_normal_app_uid" in ldr_src)
check("v0.3.0 hotfix AppZygote：uprobe 路径读取 SpecializeArgs.is_child_zygote 并跳过",
      "pub fn is_child_zygote(&self) -> bool" in open(os.path.join(RUST, "common/src/zygote.rs"), encoding="utf-8").read()
      and "specialize.is_child_zygote()" in ldr_src
      and "is_child_zygote_32" in ldr_src
      and "note_nested_zygote_skip()" in ldr_src)
check("v0.3.0 hotfix AppZygote：comm 去 CR/LF + *_zygote 后缀规则（common 与 ebpf-common 同步）",
      'c.ends_with(b"_zygote")' in open(os.path.join(RUST, "common/src/zygote.rs"), encoding="utf-8").read()
      and 'c.ends_with(b"_zygote")' in open(os.path.join(RUST, "loader/common/src/lib.rs"), encoding="utf-8").read()
      and "detector_zygote" in open(os.path.join(RUST, "common/src/zygote.rs"), encoding="utf-8").read()
      and "nested_zygote_comm_handles_newline_and_suffix" in open(os.path.join(RUST, "loader/common/src/lib.rs"), encoding="utf-8").read())
check("v0.3.0 hotfix AppZygote：eBPF 放行 AID_WEBVIEW_ZYGOTE=1053（setresgid / specialize 两路）",
      "AID_WEBVIEW_ZYGOTE" in ebpf_src
      and "(gid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE" in ebpf_src
      and "(uid as u32) % 100_000 == AID_WEBVIEW_ZYGOTE" in ebpf_src)
check("v0.3.0 hotfix AppZygote：0 新增 ns / attr 探测，提前 return 仍发 SIGCONT",
      "/ns/mnt" not in ldr_src and "/proc/{pid}/attr/current" not in ldr_src
      and "skip child_zygote" in ldr_src
      and "Signal::SIGCONT" in ldr_src)
# ---------------- v0.3.0：WebUI 作用域点选 / 脱敏诊断包 / 日志策略 ----------------
diag_sh = new["bin/export_diag.sh"].decode()
check("v0.3.0 A：export_diag.sh 纳入成品包且 0755",
      "bin/export_diag.sh" in names
      and ((z.getinfo("bin/export_diag.sh").external_attr >> 16) & 0o777) == 0o755)
_diag_src = read_src_tree("loader/userspace/src/diag.rs")
check("v0.5.9 M2：诊断脚本为薄入口，采集字段全部在原生 --diag",
      all(x in diag_sh for x in ("--diag --vardir", "DIAG_OK|", "DIAG_FAIL|", "uname -a",
                                 "/debug_ramdisk/zloader-builtin/zloader"))
      and all(x in _diag_src for x in ("/sdcard/Download", "诊断包-", "DIAG_SUM|", "kern_rel",
                                       "ro.build.version.release", "ro.build.version.sdk",
                                       "ro.product.model", "runtime_state", "module_status.state",
                                       "boot_guard.cnt", "conflict.state", "allow.list",
                                       "deny.list", "enabled_modules.list", "scope_detail.state",
                                       "inject.log", "seed.log", "standalone_manager"))
      and "ro.serialno" not in diag_sh and "IMEI" not in diag_sh
      and "MAC" not in diag_sh and "SSID" not in diag_sh)
check("v0.3.0 终版：WebUI 三区底栏 + 只读作用域弹窗",
      all(f'data-tab="{i}"' in web for i in ("home", "modules", "settings"))
      and all(f'id="view-{i}"' in web for i in ("home", "modules", "settings"))
      and 'data-tab="scope"' not in web and 'id="view-scope"' not in web
      and "openAppPicker" not in web and "renderPicker" not in web
      and "saveScopeEntries" not in web and "removeScopeEntry" not in web
      and "SCOPE_BEGIN" not in web and "SCOPE_END" not in web
      and "scope_detail.state" in web and "scope-sheet-search" in web
      and "scopeReadonlyHint" in web and "metric-scope" in web
      and "ksu.getPackagesInfo" in web and "window.$packageManager" in web
      and "STATE.pkgMap" in web)
check("v0.3.0 终版：概览一键同步 + 设置外部作用域开关",
      "btn-sync" in web and "syncAndReload" in web and "zl_scope_sync" in web
      and "reload_zloader.sh --soft" in web
      and "expand_external_scope.flag" in web and "sw-expand-external" in web
      and "setExpandExternal" in web and "EXPAND_OK" in web
      and "scopeSyncTitle" in web and "expandExternal" in web)
check("v0.5.9：原生诊断透出 expand_external_scope 布尔字段",
      "expand_external_scope" in _diag_src
      and "expand_external_scope=0|1" not in _diag_src)
check("v0.3.0 C：WebUI 导出诊断包入口与 DIAG_OK 解析",
      "btn-export-diag" in web and "export_diag.sh" in web
      and "DIAG_OK|" in web and "diagExported" in web and "diagExportFail" in web)
check("v0.3.0 D：版本统一 v0.3.0 / 300",
      f"version={PKG_VER}".encode() in new["module.prop"]
      and f"versionCode={VCODE}".encode() in new["module.prop"]
      and f'"{VER}"' in monitor_src
      and VER in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and VER in read_src_tree("companion/src"))
check("v0.3.0 D：WebUI 版本串与四语言终版文案",
      web.count(VER) >= 5
      and all(x in web for x in ("scopeReadonlyHint", "scopeSyncTitle", "expandExternal",
                                 "syncScope", "diagExport", "scopeUid"))
      and web.count("zh-CN") >= 1 and web.count("zh-TW") >= 1 and web.count('"en"') >= 1 and web.count('"ja"') >= 1)

# ---------------- v0.3.0 公开发布版收口 ----------------
allow_src = open(os.path.join(MOD, "config/allow.list"), encoding="utf-8").read()
check("v0.3.0：默认白名单净化（无测试包残留，仅保留系统 uid 与 manager）",
      "com.coloros.calculator" not in allow_src
      and all(x in allow_src for x in ("uid:1000", "uid:1001", "uid:2000", "org.matrix.vector.manager")))

svc_src = open(os.path.join(MOD, "service.sh"), encoding="utf-8").read()
pfd_src = open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
diag_src = open(os.path.join(MOD, "bin/export_diag.sh"), encoding="utf-8").read()
uninst_src = open(os.path.join(MOD, "uninstall.sh"), encoding="utf-8").read()

_rot = read_src_tree("loader/userspace/src/log_rotate.rs")
check("v0.5.9：service.sh 调 --rotate-logs，策略与 120 行尾部在原生实现",
      "--rotate-logs" in svc_src and "log_policy.conf" not in svc_src
      and "TAIL_LINES: usize = 120" in _rot and "max_kb" in _rot and "keep_backup" in _rot)
check("v0.5.9：service.sh 已无 Shell rotate_log 定义（唯一实现在 zloader）",
      svc_src.count("rotate_log() {") == 0)
check("v0.3.0：post-fs-data.sh 含 clean_on_boot 开机清理分支",
      "clean_on_boot" in pfd_src and "log_policy.conf" in pfd_src)
check("v0.5.9：原生诊断按 diag_keep 裁剪并透出日志策略字段",
      "diag_keep" in _diag_src and "log_max_kb" in _diag_src
      and "log_keep_backup" in _diag_src and "log_clean_on_boot" in _diag_src
      and "expand_external_scope" in _diag_src)
check("v0.3.0：uninstall.sh 先 SIGTERM 优雅退出守护再清残留",
      "kill -TERM" in uninst_src and "zloader.pid" in uninst_src and "companion.pid" in uninst_src)

ebpf_v030 = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
zl_sync_src = read_src_tree("loader/userspace/src/sync_scope.rs")
check("v0.3.0：eBPF is_32_bit 不再 .unwrap()（读线程信息失败安全回退 false）",
      "bpf_probe_read_kernel(&(*task).thread_info).unwrap()" not in ebpf_v030
      and "Err(_) => return false" in ebpf_v030)

check("v0.3.0：WebUI 日志策略控件 + 只读作用域弹窗 + 严格串联",
      "log_policy.conf" in web and "val-log-max" in web and "sw-clean-boot" in web
      and "logMaxTitle" in web and "cleanBoot" in web
      and "scope_detail.state" in web and "scope-sheet-search" in web
      and "SYNC_OK" in web and "POLICY_OK" in web)
check("v0.3.0：WebUI 三区后不再保留 allow/deny 在线编辑器",
      "saveScopeEntries" not in web and "data-scope-remove" not in web
      and "data-picker-pkg" not in web and "target + \".tmp\"" not in web
      and "config/allow.list" not in web)

# 交付采集脚本不含本机开发机硬编码用户路径（构建脚本的工具链路径不在此列）
_priv_files = ["capture_boot_logcat.sh", "collect_stage2_logs.sh", "verify_device.ps1"]
_priv_hit = []
for _fn in _priv_files:
    _fp = os.path.join(RUST, "scripts", _fn)
    if os.path.exists(_fp):
        _t = open(_fp, encoding="utf-8", errors="ignore").read()
        if "/Users/VIP" in _t or "/c/Users/VIP" in _t or "C:\\Users\\VIP" in _t:
            _priv_hit.append(_fn)
check("v0.3.0：交付采集脚本不含本机用户硬编码路径", not _priv_hit, ",".join(_priv_hit))

readme = open(os.path.join(SRC_ROOT, "README.md"), encoding="utf-8").read()
check("v0.3.0：README 移除过期 beta 索引与目录残留，含多 eBPF 共存说明",
      "v0.1-beta7" not in readme and "vector-zd/" not in readme
      and "unmap_uprobes" in readme and "tracepoint" in readme)

check("v0.3.0 scope：eBPF task 事件先固定偏移栈拷贝再判 nested",
      "read_volatile(&event.new_comm[i])" in ebpf_v030
      and "read_volatile(&event._comm[i])" in ebpf_v030
      and "is_nested_zygote_comm(&event.new_comm)" not in ebpf_v030
      and "is_nested_zygote_comm(&event._comm)" not in ebpf_v030)
check("v0.3.0 scope：nested_zygote_skip 计数后立即发布 runtime_state",
      "fn note_nested_zygote_skip()" in monitor_src
      and "NESTED_ZYGOTE_SKIPPED.fetch_add(1, Ordering::Relaxed);" in monitor_src
      and "publish_runtime_state();" in monitor_src
      and "nested_zygote_skipped" in monitor_src)
check("v0.3.0 scope：loader 按进程过滤模块清单并在 tracepoint 空派发时 SIGCONT 返回",
      "pub(crate) fn filter_modules_for_process(" in ldr_src
      and "filter_modules_for_process(" in ldr_src
      and "skip empty_dispatch: uid={uid} pkg={pkg}" in ldr_src
      and "filter_modules_for_process_cached(" in ldr_src
      and "read_enabled_modules_with_path()" in ldr_src
      and "&pkg" in ldr_src)
check("v0.3.0 scope：zl_scope_sync 扫描模块 scopes 且无 Vector DB 时仍继续",
      "collect_module_scope_entries" in zl_sync_src
      and "module_scopes_dir()" in zl_sync_src
      and "module_scopes={}" in zl_sync_src
      and "Vec::new()" in zl_sync_src
      and "std::process::exit(2)" not in zl_sync_src)
check("v0.5.9 scope：service 镜像收口 --stage --mirror-only，真源仍是 VARDIR/scopes",
      "--stage --mirror-only" in svc_src
      and 'SCOPE_SRC="$MODDIR/config/scopes"' not in svc_src
      and 'SCOPE_SRC="$VARDIR/scopes"' in sa
      and 'SCOPE_DST="$MIRROR_DIR/scopes"' in sa
      and 'SCOPE_DST="$VARDIR/scopes"' not in sa)
check("v0.3.0 scope：WebUI 模块页四模式面板与双写热生效",
      "data-module-scope" in web and "scope-mode-grid" in web
      and all(x in web for x in ("scopeGlobal", "scopeSystem", "scopeScoped", "scopeNone"))
      and "pm list packages -3" in web and "SCOPE_OK" in web
      and "config/scopes" in web and "zl_scope_sync" in web
      and r'chmod 0755 \"${R%/*}\" \"${P%/*}\"' in web)

check("v0.3.0 webui-scope：moduleScopeCmd 管道符已正确引用",
      "echo MS|FILE" not in web and "echo MS|ABSENT" not in web
      and "echo 'MS|FILE'" in web and "echo 'MS|ABSENT'" in web)
check("v0.3.0 webui-scope：模块列表 shell 端过滤非法模块 ID",
      r'case \"$id\" in *[!A-Za-z0-9._-]*|*..*) continue' in web)
check("v0.3.0 webui-scope：moduleScopeCmd / scopeSaveCmd 双入口校验模块 ID",
      "if (!MOD_ID_RE.test(id)) return \"echo 'BADID'; exit 2\";" in web
      and web.count("if (!MOD_ID_RE.test(id))") >= 3
      and "(?!.*\\.\\.)" in web
      and "if (!/^(global|system|scoped|none)$/.test(mode))" in web)
check("v0.3.0 webui-scope：仅系统服务提示包含密钥模块/闪退引导",
      "scopeSystemHint" in web and "密钥" in web and "闪退" in web)

# v0.3.0：第三方 KSU 模块自动分类与作用域桥接
scope_src = open(os.path.join(RUST, "common/src/scope.rs"), encoding="utf-8").read()
check("v0.3.0 ksu-auto：common 纯函数分类器覆盖四类与框架排除",
      "pub enum ModuleCategory" in scope_src
      and "pub fn classify_external_module" in scope_src
      and all(x in scope_src for x in ("KeymintSystem", "ApplistHide", "SeccompFilter", "Generic"))
      and "FRAMEWORK_MODULE_IDS" in scope_src
      and "is_framework_module" in scope_src)
check("v0.3.0 decouple：allow.list 自动区块只收 Vector raw，第三方 scope 不再混写",
      "fn compose_synced(raw: &[String], deny: &[String])" in zs
      and "for entry in module_scopes" not in zs
      and "for entry in external" not in zs
      and "compose_synced(&raw, &deny)" in zs
      and "collect_module_scope_entries(&enabled, &runtime_scopes)" in zs
      and "module_scopes={}" in zs)
check("v0.3.0 decouple：monitor 直接消费 scopes 且只并入 merged",
      all(x in monitor_src for x in ("module_scope_extras", "ScopeOrigin::ModuleScope",
                                     "scope_plan_with_extras", "module_scope_watch_paths",
                                     "watch.replace_paths", "module_categories.state"))
      and "for id in modules" in monitor_src
      and "refresh_lsposed_uids(&plan.base_entries" in monitor_src
      and "parse_scope_keys(&plan.merged" in monitor_src)
check("v0.3.0 media-provider：分类、默认两包与自动迁移/手工保护",
      "MediaProvider" in scope_src
      and all(x in scope_src for x in ("fusehide", "fuse_hide", "mediaprovider", "media_provider"))
      and "MEDIA_PROVIDER_SCOPE_ENTRIES" in zs
      and "com.android.providers.media.module" in zs
      and "com.google.android.providers.media.module" in zs
      and "ModuleCategory::MediaProvider" in zs
      and "fusehide_defaults_to_two_media_provider_packages" in zs
      and "old_generic_auto_file_migrates_to_media_provider" in zs
      and "manual_fusehide_file_is_never_overwritten" in zs)
check("v0.3.0 webui-media：四语言标签与炭灰夜景主题不回退纯黑",
      web.count("catMedia:") == 4
      and "存储路径 / MediaProvider" in web
      and "Storage / MediaProvider" in web
      and "--bg:#1b1d22" in web and "--card-solid:#262930" in web
      and "--bg:#1d2026" in web and "--card-solid:#272b33" in web
      and "--bg:#0a0f0d" in web and "--card-solid:#1a221e" in web)
check("v0.3.0 ksu-auto：zl_scope_sync 只读桥接与路径/符号链接防护",
      all(x in zs for x in ("bridge_external_module_scope", "scope_pkg_is_valid",
                             "scope_uid_value", "module_id_is_safe", "read_external_file",
                             "symlink_metadata", "trim_end_matches(['!', '?'])"))
      and "/data/adb/modules/<module_id>" not in zs)
check("v0.3.0 ksu-auto：手工锁定/自动头可更新/状态摘要/参数与计数",
      "AUTO_HEADER_PREFIX" in zs and "# auto-classified: {}" in zs
      and "has_manual" in zs and 'origin: "manual"' in zs
      and "module_categories.state" in zs and "auto_classified={auto_classified}" in zs
      and "bridged={bridged}" in zs and "--no-auto-classify" in zs
      and "KeymintSystem" in zs and "SeccompFilter" in zs)
check("v0.3.0 media-provider：不误标建议收窄、不误报 system_server 重启",
      'var suggest = (c.category === "seccomp_filter" || c.category === "generic") && c.source === "default";' in web
      and 'return c.category === "keymint_system" || c.category === "applist_hide";' in web
      and "media_provider" not in web.split('var suggest =',1)[1].split(';',1)[0])
check("v0.3.0 ksu-ui：概览/模块初始化卡、确认热刷、恢复自动归类",
      all(x in web for x in ("scope-init-home", "scope-init-modules",
                             "data-scope-init-confirm", "data-scope-init-adjust",
                             "scope-restore-auto", "scope_init.stamp",
                             "module_categories.state", "scopeInitSuggest"))
      and "confirmScopeInit" in web and "restoreAutoScope" in web)
check("v0.3.0 ksu-ui：四语言分类/初始化/建议重启词条齐备",
      web.count("catKeymint:") == 4 and web.count("catApplist:") == 4
      and web.count("scopeInitTitle:") == 4 and web.count("scopeInitDoneRestart:") == 4
      and web.count("scopeRestoreAuto:") == 4)
check("v0.3.0 ksu-ui：单应用/独立范围显示与手工全局锁定",
      "then sm=system; else sm=scoped; fi;" in web
      and "printf '%s\\\\n' '*'" in web
      and "rm -f \\\"$R\\\" \\\"$P\\\" || exit 6;" not in web)
check("v0.3.0 ksu-auto：常驻/临时 Root 均默认自动分类且模块根可推导",
      'ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync"' in sa
      and '"$MODDIR/bin/zl_scope_sync" >> "$LOG"' in svc_src
      and 'std::env::var("ZLOADER_MODDIR")' in zs
      and 'module_root().join("modules")' in zs)
check("v0.3.8 任务2：uprobe attach 后读 x1/r1 真实 uid 再判空派发",
      "tracee.arg(config.entry_sp, &backup, 1)" in ldr_src
      and "read_pid_uid(pid)" not in ldr_src
      and "skip empty_dispatch" in ldr_src and "path=uprobe" in ldr_src
      and "post-attach x1/r1" in ldr_src
      and "filter_modules_for_process(" in ldr_src)
check("v0.3.0 observability：boot cfg 落盘日志同时记录模块 ID 摘要",
      "fn module_ids_summary" in ldr_src and "mods={mods_summary}" in ldr_src
      and "mods_bytes={mods_len}" in ldr_src)
check("v0.3.0 late-inject：reinject 先判 maps 已加载，再写 boot cfg 并带 timeout/detach",
      "fn process_has_library" in ldr_src
      and "already loaded, skip" in ldr_src
      and "fn wait_syscall_stop" in ldr_src
      and "write_boot_cfg(" in ldr_src
      and "ptrace::detach(tracee.pid, None)" in ldr_src
      and "system_server" in ldr_src)
check("v0.3.0 late-inject：companion broker 优先跟随 ZLOADER_VARDIR",
      "fn companion_broker_path_in" in ldr_src
      and "companion_broker_path_in(crate::monitor::state_dir())" in ldr_src
      and 'const BROKER_SOCK: &str = "/data/adb/zloader-vector/companion_broker.sock"' not in ldr_src)
check("v0.3.0 temp-root：载荷探测 zygisk/<abi>.so 优先于 lib/<abi>/libzygisk.so",
      'for _vp in "$_vpd/zygisk/arm64-v8a.so" "$_vpd/lib/arm64-v8a/libzygisk.so"' in common_txt
      and 'for _vp in "$_vpd/zygisk/armeabi-v7a.so" "$_vpd/lib/armeabi-v7a/libzygisk.so"' in common_txt)
check("v0.3.0 temp-root：镜像第三方模块/scopes/enabled 并调用 zl_scope_sync",
      'MIRROR_DIR/modules32' in sa and 'enabled_modules.list seeded' in sa
      and 'SCOPE_SRC="$VARDIR/scopes"' in sa
      and 'SCOPE_DST="$MIRROR_DIR/scopes"' in sa
      and 'ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync"' in sa)
start_body = sa[sa.index("cmd_start() {"):sa.index("cmd_stop() {")]
check("v0.3.0 temp-root：冲突/根cgroup/镜像/companion/Vector/zloader 顺序",
      'late_conflict_check ||' in start_body
      and 'migrate_root_cgroup' in start_body
      and 'prepare_standalone_mirror' in start_body
      and 'run_standalone_scope_sync' in start_body
      and 'companion broker ready' not in start_body
      and 'standalone_companion.pid' in start_body
      and 'detect_primary_framework' in start_body
      and 'standalone_vectord.pid' in start_body
      and 'zloader started' in start_body)
check("v0.3.0 temp-root：alive_pid 支持 cmdline 清空后的 exe/comm 回退 / 僵尸过滤",
      'readlink "/proc/$_ap/exe"' in common_txt and '[ "$_ast" = Z ]' in common_txt
      and '. "$MODDIR/bin/common_lib.sh"' in svc_src
      and 'alive_pid() {' not in svc_src)
check("v0.3.0 temp-root：零策略时 hot_apply_sepolicy 直接跳过",
      'if [ -z "$_rules" ] && [ "$_need" = 0 ]; then' in sa and "no non-empty rule to apply" in sa)

# v0.3.0 本轮：通用配置桥接 + WebUI 中文应用名搜索 + 开机零窗口期
check("v0.3.0 bridge：外部候选覆盖 apps.list / targets.txt / config 与 legacy target/config",
      all(x in zs for x in ('dir.join("apps.list")', 'dir.join("targets.txt")',
                            'dir.join("config")', 'legacy.join("target.txt")',
                            'legacy.join("config")'))
      and "FILE_SUFFIXES" in zs and "1024 * 1024" in zs
      and "meta.len() > 1024 * 1024" in zs)
check("v0.3.0 bridge：结构化配置只收 value，跳过 JSON key 与文件名后缀",
      "strict_external_pkg" in zs and "structured_external_entries" in zs
      and "let is_key = j < bytes.len() && bytes[j] == ':'" in zs
      and "trim_end_matches(['!', '?'])" in zs
      and "KeymintSystem" in zs and "ApplistHide" in zs)
check("v0.3.0 webui：中文应用名显示、双字段搜索与 ksu 包信息兼容降级",
      "packageEntriesFromInfo" in web and "appLabelForPkg" in web
      and "loadModuleAppLabels" in web and "moduleAppSorted" in web
      and 'listPackages("user")' in web and "ksu.getPackagesInfo" in web
      and "i += 80" in web and "pm list packages -3" in web
      and all(x in web for x in ("搜索应用名或包名…", "搜尋應用名稱或包名…",
                                 "Search app name or package…", "アプリ名またはパッケージ名を検索…"))
      and web.count("scopeSearchApp:") == 4)
check("v0.3.0 post-fs-data：镜像前零窗口期自动分类，且失败不阻断开机",
      "5.6a v0.3.0：开机零窗口期自动分类" in pfd_src
      and 'ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync" >> "$LOG" 2>&1 || true' in pfd_src
      and '[ -x "$MODDIR/bin/zl_scope_sync" ]' in pfd_src
      and pfd_src.index("5.6a v0.3.0") < pfd_src.index("5.6b v0.3.5")
      and pfd_src.index("zl_scope_sync") < pfd_src.index('SCOPE_SRC="$VARDIR/scopes"'))

check("v0.3.0 elf-unload：ZlbBootCfg 增加私有映射三字段并对齐版本",
      "pub self_base: u64" in br_src and "pub self_len: u64" in br_src
      and "pub munmap_addr: u64" in br_src
      and "ZLB_BOOT_CFG_VERSION: u32 = 2" in br_src
      and "CFG_OFF_MODS_BUF: usize = 72" in br_src
      and "BOOT_CFG_SIZE: usize = 72 + 4096" in ldr_src
      and "BOOT_CFG_VERSION: u32 = 2" in ldr_src)
check("v0.3.0 elf-unload：UnloadPlan 显式出参与 dlclose/munmap 优先级",
      "pub struct UnloadPlan" in br_src and "pub fn_addr: usize" in br_src
      and "pub arg0: usize" in br_src and "pub arg1: usize" in br_src
      and "pub fn plan_self_unload" in br_src
      and "if handle != 0 && dlclose != 0" in br_src
      and "if base != 0 && len != 0 && munmap != 0" in br_src
      and "NO_SELF_UNLOAD_FLAG" in br_src)
check("v0.3.0 elf-unload：AArch64 trampoline 48B 栈 + x16 尾调 + x30 恢复",
      "sub sp, sp, #0x30" in br_src and "str x0, [sp, #24]" in br_src
      and "ldr x16, [sp, #0]" in br_src and "ldr x30, [sp, #24]" in br_src
      and "br x16" in br_src)
check("v0.3.0 elf-unload：ARM32 trampoline 16B plan 区 + Thumb bx 尾调",
      "sub sp, sp, #16" in br_src and "ldr r3, [sp, #0]" in br_src
      and "mov lr, r2" in br_src and "bx r3" in br_src
      and "bx r2" in br_src)
check("v0.3.0 elf-unload：x86_64 trampoline 32B 栈 + jmp fn_addr",
      "sub rsp, 32" in br_src and "mov rdi, [rsp+8]" in br_src
      and "mov rsi, [rsp+16]" in br_src and "push rcx" in br_src
      and "jmp rax" in br_src)
check("v0.3.0 elf-unload：loader 记录私有 base/len 并解析 libc munmap",
      "dyn_private_base: u64" in ldr_src and "dyn_private_len: u64" in ldr_src
      and "wrapper.dyn_private_base = base as u64" in ldr_src
      and "wrapper.dyn_private_len = total as u64" in ldr_src
      and 'find_symbol_addr("libc.so", "munmap")' in ldr_src
      and "private munmap fallback" in ldr_src)
check("v0.3.0 elf-unload：system_server 五项自卸载字段强制归零",
      "fn self_unload_fields" in ldr_src
      and "if is_server {" in ldr_src and "SelfUnloadFields::default()" in ldr_src
      and "if !is_server && wrapper.dyn_handle != 0" in ldr_src
      and "let munmap_lookup = if !is_server" in ldr_src)
check("v0.3.0 elf-unload：旧 bridge v1 目标回退 legacy 布局，避免 v2 偏移覆盖",
      "target bridge is ZlbBootCfg v1" in ldr_src
      and "tracee.peek32(cfg_addr + 4)" in ldr_src
      and "use legacy layout" in ldr_src)
check("v0.3.0 elf-unload：自卸载后 late-trace EFAULT 安静跳过 + reinject 防重复",
      "bridge trace buffer unavailable" in ldr_src
      and "ss_reinject_marker_matches" in ldr_src
      and "record_ss_reinject" in ldr_src
      and "ss_reinjected.pid" in ldr_src
      and "proc_start_ticks" in ldr_src)

# ---------------- v0.3.2 单守护 + 临时 Root 软重启 ----------------
pfd_src = new["post-fs-data.sh"].decode()
svc_src = new["service.sh"].decode()
seed_src = new["bin/seed_enabled_modules.sh"].decode()
soft_src = new["bin/soft_reboot_prep.sh"].decode()
all_scripts = "\n".join((sa, common_txt, reload_sh, soft_src, pfd_src))
diag2 = new["bin/export_diag.sh"].decode()
allow2 = new["config/allow.list"].decode()
custom2 = new["customize.sh"].decode()
sa2 = new["start_standalone.sh"].decode()
bti_build = open(os.path.join(RUST, "scripts/build_linux.sh"), encoding="utf-8").read()
bridge_src = open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read()
loader_src_v038 = read_src_tree("loader/userspace/src/loader")
monitor_src_v038 = read_src_tree("loader/userspace/src/monitor")
abi_src_v038 = open(os.path.join(RUST, "api/lsposed-loader/src/abi.rs"), encoding="utf-8").read()
ebpf_src_v038 = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
after_specialize_seg = bridge_src.split('extern "C" fn after_specialize', 1)[1].split("#[no_mangle]", 1)[0]

check("v0.3.8 任务1：普通 App 不调度 3 秒延时 attach",
      "should_schedule_late_trace(is_server)" in loader_src_v038
      and "is_server || enabled_modules_configured" not in loader_src_v038
      and "trace read once in first injection window" in loader_src_v038)
check("v0.3.8 任务2：uprobe 空派发改在 attach 后读 x1/r1",
      "tracee.arg(config.entry_sp, &backup, 1)" in loader_src_v038
      and "read_pid_uid(pid)" not in loader_src_v038
      and "post-attach x1/r1" in loader_src_v038)
check("v0.3.8 任务3：setcontext hook 保存/恢复 errno 并无损透传返回值",
      "entry_errno" in bridge_src and "call_orig(" in bridge_src)
check("v0.3.8 任务4：tracepoint gids 真实回填 + getFlags 官方位",
      "current_process_groups()" in bridge_src
      and "PROCESS_GRANTED_ROOT" in abi_src_v038 and "PROCESS_ON_DENYLIST" in abi_src_v038)
check("v0.3.8 任务5：ZYGOTE_CHILDREN 仅清理正 pid",
      "if pid > 0 {" in ebpf_src_v038 and "ZYGOTE_CHILDREN.remove(&pid)" in ebpf_src_v038)
check("v0.3.8 任务6：BPF_MAP_UPDATE_BATCH 100 条门槛与回退",
      "BATCH_UPDATE_THRESHOLD: usize = 100" in monitor_src_v038
      and "BPF_MAP_UPDATE_BATCH" in monitor_src_v038
      and "batch_map_update=" in monitor_src_v038)

check("v0.3.9 任务1：常驻 Worker 池、匿名 SCM_RIGHTS 与崩溃重试",
      "struct PersistentWorkerPool" in zc
      and "Mutex<HashMap<String, PersistentWorker>>" in zc
      and "MAX_PERSISTENT_WORKERS: usize = 32" in zc
      and "MAX_INFLIGHT_PER_WORKER: usize = 16" in zc
      and "SOCK_SEQPACKET | libc::SOCK_CLOEXEC" in zc
      and "--companion-worker-daemon" in zc
      and "libc::SCM_RIGHTS" in zc
      and "RTLD_NOW | libc::RTLD_LOCAL" in zc
      and "libc::WNOHANG" in zc
      and "persistent worker" in zc)
_serve_loaded_body = zc.split("fn serve_loaded_client(", 1)[1].split("fn serve_persistent_worker(", 1)[0]
check("v0.3.9 P0：serve_loaded_client 不再用 task_count 跳过 close_client",
      "tasks > 1" not in _serve_loaded_body
      and "task_count()" not in _serve_loaded_body
      and "close_client(client_fd, inode);" in _serve_loaded_body
      and "persistent_worker_closes_client_fd_after_sync_entry" in zc)

check("v0.4.0 任务1：安装期硬门禁 / Root 识别 / boot_plan.conf",
      "PLAN_DIR=/data/adb/zloader-vector" in custom2
      and "_zl_cfg_has()" in custom2
      and "HAS_TRACEPOINT" in custom2
      and "HAS_UPROBE" in custom2
      and "ROOT_TYPE=temp_root" in custom2
      and "RECOMMENDED_ENGINE" in custom2
      and "BOOT_STRATEGY" in custom2
      and "boot_plan.conf" in custom2
      and "updateJson=https://raw.githubusercontent.com/wangxin3531/ZLoader-Vega/main/update.json" in new["module.prop"].decode()
      and "abort \"! Installation blocked" in custom2
      and "getevent" not in custom2
      and "compat_fallback.flag" not in custom2
      and "sleep 1" not in custom2
      and "exit 0" not in custom2)
check("v0.4.5 任务1：无 XP 载荷独立运行，post-fs/reload/service/soft-reboot 不再强依赖 liblsposed.so",
      "未发现已启用的 XP 框架载荷，以独立模式运行" in pfd_src
      and "[❌ Failed] Runtime payload missing" not in pfd_src
      and 'if [ -n "$PAYLOAD_SRC" ]; then\n    cp -f "$PAYLOAD_SRC" "$LSPDIR/liblsposed.so"' in pfd_src
      and 'printf \'%s\\n\' "$PRIMARY_ID" > "$LSPDIR/primary_framework.id"' in pfd_src
      and 'staging_ready() { [ -f "$LSPDIR/liblsposed_loader.so" ]; }' in reload_sh
      and 'sync_primary_identity() {' in common_txt
      and '_spi_src=$(find_payload)' in common_txt
      and '[ ! -f "$_lsp/liblsposed.so" ]' not in service_sh
      and '[ -f "$LSPDIR/liblsposed_loader.so" ] || LSPDIR=/debug_ramdisk/zloader-lsposed' in soft_src
      and 'boot_plan_engine()' in common_txt
      and 'apply_boot_plan_engine' in reload_sh)

check("v0.4.5 任务1/2：五框架探测、primary_framework.id 与核心框架作用域门禁",
      all(x in pfd_src for x in (
          "/data/adb/modules/lsposed/zygisk/arm64-v8a.so",
          "/data/adb/modules/lsposed/extras/lsposed/liblspd.so",
          "/data/adb/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so",
          "/data/adb/modules/jingmatrix_lsposed/extras/lsposed/liblspd.so",
          "/data/adb/modules/lsposed/zygisk/armeabi-v7a.so",
          "/data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so",
      ))
      and 'PRIMARY_ID=${mod_root##*/}' in pfd_src
      and 'rm -f "$LSPDIR/primary_framework.id" "$LSPDIR/liblsposed.so"' in pfd_src
      and all(x in (reload_sh + common_txt + pfd_src) for x in (
          "/data/adb/modules/lsposed/zygisk/arm64-v8a.so",
          "/data/adb/modules/jingmatrix_lsposed/zygisk/arm64-v8a.so",
          "/data/adb/modules/lsposed/zygisk/armeabi-v7a.so",
          "/data/adb/modules/jingmatrix_lsposed/zygisk/armeabi-v7a.so",
      ))
      and 'sync_primary_identity' in reload_sh
      and 'fn active_primary_module_id() -> Option<String>' in abi_src
      and 'active_primary_module_id().unwrap_or_else(|| "vector_zd".to_string())' in abi_src
      and 'const CORE_MODULES: [&str; 5]' in zc
      and all(f'"{x}"' in zc for x in (
          "vector_zd", "zygisk_vector", "zygisk_lsposed", "lsposed", "jingmatrix_lsposed"))
      and 'fn all_core_framework_modules_require_lsposed_scope()' in zc
      and 'pub(crate) fn active_primary_framework_id() -> Option<String>' in monitor_src
      and 'fn active_primary_framework_id() -> Option<String>' in ldr_src
      and 'primary_framework.as_str()' in ldr_src
      and 'let primary = active_primary_framework_id();' in monitor_src
      and 'pub const FRAMEWORK_MODULE_IDS: [&str; 8]' in scope_src
      and all(f'"{x}"' in scope_src for x in ("lsposed", "jingmatrix_lsposed"))
      and 'var PRIMARY_XP_IDS = ["vector_zd", "zygisk_vector", "zygisk_lsposed", "lsposed", "jingmatrix_lsposed"];' in web
      and 'PRIMARY_XP_IDS.indexOf(m.id) >= 0' in web
      and 'esc(t("noMainFramework"))' in web)

check("v0.4.5-R1：AID_ARTD 仅放行 broker 与核心框架握手",
      "const UID_ARTD: u32 = 1082;" in zc
      and zc.count("if uid == 0 || uid == 1000 || uid == UID_ARTD") == 2
      and "fn artd_allowed_for_core_broker_but_not_other_system_uids" in zc
      and "if uid == UID_RADIO || uid == UID_SHELL || uid < UID_FIRST_APP" in zc)

check("v0.4.0 任务2：companion 临时 Root 路径解耦与 lsposed 清单跟随 VARDIR",
      "ZLOADER_MODULES_DIR" in zc
      and "fn modules_roots()" in zc
      and "fn module_dir(" in zc
      and "fn lsposed_uids_paths()" in zc
      and "temp_root_modules_dir_resolves_and_rejects_escape" in zc
      and "fn lsposed_snapshot(" in zc)
check("v0.4.0 任务3：standalone 导出独立路径并补 restart/doctor/状态字段",
      'export ZLOADER_MODULES_DIR="$MODULES_DIR"' in sa2
      and 'export ZLOADER_VARDIR="$VARDIR"' in sa2
      and "cmd_restart()" in sa2
      and "cmd_doctor()" in sa2
      and "PERSISTENT_WORKERS:" in sa2
      and "SCOPE_COUNT:" in sa2
      and "CRASH_COUNT:" in sa2
      and "RECOMMENDED_ENGINE:" in sa2
      and "boot_plan_engine()" in common_txt
      and "apply_boot_plan_engine" in sa2
      and "ZLOADER_FORCE_UPROBE" in common_txt
      and "RECOMMENDED_ENGINE=" in pfd_src
      and "ZLOADER_FORCE_UPROBE" in read_src_tree("loader/userspace/src/monitor")
      and "restart) cmd_restart" in sa2
      and "doctor)  cmd_doctor" in sa2)

check("v0.3.9 任务2：api_get_flags 恢复官方语义，普通进程返回 0",
      "fn process_flags_from_boot_cfg(_want_lsposed: bool) -> u32 {\n    0\n}" in abi_src_v038
      and "PROCESS_GRANTED_ROOT" in abi_src_v038
      and "PROCESS_ON_DENYLIST" in abi_src_v038)
check("v0.3.9 任务3：setcontext gids 三路径对齐 + BpfMapBatchAttr 可变回写",
      "vals[3] = new_int_array_from(env, &current_process_groups()) as u64;" in bridge_src
      and "let mut attr = BpfMapBatchAttr" in monitor_src_v038
      and "&mut attr as *mut BpfMapBatchAttr" in monitor_src_v038)

check("v0.3.2：成品包无独立 bin/zl_companion，zloader 内含 companion 标头",
      "bin/zl_companion" not in names
      and f"zloader companion start ({VER}".encode() in zl
      and b"zl_companion start (" not in zl)
check("v0.3.8：module.prop 版本 v0.3.8 / 308",
      f"version={PKG_VER}".encode() in new["module.prop"] and f"versionCode={VCODE}".encode() in new["module.prop"])
check("v0.3.2：post-fs-data 按 sys.boot_completed 区分冷启动/软重启",
      "sys.boot_completed" in pfd_src and "_bc" in pfd_src
      and 'if [ "$_bc" = "1" ]' in pfd_src
      and 'echo 1 > "$BG_CNT"' in pfd_src
      and 'rm -f "$VARDIR/trying"' in pfd_src)
check("v0.3.2：customize 仅在 tripped 存在时移除自动 disable",
      'if [ -f "$VAR_DIR/boot_guard.tripped" ]' in custom2
      and ('rm /data/adb/modules/zloader_core/disable' in custom2
           or 'rm -f /data/adb/modules/zloader_core/disable' in custom2)
      and ('rm "$VAR_DIR/boot_guard.cnt"' in custom2
           or 'rm -f "$VAR_DIR/boot_guard.cnt"' in custom2))
check("v0.3.2：首次白名单播种脚本只认文件不存在，保留用户空文件",
      '[ -f "$WL" ] && exit 0' in seed_src
      and 'sort -u "$TMP"' in seed_src
      and "chmod 0644" in seed_src
      and "enabled_modules.list" in seed_src)
check("v0.3.2：post-fs-data 在 zl_scope_sync 与白名单同步前播种",
      'bin/seed_enabled_modules.sh' in pfd_src
      and pfd_src.index('seed_enabled_modules.sh') < pfd_src.index('WL_SRC="$VARDIR/enabled_modules.list"')
      and pfd_src.index('seed_enabled_modules.sh') < pfd_src.index('ZLOADER_MODDIR="$MODDIR" ZLOADER_VARDIR="$VARDIR" "$MODDIR/bin/zl_scope_sync"'))
check("v0.3.2：reload_zloader 首次播种且 staging 重建后执行",
      'bin/seed_enabled_modules.sh' in new["bin/reload_zloader.sh"].decode()
      and 'ensure_companion' not in new["bin/reload_zloader.sh"].decode())
check("v0.3.2：service.sh 原子 mkdir 锁 + 活主复核 + 单 supervisor",
      'acquire_supervisor_lock' in svc_src
      and 'if mkdir "$LOCK" 2>/dev/null; then' in svc_src
      and 'supervisor_lock_alive' in svc_src
      and 'stat -c %u "/proc/$_sl"' in svc_src
      and "grep -q 'service.sh'" in svc_src
      and 'mkdir -p "$LOCK"' not in svc_src)
check("v0.3.2：service.sh 不再拉起/判活 companion",
      'setsid "$MODDIR/bin/zl_companion"' not in svc_src
      and '$VARDIR/companion.pid' not in svc_src
      and '$VARDIR/companion.out' not in svc_src)
check("v0.3.2：post-fs-data 清理旧 zl_companion 并直接拉起 zloader",
      'for p in $(root_pids \'[z]l_companion\')' in pfd_src
      and 'setsid "$MODDIR/bin/zloader"' in pfd_src
      and 'setsid "$MODDIR/bin/zl_companion"' not in pfd_src)
check("v0.3.2：soft_reboot_prep 覆盖热策略/白名单/单守护/vectord/软重启",
      "ksud" in common_txt and "apd" in common_txt and "magiskpolicy" in common_txt
      and "boot_guard.cnt" in soft_src and "trying" in soft_src
      and 'post-fs-data.sh' in soft_src and 'service.sh' in soft_src
      and "vectord" in common_txt and "ctl.restart zygote" in soft_src
      and "--reboot" in soft_src)
check("v0.3.2：action.sh 暴露 prep / reboot",
      '"prep"' in new["action.sh"].decode() and '"reboot"' in new["action.sh"].decode()
      and 'soft_reboot_prep.sh' in new["action.sh"].decode())
check("v0.3.2：WebUI 暴露软重启入口与独立管理器提示",
      "btn-soft-reboot-prep" in web and "softRebootPrep" in web
      and "banner-manager" in web and "org.matrix.vector.manager" in web
      and "managerText" in web)
check("v0.5.9：诊断包移除 companion 进程，增加 broker 与独立管理器状态",
      "companion_broker" in _diag_src and "org.matrix.vector.manager" in _diag_src
      and "companion_alive=single-daemon" in _diag_src
      and "zl_companion" not in _diag_src.replace("[z]l_companion", ""))
check("v0.3.2：默认 allow.list 无 ColorOS 计算器残留",
      "com.coloros.calculator" not in allow2
      and all(x in allow2 for x in ("uid:1000", "uid:1001", "uid:2000", "org.matrix.vector.manager")))
check("v0.3.2：standalone 不再启动 companion 且播种只认文件不存在",
      'setsid "$MODDIR/bin/zl_companion"' not in sa2
      and 'companion broker ready' not in sa2
      and '[ ! -s "$_wl" ]' not in sa2
      and '[ ! -f "$_wl" ]' in sa2)
# v0.3.2 hotfix：全量扫描 Rust 源码，任何通配等待都是 P0 回归。
_wait_bad = []
for _root, _dirs, _files in os.walk(RUST):
    if "/target" in _root or _root.endswith("/target"):
        continue
    for _fn in _files:
        if not _fn.endswith(".rs"):
            continue
        _p = os.path.join(_root, _fn)
        _txt = open(_p, encoding="utf-8", errors="replace").read()
        for _tok in ("waitpid(-1", "waitpid(0"):
            if _tok in _txt:
                _wait_bad.append((_p, _tok))
        if re.search(r"(?<!\.)\bwait\s*\(", _txt):
            _wait_bad.append((_p, "wait("))

check("v0.3.2 hotfix：禁止通配 waitpid，worker 精准 PID 回收",
      "MAX_COMPANION_WORKERS: usize = 256" in zc
      and "fn spawn_companion_worker" in zc
      and "fn wait_for_worker" in zc
      and "waitpid(worker_pid" in zc
      and "libc::PR_SET_PDEATHSIG" in zc
      and "fn start_worker_reaper" not in zc
      and "forked_worker_crash_is_reaped_without_zombie" in zc)
check("v0.3.2 hotfix：全量 Rust 源码禁止 waitpid(-1)/waitpid(0)/wait()",
      not _wait_bad)
check("v0.3.2 hotfix：bin/zloader 含 --companion-worker 且 waiter 名为中性 io-wait",
      b"--companion-worker" in new["bin/zloader"]
      and b"zl-worker-reaper" not in new["bin/zloader"]
      and b"io-wait" in new["bin/zloader"]
      and b"zl-worker-wait-" not in new["bin/zloader"])

check("v0.3.2：Companion 按 /proc/self/task 保活且 detached 线程测试存在",
      "fn task_count()" in zc
      and "pthread_exit(std::ptr::null_mut())" in zc
      and "worker_with_detached_thread_stays_alive_until_thread_exits" in zc
      and "MAX_COMPANION_WORKERS: usize = 256" in zc)
check("v0.3.2：ZN 清单解析/暂存与测试名存在",
      "parse_zn_modules_txt_name_path_companion_and_expand_module_id" in open(
          os.path.join(RUST, "common/src/zn_manifest.rs"), encoding="utf-8").read()
      and "fn scan_modules" in open(os.path.join(RUST, "common/src/zn_manifest.rs"), encoding="utf-8").read()
      and "fn stage_entries" in open(os.path.join(RUST, "common/src/zn_manifest.rs"), encoding="utf-8").read())
check("v0.3.2：ZN Native API 10 槽与原生事件接入",
      "ZygiskNextAPI" in open(os.path.join(RUST, "api/lsposed-loader/src/zn_api.rs"), encoding="utf-8").read()
      and "abi_layout_v4_offsets_and_symbol_resolver_lookup" in open(os.path.join(RUST, "api/lsposed-loader/src/zn_api.rs"), encoding="utf-8").read()
      and "handle_sched_sched_process_exec" in open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
      and "NativeExec" in open(os.path.join(RUST, "loader/common/src/lib.rs"), encoding="utf-8").read()
      and "fn handle_native_exec" in read_src_tree("loader/userspace/src/loader")
      and "sched_process_exec" in read_src_tree("loader/userspace/src/monitor"))
check("v0.3.2：post-fs-data 创建 zn_modules 暂存目录并清旧 list",
      'ZNDIR="$LSPDIR/zn_modules"' in pfd_src and 'rm -f "$LSPDIR/zn_modules.list"' in pfd_src)
check("v0.3.2：watchdog_fired 在重刷与正常开机清理",
      "watchdog_fired" in new["customize.sh"].decode()
      and "watchdog_fired" in new["service.sh"].decode()
      and "watchdog_fired" in pfd_src)
check("v0.3.2：成品 lib 含 ZN 模块入口，bin 含原生触发器",
      b"zn_module" in new["lib/liblsposed_loader.so"]
      and b"zn_modules.list" in new["lib/liblsposed_loader.so"]
      and b"handle_sched_sched_process_exec" in new["bin/zloader"]
      and b"zn_modules" in new["bin/zloader"])
check("v0.3.4：常驻 io-spawn 与请求线程退出存活测试存在",
      b"io-spawn" in new["bin/zloader"]
      and "fn ensure_worker_spawner" in zc
      and "worker_survives_after_requesting_thread_exits" in zc
      and "fn companion_module_path" in zc)
check("v0.3.4：serve_module_companion 按 task_count 决定关闭 client_fd",
      "let tasks = task_count();" in zc
      and "tasks > 1" in zc
      and "保留 client_fd 给后台线程" in zc)
check("v0.4.0：worker_module_id 改走 modules_roots() 且拒绝越界",
      'ZLOADER_MODULES_DIR' in zc
      and 'fn modules_roots()' in zc
      and 'fn worker_module_id' in zc
      and 'rel.ends_with(".so")' in zc
      and 'c == ".."' in zc)
check("v0.3.4：遥测负 key、分桶与端到端埋点存在",
      "TELEM_KEY_BASE" in open(os.path.join(RUST, "loader/common/src/lib.rs"), encoding="utf-8").read()
      and "telem_key_space_disjoint_from_pids_and_bucket_mapping" in open(os.path.join(RUST, "loader/common/src/lib.rs"), encoding="utf-8").read()
      and b"telem=fork=" in zl
      and b"kb=" in zl and b"eb=" in zl
      and "note_inject_latency" in read_src_tree("loader/userspace/src/loader"))
check("v0.3.4：eBPF 仍为 5 Map，ZYGOTE_CHILDREN 扩为 u64/4096",
      'LruHashMap<i32, u64> = LruHashMap::with_max_entries(4096' in open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
      and b"telem=fork=" in new["bin/zloader"])
check("v0.3.4：WebUI 遥测面板与版本 0.3.4",
      b"telem-stats" in new["webroot/index.html"]
      and b"parseTelem" in new["webroot/index.html"]
      and b"telemTitle" in new["webroot/index.html"]
      and VER.encode() in new["webroot/index.html"]
      and b"telem=" in new["webroot/index.html"])
check("v0.3.5：覆盖安装保留 VAR_DIR，旧 config 仅缺失时补齐",
      "Preserved existing scope" in custom2
      and "Fresh install: no existing scope found" in custom2
      and "_zl_preserve_one" in custom2
      and "OLD_CONFIG=/data/adb/modules/zloader_core/config" in custom2
      and 'if [ -f "$_dst" ]; then' in custom2
      and "force_uprobe.flag" in custom2)
check("v0.3.5：覆盖安装保留宿主机三路径模拟测试存在且可执行",
      os.path.exists(os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"))
      and "覆盖安装：已有配置零改写" in open(
          os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read()
      and "Fresh install" in open(
          os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read()
      and "旧目录迁移" in open(
          os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read()
      and "post-fs-data" in open(
          os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read())
check("v0.3.5：post-fs-data scopes 只从 VAR_DIR 单向镜像，不再反向覆盖",
      'SCOPE_SRC="$VARDIR/scopes"' in pfd_src
      and 'SCOPE_DST="$LSPDIR/scopes"' in pfd_src
      and 'SCOPE_SRC="$MODDIR/config/scopes"' not in pfd_src
      and 'cp -f "$_sf" "$SCOPE_DST/$_base"' in pfd_src)
check("v0.3.6：AArch64 全量 BTI 真编译，零 force-bti 伪造参数",
      "hint #34" in open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read()
      and "branch-protection=bti" in bti_build
      and "mbranch-protection=bti" in bti_build
      and "-Z build-std=std,panic_abort" in bti_build
      and "force-bti" not in bti_build
      and "-Wl,-z,bti-report=error" in bti_build
      and all("force-bti" not in open(os.path.join(RUST, "scripts", _s), encoding="utf-8").read()
              for _s in os.listdir(os.path.join(RUST, "scripts")) if _s.endswith(".sh")))
check("v0.5.9：两份 ARM64 ELF 产物真实携带 GNU_PROPERTY BTI（转发壳非 ELF）",
      "-Wl,-z,bti-report=error" in bti_build
      and elf_has_aarch64_bti(A64 + "/zloader")
      and elf_has_aarch64_bti(A64 + "/liblsposed_loader.so"))
check("v0.3.6：WebUI 强制 Uprobe 档位开关、状态采集/解析/写入与四语言文案",
      b'id="sw-uprobe"' in new["webroot/index.html"]
      and b"function setUprobe" in new["webroot/index.html"]
      and b"uprobeMismatch" in new["webroot/index.html"]
      and b"!!d.forceUprobe !== (d.mode === \"uprobe\")" in new["webroot/index.html"]
      and b"FU=0; [ -f $V/force_uprobe.flag ]" in new["webroot/index.html"]
      and b"forceUprobeReason" in new["webroot/index.html"]
      and b"force_uprobe_fallback.reason" in new["webroot/index.html"]
      and br'? ": > \"$V/force_uprobe.flag\" && rm -f \"$V/force_uprobe_fallback.reason\""' in new["webroot/index.html"]
      and b"&& echo ok" in new["webroot/index.html"]
      and new["webroot/index.html"].count(b"forceUprobeHint:") == 4
      and new["webroot/index.html"].count(b"forceUprobeSwitched:") == 4)
check("v0.3.6：trampoline after_specialize 路径释放 5 个 JNI LocalRef",
      "release_tp_local_refs" in after_specialize_seg
      and after_specialize_seg.index("G_BRIDGE.after_specialize()")
          < after_specialize_seg.index("release_tp_local_refs()")
          < after_specialize_seg.index("if out.is_null()"))
check("v0.3.5：compat 探测 HWCAP2_BTI 与内核 BTF",
      "HWCAP2_BTI" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "probe_kernel_btf" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "config_btf_hint" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "CONFIG_DEBUG_INFO_BTF" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "arm64 bti" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "kernel btf" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and b"btf=" in new["bin/zloader"])
check("v0.3.5：force_uprobe 接入、无 BTF 重试、runtime btf 与 mode=uprobe",
      "force_uprobe.flag" in read_src_tree("loader/userspace/src/monitor")
      and "load_blob_with_btf_fallback" in read_src_tree("loader/userspace/src/monitor")
      and "runtime_mode = mode" in read_src_tree("loader/userspace/src/monitor")
      and b"btf=" in new["bin/zloader"])
check("v0.3.5：ABI 卫生五项源码落地",
      "take_companion_fd" in open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read()
      and "empty_fds_to_ignore" in open(os.path.join(RUST, "api/lsposed-loader/src/abi.rs"), encoding="utf-8").read()
      and "MAX_COMPANION_WORKERS: usize = 256" in zc
      and "sigemptyset" in zc
      and "fd_socket_inode(client_fd)" in zc
      and "ExceptionCheck" in open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read()
      and "release_tp_local_refs" in open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read())
check("v0.2.3：pack 失败门禁位于全部 check 之后",
      open(__file__, encoding="utf-8").read().rfind("if fails:") >
      open(__file__, encoding="utf-8").read().rfind("check("))

check("v0.5.9：两个 ARM64 可执行文件入口仍有 __wrap_main 着陆垫",
      all("__wrap_main" in open(os.path.join(RUST, _p), encoding="utf-8").read()
          and "hint #34" in open(os.path.join(RUST, _p), encoding="utf-8").read()
          and "b __real_main" in open(os.path.join(RUST, _p), encoding="utf-8").read()
          for _p in ("loader/userspace/src/main.rs",
                     "api/zygisk-compat/src/daemon.rs")))
check("v0.5.9：两个 bin build.rs 传 -Wl,--wrap=main，lsposed cdylib 不再传",
      all("--wrap=main" in open(os.path.join(RUST, _p), encoding="utf-8").read()
          for _p in ("loader/userspace/build.rs",
                     "api/zygisk-compat/build.rs"))
      and "link-arg-bin=zloader=-Wl,--wrap=main" in open(
          os.path.join(RUST, "loader/userspace/build.rs"), encoding="utf-8").read()
      and "zl_scope_sync" not in open(
          os.path.join(RUST, "api/lsposed-loader/build.rs"), encoding="utf-8").read()
      and "link-arg-bin=zygiskd=-Wl,--wrap=main" in open(
          os.path.join(RUST, "api/zygisk-compat/build.rs"), encoding="utf-8").read())
check("v0.3.8：TLSDESC trampoline 首条 hint #34",
      "zlb_tlsdesc_resolver_trampoline:\n    hint    #34\n    sub     sp, sp, #688"
      in read_src_tree("api/lsposed-loader/src/elf_loader"))
check("v0.3.8：BUILTINS 单文件解析并硬校验存在",
      "head -n 1" in bti_build and '[ -f "$BUILTINS" ]' in bti_build)

# 三个随包交付的 A64 产物从 new 校验；zygiskd / libzygisk_compat.so 是
# 同一次 A64 构建的完整产物，包内 26 条目布局，但必须扫到。
BTI_A64_FILES = (
    ("bin/zloader", f"{ARCH64}/zloader", True),
    ("lib/liblsposed_loader.so", f"{ARCH64}/liblsposed_loader.so", True),
    ("bin/zygiskd", f"{A64}/zygiskd", False),
    ("lib/libzygisk_compat.so", f"{A64}/libzygisk_compat.so", False),
)
bti_results = {}
bti_error = None
# v0.6.0：x86_64 目标没有 AArch64 的 BTI/PAC 着陆垫语义，整段门禁跳过，
# 但页对齐（PT_LOAD p_align）与源码红线仍然全跑。
if TARGET_ARCH != "arm64":
    BTI_A64_FILES = ()
try:
    for _label, _path, _in_pkg in BTI_A64_FILES:
        if _in_pkg and _label not in new:
            raise KeyError(_label)
        _r = verify_all_bti_landing_pads(_path)
        if _in_pkg and new[_label] != open(_path, "rb").read():
            raise ValueError(f"{_label} package bytes != build artifact")
        bti_results[_label] = _r
except Exception as _e:  # noqa: BLE001 - 门禁必须把解析异常记为 FAIL，而不是崩掉
    bti_error = repr(_e)

for _label, _path, _in_pkg in BTI_A64_FILES:
    _r = bti_results.get(_label)
    if _r:
        print(f"  BTI   {_label}: REL_CODE={_r['rel_code']} "
              f"MISSING={len(_r['rel_missing'])}; "
              f"DYN_FUNC={_r['func_exported']} MISSING={len(_r['func_missing'])}")
        if _r["rel_missing"] or _r["func_missing"]:
            print(f"        missing detail: {_r['rel_missing'][:8]} {_r['func_missing'][:8]}")

bti_ok = (
    bti_error is None
    and all(_r["rel_code"] > 0 for _r in bti_results.values())
    and all(_r["MISSING_BTI_C"] == 0 for _r in bti_results.values())
)
if TARGET_ARCH == "arm64":
    check("v0.6.0：四份 ARM64 ELF 产物 R_AARCH64_RELATIVE 与 .dynsym STT_FUNC 零缺失着陆垫",
          bti_ok, bti_error or "")
else:
    print("  BTI   skipped: x86_64 目标不适用 AArch64 着陆垫门禁")
check("v0.6.0：bti-report=error 仍在 arm64 链接参数中，且四个 ELF 产物带 GNU_PROPERTY BTI",
      TARGET_ARCH != "arm64"
      or ("-Wl,-z,bti-report=error" in bti_build
      and all(elf_has_aarch64_bti(A64 + "/" + _p) for _p in (
          "zloader", "liblsposed_loader.so",
          "zygiskd", "libzygisk_compat.so"))))

# v0.6.0：架构自检正反 4 组必须真的在回归脚本里，且 customize.sh 的
# 返回值词表必须与 ZL_ARCH 一致（这条 P0 曾经因为 aarch64/arm64 混用让所有
# arm64 设备装机即 abort，静态门禁必须钉死）。
_cust_arch = new["customize.sh"].decode("utf-8", "replace")
check("v0.6.0：customize.sh 架构自检返回 arm64 / x86_64（与 ZL_ARCH 同词表）",
      "echo arm64" in _cust_arch and "echo x86_64" in _cust_arch
      and "echo aarch64" not in _cust_arch)
check("v0.6.0：customize.sh 用 _zl_arch_mismatch 纯函数做判定",
      "_zl_arch_mismatch()" in _cust_arch and "if _zl_arch_mismatch " in _cust_arch)
_tc = open(os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read()
check("v0.6.0：回归含真实 ELF 头正反 4 组架构用例",
      "mk_payload" in _tc and "架构自检 1/4" in _tc and "架构自检 4/4" in _tc)
check("v0.6.0：早启动漏注自检脚本随包且 service 只调一次",
      "bin/early_boot_check.sh" in new
      and "early_boot_check.sh" in new["service.sh"].decode("utf-8", "replace"))

# v0.6.0：安装脚本命令面红线 —— 精简 Toybox 里 od/awk/sed -i/rm -f/su -c 都可能不存在。
_cust_txt = new["customize.sh"].decode("utf-8", "replace")
_bad_cmds = [tok for tok in ("od -", "awk ", "sed -i", "rm -f", "su -c") if tok in _cust_txt]
check("v0.6.0：customize.sh 零 od/awk/sed -i/rm -f/su -c", not _bad_cmds, str(_bad_cmds))

# v0.5.3 R2：16 KB page-size 全链路门禁。模块包内每一份 AArch64 ELF64
# 的每一条 PT_LOAD 都必须 p_align >= 0x4000（不依赖 readelf 文本格式）。
align_results = {}
align_error = None
try:
    for _label, _blob in new.items():
        _aligns = elf64_load_aligns(_blob)
        if _aligns is not None:
            if not _aligns:
                raise ValueError(f"{_label}: no PT_LOAD")
            align_results[_label] = (min(_aligns), len(_aligns))
except Exception as _e:  # noqa: BLE001 - 门禁异常必须 FAIL 而不是崩
    align_error = repr(_e)

for _label, (_min_align, _count) in sorted(align_results.items()):
    print(f"  16K   {_label}: min_p_align=0x{_min_align:x} loads={_count}")

align_ok = (
    align_error is None
    and bool(align_results)
    and all(_min_align >= 0x4000 for _min_align, _ in align_results.values())
)
check("v0.5.3 R2：AArch64 ELF 全部 PT_LOAD p_align >= 0x4000",
      align_ok, align_error or "")
check("v0.5.3 R2：build_linux.sh 显式传 -Wl,-z,max-page-size=16384",
      "-Wl,-z,max-page-size=16384" in bti_build)

# v0.4.9 热路径提速与收口
check("v0.4.9：packages 缓存按 mtime/len 校验并按 app_id 兜底",
      "PACKAGES_CACHE: OnceLock<RwLock<PackagesCache>>" in ldr_src
      and "fn lookup_package(cache: &PackagesCache, uid: u32)" in ldr_src
      and "uid >= 100_000" in ldr_src
      and "format!(\"/data/user/{user_id}/{}\", meta.pkg)" in ldr_src)
check("v0.4.9：status 单读、system_server PID 缓存与模块作用域缓存",
      "pub(crate) fn parse_proc_status_meta(status: &str)" in ldr_src
      and "SYSTEM_SERVER_PID: AtomicI32" in ldr_src
      and "MODULE_SCOPES_CACHE" in ldr_src
      and "fn is_valid_for_current_files" in ldr_src
      and "filter_modules_for_process_cached(pkg: &str" in ldr_src)
check("v0.4.9：is_umount_uid 读锁直接 contains，不再整表 clone",
      "UMOUNT_UID_CACHE" in monitor_src
      and ".read()" in monitor_src
      and ".contains(&uid)" in monitor_src
      and "current_umount_uids().contains" not in monitor_src)
check("v0.4.9：tlog 持久 FD 与日志轮转重开",
      "struct TlogWriter" in ldr_src
      and "file: Option<std::fs::File>" in ldr_src
      and "self.writes % 64 == 0" in ldr_src
      and "fn reopen(&mut self)" in ldr_src)
check("v0.4.9：WebUI 读取并展示 umount_scope/umount_ok",
      b"umount_scope=" in new["webroot/index.html"]
      and b"umount_ok=" in new["webroot/index.html"]
      and b"home-umount" in new["webroot/index.html"]
      and "精准卸载：默认关闭" in new["webroot/index.html"].decode("utf-8")
      and "精准卸载：白名单 " in new["webroot/index.html"].decode("utf-8"))
check("v0.4.9：service.sh 统一 source common_lib 且无重复判活函数",
      '. "$MODDIR/bin/common_lib.sh"' in svc_src
      and "alive_pid() {" not in svc_src
      and "root_pid_from() {" not in svc_src
      and "set_desc() {" not in svc_src)
check("v0.4.9：双语 README 同步四级引擎/精准 umount/common_lib",
      "fexit → kretprobe → tracepoint → uprobe" in open(os.path.join(SRC_ROOT, "README.md"), encoding="utf-8").read()
      and "umount.list" in open(os.path.join(SRC_ROOT, "README.md"), encoding="utf-8").read()
      and "common_lib.sh" in open(os.path.join(SRC_ROOT, "README.md"), encoding="utf-8").read()
      and "fexit → kretprobe → tracepoint" in open(os.path.join(SRC_ROOT, "README_EN.md"), encoding="utf-8").read()
      and "common_lib.sh" in open(os.path.join(SRC_ROOT, "README_EN.md"), encoding="utf-8").read())

# v0.5.0 终极收口：载荷零盘缓存、死链路清理、W^X 与不变量文档
ebpf_src = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
check("v0.5.0：1.34 MB 载荷预解析缓存接入两条注入路径",
      "PAYLOAD_BLOB_CACHE" in ldr_src
      and "struct CachedPayload" in ldr_src
      and "fn load_payload_bytes_cached(path: &str)" in ldr_src
      and "Arc::ptr_eq(&entry.data, &data)" in ldr_src
      and "load_payload_bytes_cached(path)?" in ldr_src)
check("v0.5.0：eBPF 显式 #[map] 严格 4（含 aya-log 共 5）",
      len(re.findall(r"^#\[map\]", ebpf_src, flags=re.M)) == 4)
check("v0.5.0：W^X 守卫在 perms_to_prot 中剥离写权限",
      "prot &= !libc::PROT_WRITE" in open(
          os.path.join(RUST, "common/src/conceal.rs"), encoding="utf-8").read())
check("v0.5.0：after_specialize 早退路径统一 FD 守卫",
      "struct CompanionFdCloseGuard" in lsp_src
      and "let _companion_guard = CompanionFdCloseGuard;" in lsp_src)
check("v0.5.2：docs/INVARIANTS.md 纳入源码树且有 12 条不变量",
      os.path.isfile(os.path.join(SRC_ROOT, "docs/INVARIANTS.md"))
      and open(os.path.join(SRC_ROOT, "docs/INVARIANTS.md"), encoding="utf-8").read().count("## INV-") == 12)
check("v0.5.0：升级保留与零静态 SELinux 门禁",
      "umount.list" in cz and "enabled_modules.list" in cz and "deny.list" in cz
      and not active_sepolicy)
check("v0.5.0：SIGSTOP/SIGCONT 守卫与早退分支静态门禁",
      "struct ResumeGuard" in ldr_src
      and "impl Drop for ResumeGuard" in ldr_src
      and "Signal::SIGCONT" in ldr_src
      and "fn resume_current()" in ebpf_src
      and "resume_current();" in ebpf_src)

# ---------------- v0.5.2 赛道 A/B 静态门禁 ----------------
_um_src = open(os.path.join(RUST, "loader/userspace/src/umount.rs"), encoding="utf-8").read()
_q_src = open(os.path.join(RUST, "loader/userspace/src/quarantine.rs"), encoding="utf-8").read()
_api_lib_src = open(os.path.join(RUST, "api/lsposed-loader/src/lib.rs"), encoding="utf-8").read()
_abi_src = open(os.path.join(RUST, "api/lsposed-loader/src/abi.rs"), encoding="utf-8").read()
_comp_src = read_src_tree("companion/src")
_common_lib = open(os.path.join(MOD, "bin/common_lib.sh"), encoding="utf-8").read()
_inv = open(os.path.join(SRC_ROOT, "docs/INVARIANTS.md"), encoding="utf-8").read()
_readme = open(os.path.join(SRC_ROOT, "README.md"), encoding="utf-8").read()

check("v0.5.2 A1：管理器别名与路径变体全量存在",
      all(x in _um_src for x in ["sukisu", "magic_mount", "meta-overlayfs", "hymofs", "hybrid"])
      and all(x in _um_src for x in ["/data/adb/modules_update", "/data/adb/meta", "/data/adb/zloader", "/adb/modules_update", "/adb/meta"])
      and "property_v052_manager_aliases_paths_and_bind_variants_500" in _um_src)
check("v0.5.2 A1：四道护栏未被放宽",
      "BLOCKED_PREFIXES" in _um_src and "BARE_PARTITIONS" in _um_src
      and "mount_namespace_is_private" in _um_src and "is_umount_eligible_uid" in _um_src)
check("v0.5.2 A2：FD 探针先声明、Companion 守卫后声明（Drop 反序关闭）",
      "let _fd_probe = abi::FdLeakProbe::new" in _api_lib_src
      and "let _companion_guard = CompanionFdCloseGuard" in _api_lib_src
      and _api_lib_src.index("let _fd_probe") < _api_lib_src.index("let _companion_guard"))
check("v0.5.2 A2：maps 泄漏扫描覆盖两处注入路径",
      "fn maps_path_leaks" in ldr_src and ldr_src.count("maps_path_leaks(") >= 3
      and "maps_path_leak_scanner_only_flags_disk_payload_paths" in ldr_src)
_post_umount = ldr_src.find('maybe_umount_for_uid(pid, uid, is_server, "post_inject")')
_set_regs = ldr_src.find("let _ = tracee.set_regs(&backup);")
check("v0.5.4 R1：post_inject 在 TASK_TRACED 内直接卸载，严禁 detach(SIGSTOP)",
      _post_umount >= 0 and _set_regs >= 0 and _post_umount > _set_regs
      and "match tracee.detach_once" not in ldr_src
      and "PTRACE_DETACH with a stop signal is forbidden" in ldr_src
      and "if injected_ok {\n        maybe_umount_for_uid" in ldr_src)
check("v0.5.2 A3：无必要时输出精确 skipped_not_needed",
      "sepolicy=skipped_not_needed" in _common_lib
      and "find_execmem_module" in _common_lib
      and "no enabled module needs system_server execmem" in _common_lib)
check("v0.5.2 B1：ModuleQuarantine 阈值、核心分账、Native/Zygisk trace、运行时字段与 SIGUSR1 清空",
      "FAILURE_THRESHOLD: u32 = 3" in _q_src
      and "is_core_framework_id" in _q_src and "vector_zd" in _q_src and "zygisk_lsposed" in _q_src
      and "zn[" in _q_src and "native_load_failed" in _q_src
      and "quarantined_count" in mon_src and "crate::quarantine::reset()" in mon_src
      and "filter_enabled_modules" in ldr_src)
check("v0.5.2 B2：缺失 ABI 安静跳过、companion 有界超时、DLCLOSE 与 flags 语义",
      "no ABI-compatible .so" in _api_lib_src
      and "PEEK_TIMEOUT_MS: i64 = 500" in _comp_src
      and "REQ_TIMEOUT_MS: i64 = 1500" in _comp_src
      and "dlclose_if_requested" in _api_lib_src
      and "PROCESS_GRANTED_ROOT" in _abi_src
      and "process_flags_from_boot_cfg" in _abi_src)
check("v0.5.2 B3：有界并发 4 + 同 PID 去重 + 信号量零轮询",
      "MAX_INFLIGHT_INJECT: usize = 4" in mon_src
      and "begin_inflight" in mon_src and "InFlightRegistry" in mon_src
      and "Semaphore::new(MAX_INFLIGHT_INJECT)" in mon_src)
_um_body = re.search(r"pub fn umount_process_mounts\(.*?\n}\n", _um_src, re.S)
check("v0.5.2：umount 入口零接触 /proc/{target_pid}",
      _um_body is not None
      and all(x not in _um_body.group(0) for x in (
          "/proc/{pid}/ns/mnt", "/proc/{pid}/mountinfo", "/proc/{pid}/status"
      )))
check("v0.5.2：pidfd_open + setns(pidfd) 无痕辅助子进程",
      "SYS_PIDFD_OPEN" in _um_src and "libc::setns(pidfd" in _um_src
      and "c\"/proc/self/mountinfo\"" in _um_src
      and "fork failed" in _um_src)
check("v0.5.2：mount_id 独立命名空间护栏与 NUL 路径协议",
      "extract_root_mount_id" in _um_src
      and "target_mountinfo: &str" in _um_src and "baselines: &[MountBaseline]" in _um_src
      and "encode_umount_commands" in _um_src
      and "UMOUNT_MAX_TARGETS: usize = 254" in _um_src
      and "UMOUNT_MAX_COMMAND_BYTES" in _um_src)
check("v0.5.2：umount_checked 实时计数与 WebUI 状态条",
      "UMOUNT_CHECKED_COUNT" in mon_src and "note_umount_checked" in mon_src
      and "umount_checked={umount_checked}" in mon_src
      and "umount_checked=" in web and "umountStatSelected" in web
      and "umountStatChecked" in web and "umountStatMounted" in web)
check("v0.5.2 不变量扩至 12 条且含 ModuleQuarantine / verify.meta.sha256",
      len(re.findall(r"^## INV-", _inv, flags=re.M)) == 12
      and "ModuleQuarantine" in _inv and "verify.meta.sha256" in _inv)
check("v0.5.7 README 精简为 8 条核心特性",
      "核心特性（8 条）" in _readme and _readme.count("\n1. **") >= 1
      and _readme.count("\n7. **") == 1 and _readme.count("\n8. **") == 1)
_readme_en = open(os.path.join(SRC_ROOT, "README_EN.md"), encoding="utf-8").read()
_readme_banned = ["开发回执", "工单", "返工", "红队", "鲸鲸", "阿鲸",
                  "development receipt", "work order", "red-team",
                  "DaDiovo", "XtrLumen", "ZLoader-Next", "无 Zygisk", "无Zygisk"]
check("v0.5.7 README 双语无内部研发词，且保留上游出处",
      all(w not in _readme for w in _readme_banned)
      and all(w not in _readme_en for w in _readme_banned)
      and "Mufanc/z-loader" in _readme and "Mufanc/z-loader" in _readme_en)
# v0.5.7-R1：致谢段只允许保留上游项目一句，其他框架/社区名一律拦截。
_thx_banned = ["aya", "KernelSU", "SukiSU", "APatch", "Magisk"]
_thx = _readme.split("## 致谢", 1)[1] if "## 致谢" in _readme else ""
_thx_en = _readme_en.split("## Acknowledgements", 1)[1] if "## Acknowledgements" in _readme_en else ""
check("v0.5.7-R1 双语致谢段仅保留 Mufanc/z-loader，不含 aya/KernelSU/SukiSU/APatch/Magisk",
      bool(_thx.strip()) and bool(_thx_en.strip())
      and "Mufanc/z-loader" in _thx and "Mufanc/z-loader" in _thx_en
      and all(w not in _thx for w in _thx_banned)
      and all(w not in _thx_en for w in _thx_banned))
check("v0.5.7：注入热路径四项提速（去 maps 重扫 / 预建导出 / 导入计划缓存 / 微秒打点）",
      "fn parse_maps_text" in ldr_src and "fn build_modules" in ldr_src
      and "collect_exported_syms" in ldr_src and "exported_syms" in ldr_src
      and "IMPORT_PLAN" in ldr_src and "ImportPlanKey" in ldr_src
      and "maps={import_us}us reloc={reloc_us}us" in ldr_src
      and "init={init_us}us total={total_us}us" in ldr_src
      and "map={map_us}us" in ldr_src and "init={init_us}us" in ldr_src
      and "SYMBOL_TTL" in open(os.path.join(RUST, "loader/userspace/src/symbols.rs"), encoding="utf-8").read())
check("v0.5.7：zloader --stage 统一暂存与 post-fs-data 接入",
      os.path.isfile(os.path.join(RUST, "loader/userspace/src/stage.rs"))
      and "STAGE_OK|primary=" in open(os.path.join(RUST, "loader/userspace/src/stage.rs"), encoding="utf-8").read()
      and "--mirror-only" in open(os.path.join(RUST, "loader/userspace/src/stage.rs"), encoding="utf-8").read()
      and "--stage --vardir" in open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
      and "--stage --mirror-only" in open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
      and "STAGE_OK|" in open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
      and "统一暂存" in open(os.path.join(SRC_ROOT, "docs/BUILTIN_CONTRACT.md"), encoding="utf-8").read())
check("v0.5.3 README 三节齐全且无内部研发边界话术",
      all(x in _readme for x in ["## 安装与使用", "## 从源码构建", "## 致谢"])
      and all(x in open(os.path.join(SRC_ROOT, "README_EN.md"), encoding="utf-8").read()
              for x in ["## Installation and usage", "## Building from source", "## Acknowledgements"])
      and all(x not in _readme for x in ["只做本地构建", "不执行 push", "不执行 tag", "模块包外不单独发布"])
      and all(x not in open(os.path.join(SRC_ROOT, "README_EN.md"), encoding="utf-8").read()
              for x in ["only performs local builds", "does not push", "standalone `SHA256SUMS`"]))
_prop = open(os.path.join(MOD, "module.prop"), encoding="utf-8").read()
_upd = open(os.path.join(SRC_ROOT, "update.json"), encoding="utf-8").read()
_legacy_ver = "v0.5.2-" + "r2"
_pack_src = open(os.path.join(SRC_ROOT, "tools/pack_zl_v020.py"), encoding="utf-8").read()
check("v0.6.0 正式版：版本号统一 600 / v0.6.0，旧版串 0 残留",
      f"version={PKG_VER}" in _prop and f"versionCode={VCODE}" in _prop
      and f'VER = "{VER}"' in _pack_src
      and f'PKG_VER = "{PKG_VER}"' in _pack_src
      and f'"version": "{PKG_VER}"' in _upd and f'"versionCode": {VCODE}' in _upd
      and f"/{PKG_VER}/ZLoader-Vega-{PKG_VER}.zip" in _upd
      and f'RUNTIME_VERSION: &str = "{PKG_VER}"' in mon_src
      and f'version:"{PKG_VER}"' in web
      and all(v not in _prop and v not in _upd for v in ("v0.5.8", "v0.5.7", "v0.5.6")))

# ---------------- v0.5.9 M1：单 SQLite / 转发壳 ----------------
_wrap = new["bin/zl_scope_sync"]
check("M1：bin/zl_scope_sync 是纯 LF 转发脚本（非 ELF，<=10 行）",
      _wrap[:4] != b"\x7fELF" and b"\r" not in _wrap and len(_wrap.splitlines()) <= 10
      and b"--sync-scope" in _wrap and b"zloader" in _wrap)
check("M1-R1：转发壳按脚本同目录定位 zloader 并透传参数",
      b"_dir=${0%/*}" in _wrap
      and b'_bin="$_dir/zloader"' in _wrap
      and b'exec "$_bin" --sync-scope "$@"' in _wrap)
check("M1-R1：转发壳禁止依赖外部 MODDIR 或拼出 bin/bin",
      b"MODDIR=${MODDIR:-${0%/*}}" not in _wrap
      and b"$MODDIR/bin/zloader" not in _wrap
      and b"/data/adb/modules/zloader_core/bin/zloader" in _wrap)
for n, cap in (("lib/liblsposed_loader.so", 550 * 1024),
               ("lib/liblsposed_loader32.so", 500 * 1024)):
    check(f"M1：{n} 体积 <= {cap // 1024} KB", len(new[n]) <= cap, f"{len(new[n])} B")
    check(f"M1：{n} 内 0 处 SQLite format 3", b"SQLite format 3" not in new[n])
_zls = new["bin/zloader"]
check("M1：zloader 内含 --sync-scope / modules_state / ZLOADER_VARDIR",
      b"sync-scope" in _zls and b"modules_state" in _zls and b"ZLOADER_VARDIR" in _zls)
check("M1：api/lsposed-loader 不再带 rusqlite / notify / filter / sync bin",
      all(x not in open(os.path.join(RUST, "api/lsposed-loader/Cargo.toml"), encoding="utf-8").read()
          for x in ("rusqlite", "notify", "zl_scope_sync"))
      and all(not os.path.exists(os.path.join(RUST, "api/lsposed-loader/src", p))
              for p in ("filter.rs", "bin/zl_scope_sync.rs")))

# ---------------- v0.5.9-R2：线程收敛 / dev 暴露面 ----------------
_main2 = open(os.path.join(RUST, "loader/userspace/src/main.rs"), encoding="utf-8").read()
_we2 = open(os.path.join(RUST, "companion/src/worker_entry.rs"), encoding="utf-8").read()
_wk2 = open(os.path.join(RUST, "companion/src/workers.rs"), encoding="utf-8").read()
_cb2 = open(os.path.join(RUST, "companion/src/broker.rs"), encoding="utf-8").read()
_um2 = open(os.path.join(RUST, "loader/userspace/src/umount.rs"), encoding="utf-8").read()
_filter2 = open(os.path.join(RUST, "loader/userspace/src/filter.rs"), encoding="utf-8").read()
_common2 = open(os.path.join(MOD, "bin/common_lib.sh"), encoding="utf-8").read()
_reload2 = open(os.path.join(MOD, "bin/reload_zloader.sh"), encoding="utf-8").read()
_pfd2 = open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
_sa2 = open(os.path.join(MOD, "start_standalone.sh"), encoding="utf-8").read()
_eng = open(os.path.join(RUST, "loader/userspace/src/monitor/engines.rs"), encoding="utf-8").read()
_svc2 = open(os.path.join(MOD, "service.sh"), encoding="utf-8").read()
check("R2-M1：Tokio 单线程 current_thread，4 blocking / 5s / 512KB",
      "new_current_thread()" in _main2 and "new_multi_thread" not in _main2
      and "max_blocking_threads(4)" in _main2
      and "thread_keep_alive(std::time::Duration::from_secs(5))" in _main2
      and "thread_stack_size(512 * 1024)" in _main2)
check("R2-M1：全仓无 tokio::task::block_in_place",
      "block_in_place" not in read_src_tree("loader/userspace/src")
      and "block_in_place" not in read_src_tree("companion/src"))
check("R2-M2：spawner 不再启动期预拉，首请求懒拉起",
      "ensure_worker_spawner" not in _we2
      and "fn ensure_worker_spawner" in _wk2
      and "ensure_worker_spawner()" in _wk2)
check("R2-M2：zl-* 线程名全部中性化",
      all(x not in _zls for x in (b"zl-worker-spawner", b"zl-broker", b"zl-legacy",
                                  b"zl-umount", b"zl-mod-", b"zl-worker-wait-",
                                  b"zl-persistent-reap-", b"bpcomp-", b"bcli-"))
      and all(x in _zls for x in (b"io-spawn", b"io-broker", b"io-legacy", b"io-helper",
                                  b"io-wait", b"io-reap", b"io-mod", b"io-fd", b"io-client"))
      and b"io-scope" not in _zls)
check("R2-M2：filter 不再常驻 io-scope 线程",
      "scope_monitor_loop" in _filter2 and "std::thread::Builder" not in _filter2
      and b"io-scope" not in _zls)
check("R2-M2：线程名源码与运行时一致",
      all(x in _we2 + _wk2 + _cb2 + _um2 for x in
          ("io-spawn", "io-broker", "io-legacy", "io-helper", "io-mod", "io-wait",
           "io-reap", "io-fd", "io-client")))
check("R2-M3：scope.sock 父目录强制执行 0755 root:root",
      "fn ensure_scope_dir" in _eng and "0o755" in _eng
      and "libc::chown" in _eng and "ensure_scope_dir(parent)" in _eng)
check("R2-M3：壳层早启动统一 umask 022 且 lsp 目录显式 chmod 0755",
      "umask 022" in _pfd2 and "umask 022" in _reload2 and "umask 022" in _sa2
      and 'chmod 0755 "$_d"' in _pfd2 and 'chmod 0755 "$d"' in _pfd2
      and 'chmod 0755 "$MOD32"' in _pfd2 and 'chmod 0755 "$MODDIRS"' in _pfd2
      and 'chmod 0755 "$_d"' in _reload2 and 'chmod 0755 "$MIRROR_DIR"' in _sa2)
check("R2-M4：common_lib 提供 zloader_all_pids 统一识别",
      "zloader_all_pids()" in _common2 and "zloader_pid_ok()" in _common2
      and "*/zloader" in _common2 and "root_pids 'zloader'" in _common2)
check("R2-M4：post-fs/reload/service 全部切到 zloader_all_pids",
      "zloader_all_pids" in _pfd2 and "zloader_all_pids" in _reload2
      and "zloader_all_pids" in _svc2
      and "root_pids '[b]in/zloader'" not in _pfd2
      and "root_pids '[b]in/zloader'" not in _reload2
      and "root_pid_from '[b]in/zloader'" not in _svc2)
check("R2-M4：用例覆盖 /dev/zloader-builtin/zloader 识别",
      "/dev/zloader-builtin/zloader" in open(os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read())
check("R3：模板 script/style 标签成对闭合",
      _tpl_web.count("<style>") == 1 and _tpl_web.count("</style>") == 1
      and _tpl_web.count("<script>") == 1 and _tpl_web.count("</script>") == 1
      and "{{ZL_SCRIPT}}\n</script>" in _tpl_web)
check("R3：service 判活兼容内置 /dev/zloader-builtin/zloader",
      'alive_pid "$VARDIR/zloader.pid" "zloader"' in _svc2
      and 'alive_pid "$VARDIR/standalone_zloader.pid" "zloader"' in _svc2
      and 'alive_pid "$VARDIR/zloader.pid" "bin/zloader"' not in _svc2)

# ---------------- v0.5.9-R4：状态误报与双路线 PID 隐藏 ----------------
_lnk = open(os.path.join(RUST, "loader/userspace/src/loader/linker.rs"), encoding="utf-8").read()
_ph = open(os.path.join(RUST, "loader/userspace/src/pid_hide.rs"), encoding="utf-8").read()
_state = open(os.path.join(RUST, "loader/userspace/src/monitor/state.rs"), encoding="utf-8").read()
_contract = open(os.path.join(SRC_ROOT, "docs/BUILTIN_CONTRACT.md"), encoding="utf-8").read()
_merge_start = _lnk.find("fn merge_module_status(")
_merge_end = _lnk.find("fn update_module_status(", _merge_start)
_merge = _lnk[_merge_start:_merge_end] if _merge_start >= 0 and _merge_end > _merge_start else ""
_text_loop = _merge.find("for line in text.lines()")
_ok_branch = _merge.find('if msg.starts_with("dlopen ok")')
check("R4-M1：merge_module_status 纯函数存在且解析循环先判分支再建 entry",
      "fn merge_module_status(old: &str, text: &str, primary_framework: &str" in _lnk
      and _merge != "" and _text_loop >= 0 and _ok_branch > _text_loop
      and "map.entry(" not in _merge[_text_loop:_ok_branch]
      and 'msg.contains("dlopen FAILED")' in _merge
      and 'entry.reason = if short.is_empty() { "dlopen failed".to_string() }' in _merge)
check("R4-M1：旧 fail| 空原因被过滤且全脏时请求原子清空",
      'if reason.is_empty() {' in _merge
      and 'return if old_was_nonempty { Some(String::new()) } else { None };' in _merge)
check("R4-M1：linker 五项单测齐全",
      all(x in _lnk for x in (
          "skip_trace_does_not_create_fail_entry",
          "dlopen_ok_preserved_across_later_skip",
          "dlopen_failed_records_non_empty_reason",
          "legacy_empty_fail_is_purged_on_merge",
          "lsposed_alias_maps_to_primary_framework")))
check("R5-M3：pid_hide 双通道与安全常量齐全，SUSFS 死分支零残留",
      os.path.exists(os.path.join(RUST, "loader/userspace/src/pid_hide.rs"))
      and all(x in _ph for x in (
          "on_daemon_start", "ZLOADER_HIDE_PID_NODE", "hide_pid.sh",
          "disable_pid_hide.flag", "wait_with_timeout", "PidHideStatus::HookErr"))
      and "ksu_susfs" not in _ph
      and "susfs_help_has_hide_pid" not in _ph
      and "SUSFS_CANDIDATES" not in _ph
      and "PidHideStatus::Susfs" not in _ph)
check("R5-M3：pid_hide 六项有效单测齐全",
      all(x in _ph for x in (
          "rejects_unsafe_node_paths", "rejects_world_or_group_writable_hook",
          "rejects_symlink_hook", "disable_flag_short_circuits",
          "node_metadata_validation", "returns_none_without_channels"))
      and "susfs_help_detection" not in _ph)
check("R5-M4：runtime_state 发布 daemon_pid 与 pid_hide",
      "daemon_pid={}" in _state and "pid_hide={}" in _state
      and "std::process::id()" in _state
      and "crate::pid_hide::status_label()" in _state)
check("R5-M5：BUILTIN_CONTRACT 第 7 节双通道 PID 契约",
      "## 7. PID 隐藏双通道接入契约" in _contract
      and "单目标精准过滤" in _contract
      and "仅对非特权调用方生效" in _contract
      and "退出自动解绑" in _contract
      and "uid >= 10000" in _contract
      and "release_task" in _contract
      and "ksu_susfs" not in _contract
      and "pid_hide=<node|hook|disabled|hook_err|none>" in _contract)

# ---------------- v0.5.9 M2/M3/M4 ----------------
_svc = open(os.path.join(MOD, "service.sh"), encoding="utf-8").read()
_exp = open(os.path.join(MOD, "bin/export_diag.sh"), encoding="utf-8").read()
_rot = open(os.path.join(RUST, "loader/userspace/src/log_rotate.rs"), encoding="utf-8").read()
check("M2：export_diag.sh 薄入口（<=60 行，仅探测 + --diag + DIAG_FAIL 兜底）",
      len(_exp.splitlines()) <= 60 and "--diag --vardir" in _exp
      and "DIAG_FAIL|native diag failed" in _exp and "uname -a" in _exp
      and "DIAG_SUM|" not in _exp and "section " not in _exp)
check("M2：service.sh 去 Shell 镜像与日志轮转重复实现",
      "sync_scope_mirror" not in _svc and "load_log_policy" not in _svc
      and "rotate_log(" not in _svc
      and "--stage --mirror-only" in _svc and "--rotate-logs" in _svc)
check("M2：supervisor 原子锁 / 30s 退避 / 软重启状态保持不变",
      all(x in _svc for x in ("acquire_supervisor_lock", "supervisor_lock_alive",
                              "kill -0", "service.sh", "boot_reloaded", "late_stage_last",
                              "RUNTIME_MODE", "standalone.active")) and '"$SLEEP" 30' in _svc)
check("M2：--rotate-logs 保留 max_kb=0|128|256|512 与 keep_backup=0|1、120 行尾部",
      all(x in _rot for x in ("0 | 128 | 256 | 512", "keep_backup", "TAIL_LINES: usize = 120",
                              "truncate(true)", "max_kb == 0")))

_m3 = {
    "loader": ("loader/userspace/src/loader", ["mod.rs", "tracee.rs", "remote_call.rs", "inject_elf.rs", "tests.rs"]),
    "monitor": ("loader/userspace/src/monitor", ["mod.rs", "ebpf_setup.rs", "zygote_watch.rs", "scope_cache.rs", "broker.rs", "tests.rs"]),
    "elf_loader": ("api/lsposed-loader/src/elf_loader", ["mod.rs", "parse.rs", "symlookup.rs", "load.rs", "tests.rs"]),
    "companion": ("companion/src", ["lib.rs", "protocol.rs", "broker.rs", "tests.rs"]),
}
for tag, (rel, need) in _m3.items():
    root = os.path.join(RUST, rel)
    files = []
    for dp, _, fs in os.walk(root):
        files += [os.path.join(dp, f) for f in fs if f.endswith(".rs")]
    maxln = max((sum(1 for _ in open(f, encoding="utf-8")) for f in files), default=0)
    check(f"M3：{tag} 已拆目录、单文件 <=1500 行（max={maxln}）",
          os.path.isdir(root) and maxln <= 1500
          and all(os.path.exists(os.path.join(root, n)) for n in need)
          and not os.path.exists(root + ".rs"))

check("M4：webroot_src 模板 + 样式 + 脚本齐备且占位符已内联",
      all(os.path.exists(os.path.join(WEB_SRC, n))
          for n in ("index.template.html", "style.css", "app.js"))
      and "{{ZL_STYLE}}" in open(os.path.join(WEB_SRC, "index.template.html"), encoding="utf-8").read()
      and "{{ZL_SCRIPT}}" in open(os.path.join(WEB_SRC, "index.template.html"), encoding="utf-8").read())
_web = new["webroot/index.html"].decode()
check("M4：成品只含单文件 index.html，且无占位符残留",
      "webroot/index.html" in names
      and not any(n.startswith("webroot_src/") for n in names)
      and "{{ZL_STYLE}}" not in _web and "{{ZL_SCRIPT}}" not in _web
      and _web.count("<style>") == 1 and _web.count("</style>") == 1
      and _web.count("<script>") == 1 and _web.count("</script>") == 1)

# ---------------- v0.5.8：原生诊断 / 热重载 / 多 Root ----------------
_diag_src = read_src_tree("loader/userspace/src/diag.rs")
_reload_src = open(os.path.join(RUST, "loader/userspace/src/reload.rs"), encoding="utf-8").read()
_main_src = open(os.path.join(RUST, "loader/userspace/src/main.rs"), encoding="utf-8").read()
_exp = open(os.path.join(MOD, "bin/export_diag.sh"), encoding="utf-8").read()
_rld = open(os.path.join(MOD, "bin/reload_zloader.sh"), encoding="utf-8").read()
_contract = open(os.path.join(SRC_ROOT, "docs/BUILTIN_CONTRACT.md"), encoding="utf-8").read()
check("v0.5.8：diag.rs / reload.rs 存在并在 main.rs 最前端分发",
      "mod diag;" in _main_src and "mod reload;" in _main_src
      and _main_src.index("diag::maybe_run_diag()") < _main_src.index("new_current_thread")
      and _main_src.index("reload::maybe_run_reload()") < _main_src.index("new_current_thread")
      and "fn maybe_run_diag" in _diag_src and "fn maybe_run_reload" in _reload_src)
check("v0.5.9：export_diag.sh 接入 --diag，失败仅 DIAG_FAIL 兜底",
      "--diag --vardir" in _exp and "DIAG_OK|" in _exp
      and "DIAG_FAIL|native diag failed" in _exp and "uname -a" in _exp
      and "DIAG_SUM|" not in _exp)
check("v0.5.8：reload_zloader.sh 接入 --reload --soft 与 --stage 回退",
      "--reload --soft" in _rld and "--stage --vardir" in _rld
      and "NOT_RUNNING (soft fallback to cold start)" in _rld)
check("v0.5.8：diag.rs 含多 Root 变体识别与 perf_telemetry",
      all(x in _diag_src for x in ["ZALDSu", "FinaSU", "SukiSU", "KernelSU Next", "perf_telemetry", "detect_root_manager"]))
check("v0.5.8：内置契约 v3 含 --diag / --reload--soft 接口",
      "契约 v3" in _contract and "--diag" in _contract and "--reload --soft" in _contract
      and "ZALDSu" in _contract)
check("v0.5.5：ELF 版本符号拆分、RELR 预校验与 20 槽 p50/p95 遥测",
      "split_versioned_symbol" in read_src_tree("api/lsposed-loader/src/elf_loader")
      and "validate_relr_layout" in read_src_tree("api/lsposed-loader/src/elf_loader")
      and "INJECT_RING_CAP" in mon_src and "inject_samples=" in mon_src
      and "inject_p50_us=" in mon_src and "inject_p95_us=" in mon_src)
check("v0.5.5：启动 ANR 三振隔离、boot-heal v2 与持久化 quarantine.state",
      "note_process_start" in read_src_tree("loader/userspace/src/loader")
      and "quarantine_suspect_ss_modules_on_boot" in mon_src
      and "boot_heal_v2" in open(os.path.join(RUST, "loader/userspace/src/quarantine.rs"), encoding="utf-8").read()
      and "parse_persisted_state" in open(os.path.join(RUST, "loader/userspace/src/quarantine.rs"), encoding="utf-8").read()
      and "quarantine.state" in mon_src)
check("v0.5.5：API 36+ linker 兼容标识与 WebUI 环境体检字段",
      "linker_compat" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "api36+_ready" in open(os.path.join(RUST, "loader/userspace/src/compat.rs"), encoding="utf-8").read()
      and "btn-health-check" in web and "openHealthCheck" in web
      and "zRssKb" in web and "injectP50Us" in web)
check("v0.5.6：内置来源识别、runtime_state 扩展与早启动接管",
      "detect_runtime_origin_from" in mon_src and "runtime_origin" in mon_src
      and "origin={origin}" in mon_src and "native_skip={native_skip}" in mon_src
      and "_builtin_alive" in open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
      and "zloader_all_pids" in open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
      and "readlink" in open(os.path.join(MOD, "bin/common_lib.sh"), encoding="utf-8").read()
      and '\"$_cur_origin\" = \"builtin\"' in open(os.path.join(MOD, "post-fs-data.sh"), encoding="utf-8").read()
      and os.path.isfile(os.path.join(SRC_ROOT, "docs/BUILTIN_CONTRACT.md")))
check("v0.5.6：Native Exec v2 动态 libc 预检与 ResumeGuard 统一兜底",
      "maps_has_dynamic_libc" in ldr_src and "native_proc_has_dynamic_libc" in ldr_src
      and "note_native_skip" in ldr_src and "NATIVE_SKIP_COUNT" in mon_src
      and "native exec skipped: no dynamic libc.so mapped" in ldr_src
      and "let _guard = ResumeGuard::new(pid);" in ldr_src
      and "native_proc_has_dynamic_libc(pid)" in ldr_src)
check("v0.5.6：WebUI 三策略预设、真实 external flag 与 OR/NS 字段",
      "policy-preset-grid" in web and "applyPolicyPreset" in web
      and "expand_external_scope.flag" in web
      and 'data-policy="stealth"' in web and 'data-policy="balanced"' in web
      and 'data-policy="compat"' in web
      and "d.origin = f[40]" in web and "d.nativeSkip = parseInt(f[41]" in web
      and "originLabel" in web and "nativeSkip" in web)
check("v0.5.6 R1/R2 → v0.5.9：诊断覆盖面迁入原生，shell 只保留兜底",
      "诊断包-" in _diag_src and "DIAG_SUM|" in _diag_src
      and all(x in _diag_src for x in ("btf_vmlinux", "module_inventory", "sepolicy_active_rules",
                                       "watchdog_fired", "native_skip", "quarantine.state",
                                       "umount_exclude.list", "force_uprobe.flag",
                                       "inject.log critical hits"))
      and all(x not in diag_sh for x in ("awk", "rm -f", "zip", "pidof zloader", "sed -i"))
      and "DIAG_FAIL|native diag failed" in diag_sh)
check("v0.5.6 R2：WebUI 超时加宽、关于作者群入口与故障自动诊断",
      "function sh(cmd, timeoutMs)" in web and 'export_diag.sh", 30000' in web
      and 'id="btn-qq-group"' in web and "aboutQQGroup" in web
      and "STATE._autoDiagDone" in web and "exportDiag({ autoFault: true })" in web
      and "diagAutoFaultTitle" in web and "diag-fault" in web
      and "diag-copy-qq" in web)
check("v0.5.6 R1：WebUI 诊断反馈弹窗与群号指引（零联网）",
      "btn-health-export-diag" in web and "DIAG_SUM|" in web
      and "diag-copy-sum" in web and "diag-copy-qq" in web
      and "1136233660" in web and "DIAG_ISSUES_URL" in web
      and "function copyText" in web and "diag-wrap" in web
      and "padding-bottom:84px" in web and "diagFeedbackQQ" in web
      and "fetch(" not in web and "XMLHttpRequest" not in web)
check("v0.5.3：单二进制常驻极简卸载助手入口在 Tokio/logger 之前",
      "umount::maybe_run_umount_worker()" in main_rs
      and main_rs.index("umount::maybe_run_umount_worker()") < main_rs.index("tokio::runtime::Builder")
      and "std::process::exit(code)" in main_rs)
check("v0.5.9-R2：Tokio current_thread / 4 blocking / 5s keepalive / 512KB stack",
      "new_current_thread()" in main_rs and "new_multi_thread" not in main_rs
      and "max_blocking_threads(4)" in main_rs
      and "thread_keep_alive(std::time::Duration::from_secs(5))" in main_rs
      and "thread_stack_size(512 * 1024)" in main_rs)
check("v0.5.3：socketpair(SOCK_SEQPACKET)+SCM_RIGHTS+pidfd 常驻助手全链路",
      "UMOUNT_WORKER_FLAG" in _um_src and "SOCK_SEQPACKET" in _um_src
      and "SCM_RIGHTS" in _um_src and "sendmsg" in _um_src and "recvmsg" in _um_src
      and "SYS_PIDFD_OPEN" in _um_src and "open_orig_mount_namespace" in _um_src
      and "libc::setns" in _um_src and "libc::MNT_DETACH" in _um_src
      and "UMOUNT_WORKER_ORIG_NS_FAILED" in _um_src
      and "UMOUNT_WORKER_REQUEST_BYTES: usize = 8 + 4 * 16" in _um_src
      and "UMOUNT_WORKER_REPLY_BYTES: usize = 16" in _um_src)
check("v0.5.3：懒启动 / 单 worker 串行 / 500ms 超时 / 断连回退 fork / Off 关闭",
      "ensure_worker" in _um_src and "worker_slot" in _um_src and "Mutex" in _um_src
      and "try_persistent_umount" in _um_src and "UMOUNT_TIMEOUT" in _um_src
      and "fallback_to_fork" in _um_src and "shutdown_worker" in _um_src
      and "umount_worker_mode" in _um_src
      and "mode == UmountMode::Off" in mon_src
      and "crate::umount::shutdown_worker()" in mon_src)
check("v0.5.3：热重载 last_sig 为 FNV-1a 64 摘要，不再常驻全文元组",
      "hotreload_digest" in mon_src and "fnv1a64_field" in mon_src
      and "let mut last_sig: Option<u64>" in mon_src
      and "Option<(String, String, String, String, String, String, bool, bool, bool)>" not in mon_src
      and "sig = hotreload_digest(" in mon_src)
check("v0.5.3：umount_worker / umount_avg_us 轻量遥测随 runtime_state 透出",
      "UMOUNT_TOTAL_US" in mon_src and "UMOUNT_TIMED_COUNT" in mon_src
      and "umount_avg_us()" in mon_src
      and "umount_worker={umount_worker}" in mon_src
      and "umount_avg_us={umount_avg_us}" in mon_src
      and "umount_worker=" in web and "umount_avg_us=" in web
      and "umountStatAvg" in web and "avg_us" in web)
check("v0.5.3：常驻助手测试覆盖 SCM_RIGHTS / 超时 / 断连回退 / 归位保护",
      "worker_scm_rights_carries_a_real_fd_end_to_end" in _um_src
      and "worker_timeout_and_disconnect_are_distinct_failures" in _um_src
      and "worker_disconnect_fallback_reaps_and_switches_to_fork" in _um_src
      and "UMOUNT_WORKER_ORIG_NS_FAILED" in _um_src
      and "hotreload_digest_stable_and_field_sensitive" in mon_src
      and "runtime_state_formats_lifecycle_and_reload_counters" in mon_src)

# v0.5.3 R2：ColorOS 16 误熔断 P0 + 并发/死代码逐项静态门禁。
_ebpf_src = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
check("v0.5.3 R2 P0：eBPF 只允许线程组主进程写/删 ZYGOTE_PID",
      "let pid_tgid = helpers::bpf_get_current_pid_tgid();" in _ebpf_src
      and "if tid != tgid || pid != tgid {" in _ebpf_src
      and "let process_main_exit = tid == tgid && pid == tgid;" in _ebpf_src
      and "if process_main_exit && ZYGOTE_PID.get(&pid)" in _ebpf_src
      and _ebpf_src.count("let pid_tgid = helpers::bpf_get_current_pid_tgid();") == 2)
check("v0.5.3 R2 P0：用户态 MAIN_ZYGOTE 白名单三条件核验与未命中不计熔断",
      "fn status_is_main_zygote" in mon_src
      and "fn is_main_zygote_pid" in mon_src
      and "tgid == Some(pid) && ppid == Some(1) && uid == Some(0)" in mon_src
      and "if !is_main_zygote_pid(pid)" in mon_src
      and "remove_zygote_pid_from_map(pid)" in mon_src
      and "fn take_main_zygote_crash" in mon_src
      and "if !take_main_zygote_crash(&mut main_zygote_pids, pid)" in mon_src
      and "zygote crash ignored (not a verified main zygote)" in mon_src
      and "note_nested_zygote_skip();" in mon_src)
check("v0.5.3 R2：umount send/recv 防持锁死锁与锁外回收",
      "libc::MSG_NOSIGNAL" in _um_src
      and "libc::SO_SNDTIMEO" in _um_src
      and "fn fallback_to_fork(mut guard: MutexGuard" in _um_src
      and "let mut old = guard.take();" in _um_src
      and "drop(guard);" in _um_src
      and "let mut old = {" in _um_src
      and "fcntl_set_cloexec" not in _um_src
      and "command.pre_exec(move ||" in _um_src)
check("v0.5.3 R2：热重载 Off 走 spawn_blocking，绝不同步阻塞 Tokio worker",
      "tokio::task::spawn_blocking(crate::umount::shutdown_worker)" in mon_src)
check("v0.5.3 R2：loader.rs 过时 dead_code 辅助函数已删除",
      "should_umount_on_skip" not in ldr_src
      and "供属性测试与后续路径复用" not in ldr_src)
check("v0.5.3 R2：16KB 专项测试与动态页边界断言齐全",
      "let page = common::conceal::page_size();" in abi_src
      and "sixteen_k_aligned_elf_loads_and_bounds" in elf_src
      and "four_k_legacy_segments_degrade_to_misaligned_on_16k" in elf_src
      and "fn runtime_page_size()" in mon_src
      and "page_size={}" in mon_src
      and "RingBuf::with_byte_size(0x10000, 0)" in _ebpf_src)

# v0.5.4：全局例外清单、ELF 头擦除、ptrace 窗口压缩。
check("v0.5.4：Global 例外复用同一 BIT_UMOUNT 与同一 ZYGOTE_PID Map，零新增 Map",
      "umount_exclude.list" in mon_src
      and "UmountMode::Global => !is_umount_excluded_uid(uid)" in mon_src
      and "if umount_all { !umount_bit_set } else { umount_bit_set }" in ebpf_src
      and "VAL_UMOUNT_ALL" in ebpf_src
      and len(re.findall(r"^#\[map\]", ebpf_src, flags=re.M)) == 4)
check("v0.5.4：Global 例外在播种/热重载/scope 服务/摘要四处同源",
      all(x in mon_src for x in (
          "current_umount_excluded_uids()", "umount_exclude_path", "b'X'",
          "umount_exclude_scope_count()", "umount_exclude_scope={umount_exclude_scope}",
      )))
check("v0.5.4：私有 ELF 头擦除有动态段重叠校验且清空完整 ehdr",
      "fn safe_private_elf_header_addr" in elf_src
      and "dynamic_vaddr" in elf_src
      and "std::ptr::write_bytes(addr as *mut u8, 0, ehdr_size)" in elf_src
      and "load_erases_elf_magic_but_keeps_dynamic_metadata" in elf_src)
check("v0.5.4 R1：撤除 SIGSTOP 前置 detach、保留 inject_avg_us 与防复发单测",
      "detach_once_rejects_stop_signal_before_ptrace" in ldr_src
      and "match tracee.detach_once" not in ldr_src
      and "fn detach_once" in ldr_src
      and "note_inject_avg_us" in ldr_src
      and "inject_avg_us=" in mon_src
      and "inject_avg_us()" in mon_src)
check("v0.5.4：WebUI 双清单读写与升级保留覆盖",
      "umount_exclude.list" in web and "UMX|" in web
      and "umountExcludeScope" in web and "umount_exclude_scope=" in web
      and "umount_exclude.list" in cz
      and "umount_exclude.list" in open(os.path.join(SRC_ROOT, "tools/test_customize_preserve.sh"), encoding="utf-8").read())

if fails:
    print(f"!! {len(fails)} FAILED:")
    for f in fails:
        print("   -", f)
    sys.exit(1)

print("[*] all assertions passed")

# ---------------- 源码包 ----------------
# 与成品包共用同一套源码根；源码包不包含构建产物、缓存、Git 元数据与密钥。
# 注意：不要排除 .vscode（third_party/aya/.vscode/settings.json 是基线要求）。
_EXCLUDE_PARTS = {".git", "target", "__pycache__", ".android-keys", ".idea"}
_src_files = []
for _base in ("module", "zloader", "third_party", "tools"):
    for _root, _dirs, _files in os.walk(os.path.join(SRC_ROOT, _base)):
        _dirs[:] = [d for d in _dirs if d not in _EXCLUDE_PARTS]
        for _f in _files:
            if _f.endswith((".pyc", ".zip")):
                continue
            _p = os.path.join(_root, _f)
            _rel = os.path.relpath(_p, SRC_ROOT).replace(os.sep, "/")
            _src_files.append((_rel, _p))
for _rel in ("update.json", "CHANGELOG.md", "README.md", "README_EN.md", "LICENSE",
             "docs/INVARIANTS.md", "docs/BUILTIN_CONTRACT.md"):
    _src_files.append((_rel, os.path.join(SRC_ROOT, _rel)))
_src_files = sorted(dict(_src_files).items())
_src_out = os.path.join(os.path.dirname(OUT), f"ZLoader-Vega-Source-{PKG_VER}.zip")
with zipfile.ZipFile(_src_out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as _z:
    for _rel, _p in _src_files:
        _zi = zipfile.ZipInfo(f"ZLoader-Vega/{_rel}", date_time=(2026, 12, 4, 0, 0, 0))
        _zi.compress_type = zipfile.ZIP_DEFLATED
        _zi.create_system = 3
        _zi.external_attr = (0o100755 if (_rel.endswith(".sh") or _rel.endswith("META-INF/com/google/android/update-binary")) else 0o100644) << 16
        with open(_p, "rb") as _f:
            _z.writestr(_zi, _f.read())
print(f"[*] wrote {_src_out}  {os.path.getsize(_src_out)} B  "
      f"files={len(_src_files)}  sha256={sha256(open(_src_out, 'rb').read())}")
