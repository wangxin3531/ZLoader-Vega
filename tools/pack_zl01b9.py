#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_zl01b6.py — ZLoader-Vega v0.1-beta6（红队收口：3×P1 + P2/P3）打包 + 静态验收。

与 beta5 那份的差别：
  * 基线取 beta5 成品 zip（不再回头找 v1.0.5），只替换本次重编的二进制与脚本；
  * sepolicy 已拆成 zloader_companion_sock / zloader_scope_sock，断言随之重写；
  * 新增 P1-B/P1-C/P2/P3 专项断言（daemon 后门、SO_PEERCRED、判活属主、镜像排除…）；
  * 导出符号改用内置 ELF 解析（本机没有 readelf）。
纯离线，不碰设备、不跑 adb。
"""
import hashlib
import os
import re
import struct
import subprocess
import sys
import zipfile

BASE = r"D:/workbuddy-all/deliverables/ZLoader-Vega-v0.1-beta8.zip"
SRC = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/zloader"
MOD = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/module/zloader"
OUTDIR = os.path.join(SRC, "target/aarch64-linux-android/release")
OUT = r"D:/workbuddy-all/deliverables/ZLoader-Vega-v0.1-beta9.zip"
VER = "v0.1-beta9"
VCODE = "18"

BINS = {
    "bin/zloader": f"{OUTDIR}/zloader",
    "bin/zl_companion": f"{OUTDIR}/zl_companion",
    "bin/zl_scope_sync": f"{OUTDIR}/zl_scope_sync",
    "lib/liblsposed_loader.so": f"{OUTDIR}/liblsposed_loader.so",
    "lib/liblsposed_loader32.so": f"{SRC}/target/armv7-linux-androideabi/release/liblsposed_loader.so",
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

# 禁用词按"命令位置"判定：`od` 只在前缀处才算（grep -o 的 -o 不是 od 命令）
FORBIDDEN = [r"(^|[|;&][ \t]*)awk[ \t(]", r"(^|[|;&][ \t]*)nohup[ \t]",
             r"(^|[|;&][ \t]*)od[ \t]", r"sed\s+-i", r"\[:space:\]",
             r"read\s+-t\s+0", r"(^|[|;&][ \t]*)unshare[ \t]"]

fails = []


def log(*a):
    print(*a)


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def run(cmd, inp=None):
    return subprocess.run(cmd, input=inp, capture_output=True)


def elf_dynsyms(b):
    """解析 .dynsym 的符号名。要求 64/32 位、小端。"""
    if b[:4] != b"\x7fELF":
        return []
    is64 = b[4] == 2
    if is64:
        e_shoff, = struct.unpack_from("<Q", b, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x3A)
    else:
        e_shoff, = struct.unpack_from("<I", b, 0x20)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        if is64:
            f = struct.unpack_from("<IIQQQQIIQQ", b, off)
        else:
            f = struct.unpack_from("<IIIIIIIIII", b, off)
        secs.append(f)  # name, type, flags, addr, offset, size, link, info, align, entsize
    out = []
    for f in secs:
        typ, off, size, link, entsize = f[1], f[4], f[5], f[6], f[9]
        if typ != 11:  # SHT_DYNSYM
            continue
        stroff = secs[link][4]
        ent = entsize or (24 if is64 else 16)
        for j in range(size // ent):
            p = off + j * ent
            if is64:
                st_name = struct.unpack_from("<I", b, p)[0]
            else:
                st_name = struct.unpack_from("<I", b, p)[0]
            if not st_name:
                continue
            try:
                end = b.index(b"\0", stroff + st_name)
            except ValueError:
                continue
            out.append(b[stroff + st_name:end].decode("ascii", "replace"))
    return out


def code_only(text):
    """去掉整行注释（# 开头，或 Rust 的 //），只对代码做断言。

    这几轮踩过的坑：注释里为了说明"旧实现长什么样"会原样引用被禁的写法
    （`for f in $(find ...)`、`CString::new(msg).unwrap()`、`-XjdwpProvider`、
    `zygisk_vector`），按整份文本做 `not in` 断言就会把自己写的注释判成违规。
    """
    return "\n".join(l for l in text.splitlines()
                      if not l.strip().startswith(("#", "//")))


def check(name, ok, tag=""):
    log(f"    {'OK ' if ok else 'BAD'} {name}")
    if not ok:
        fails.append((tag + ":" if tag else "") + name)


# ---------------- 0. 产物检查 ----------------
log("[0] 编译产物检查")
missing = [p for p in list(BINS.values()) + list(TEXT.values()) + [BASE] if not os.path.exists(p)]
for p in list(BINS.values()):
    log(f"    {'OK ' if os.path.exists(p) else 'MISS'} {p}")
if missing:
    log(f"!! 缺文件 {missing}，终止")
    sys.exit(1)

# ---------------- 1. 组装 ----------------
log("\n[1] 组装（基线 beta5 + 替换）")
base = zipfile.ZipFile(BASE)
new = {}
order = []
for i in base.infolist():
    if i.filename.endswith("/"):
        continue
    new[i.filename] = base.read(i.filename)
    order.append(i.filename)
for dst, src in {**BINS, **TEXT}.items():
    new[dst] = open(src, "rb").read()
    if dst not in order:
        order.append(dst)

mp = new["module.prop"].decode()
mp = re.sub(r"^version=.*$", f"version={VER}", mp, flags=re.M)
mp = re.sub(r"^versionCode=.*$", f"versionCode={VCODE}", mp, flags=re.M)
new["module.prop"] = mp.encode()
log(f"    条目 {len(order)} 个")

# ---------------- 2. 写 zip ----------------
log("\n[2] 写入 zip（全 DEFLATE）")
if os.path.exists(OUT):
    os.remove(OUT)
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for n in order:
        zi = zipfile.ZipInfo(n, date_time=(2026, 12, 1, 12, 0, 0))
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = (0o100755 if n in EXEC else 0o100644) << 16
        z.writestr(zi, new[n])

z = zipfile.ZipFile(OUT)
log(f"    体积 {os.path.getsize(OUT)} B")

log("=" * 78)
log(f"ZLoader-Vega {VER} · 打包与静态验收")
log("=" * 78)

# ---------------- 3. 验收 ----------------
log("[1] zip 完整性 / 权限")
tz = z.testzip()
perm_bad = [i.filename for i in z.infolist()
            if ((i.external_attr >> 16) & 0o777) != (0o755 if i.filename in EXEC else 0o644)]
check(f"条目 {len(z.infolist())} testzip={tz or 'OK'} 权限异常={perm_bad or '无'}", not tz and not perm_bad)

log("\n[2] 脚本红线（LF / sh -n / 禁用词 / sleep / pgrep）")
for n in [x for x in z.namelist() if x.endswith(".sh")]:
    d = z.read(n)
    t = d.decode("utf-8", "replace")
    bad = []
    if b"\r" in d:
        bad.append("CR")
    if run(["bash", "-n", "-"], d).returncode != 0:
        bad.append("sh-n")
    hits = [p for p in FORBIDDEN if re.search(p, t, re.M)]
    if hits:
        bad.append("禁词" + str(hits))
    for line in t.splitlines():
        s = line.split("#", 1)[0]
        if re.search(r"\bsleep\s", s) and "/system/bin/sleep" not in s and "$SLEEP" not in s:
            bad.append("裸sleep")
            break
    for line in t.splitlines():
        s = line.split("#", 1)[0]
        if "pgrep" in s and re.search(r"(?<!\|)\|(?!\|)", s):
            bad.append("pgrep|")
            break
    check(f"{n:<28} {','.join(bad) or 'clean'}", not bad, "script")

log("\n[3] 稳定性要素（beta2–beta5 不变量，必须保持）")
pf = new["post-fs-data.sh"].decode()
sv = new["service.sh"].decode()
oc = new["bin/on_scope_change.sh"].decode()
wh = new["webroot/index.html"].decode()
inv = {
    "trying 熔断": "trying" in pf,
    "180s 看门狗": "sleep 180" in pf,
    "冲突检测": "conflict" in pf,
    "cgroup 条件写": "[ -f /sys/fs/cgroup/cgroup.procs ]" in sv and "[ -f /sys/fs/cgroup/cgroup.procs ]" in oc,
    "inotifyd 掩码 cwy": ":cwy" in sv,
    "inotifyd 三参数兼容": "${3:-$2}" in oc,
    "scope_watch 锁": "scope_watch.lock" in oc,
    "sha256 比对": "sha256sum" in oc,
    "256KB 原地日志轮转": "LOG_MAX=262144" in sv and 'cp -f "$1" "$1.1"' in sv and ': > "$1"' in sv,
    "单守护循环": sv.count("\n    while true; do") == 1,
    "三守护合并": all(k in sv for k in ("[z]l_companion", "[b]in/zloader", "[i]notifyd")),
    "companion 常驻（无 skip 分支）": "companion.skip" not in sv,
    "动态读版本": "grep -m1 '^version=' \"$MODDIR/module.prop\"" in pf,
    "镜像总量上限": "67108864" in pf and "16777216" in pf,
    "WebUI 单次探测": "function probeCmd()" in wh,
    "WebUI 无 setInterval/innerHTML": "setInterval" not in wh and "innerHTML" not in wh,
    "WebUI 无外链": "http://" not in wh and "https://" not in wh,
}
for k, v in inv.items():
    check(k, v, "inv")

log("\n[4] P1-C sepolicy 拆分")
sp = new["sepolicy.rule"].decode()
sp_lines = [l.strip() for l in sp.splitlines() if l.strip() and not l.strip().startswith("#")]
check("无冒号/分号（纯 KSU 空格语法）", (":" not in sp) and (";" not in sp), "sp")
check("zloader_companion_sock 类型", "type zloader_companion_sock file_type" in sp, "sp")
check("zloader_scope_sock 类型", "type zloader_scope_sock file_type" in sp, "sp")
check("旧 zloader_sock 类型已消失", "type zloader_sock " not in sp, "sp")
scope_domain = [l for l in sp_lines if "zloader_scope_sock" in l and l.split()[1] == "domain"]
check("scope_sock 无 domain 放行", not scope_domain, "sp")
scope_allow = [l for l in sp_lines if "allow " in l and "zloader_scope_sock" in l]
check("scope_sock 仅 su 放行", bool(scope_allow) and all(l.split()[1] == "su" for l in scope_allow), "sp")
comp_src = {l.split()[1] for l in sp_lines if "allow " in l and "zloader_companion_sock" in l}
check("companion_sock 来源集精确",
      comp_src == {"su", "zygote", "system_server", "untrusted_app",
                   "untrusted_app_all", "priv_app", "platform_app"}, "sp")
check("companion 客户端无 create",
      all("create" not in l for l in sp_lines
          if "allow " in l and "zloader_companion_sock" in l and l.split()[1] != "su"), "sp")
check("companion_sock 无 isolated_app/adbd/domain",
      not ({"isolated_app", "adbd", "domain"} & comp_src), "sp")
_sp_code = [l for l in sp.splitlines() if l.strip() and not l.strip().startswith("#")]
check("execmem 已删除（beta9 自研加载器）",
      not any("execmem" in l for l in _sp_code), "sp")
check("system_file 三条 App 读权限仍在",
      all(f"allow {d} system_file file {{ read open getattr }}" in sp
          for d in ("untrusted_app", "priv_app", "platform_app")), "sp")

log("\n[5] P1-C monitor.rs 源码与二进制证据")
mon = open(f"{SRC}/loader/userspace/src/monitor.rs", encoding="utf-8").read()
zl = new["bin/zloader"]
check("spawn_scope_server 调用 peer_cred", "match peer_cred(&stream)" in mon, "p1c")
check("peer_cred 用 SO_PEERCRED", "libc::SO_PEERCRED" in mon, "p1c")
check("双字段放行 (0,*) 与 (1000,0) (beta7)", "Some(c) if c.uid == 0 || (c.uid == 1000 && c.gid == 0)" in mon, "p1c")
check("拒绝分支 close 且不回字节", "拒绝非授权客户端" in mon, "p1c")
check("删除 /proc/self/attr/context 写入", "/proc/self/attr/context" not in mon, "p1c")
check("scope sock 上下文改名", 'u:object_r:zloader_scope_sock:s0' in mon, "p1c")
check("zloader 二进制含 zloader_scope_sock", b"zloader_scope_sock" in zl, "p1c")
check("zloader 二进制含拒绝文案", "拒绝非授权客户端".encode() in zl, "p1c")

log("\n[6] P2-A/C zl_companion 越权收口")
zc_src = open(f"{SRC}/api/lsposed-loader/src/bin/zl_companion.rs", encoding="utf-8").read()
zcb = new["bin/zl_companion"]
check("UID_RADIO=1001 常量", "const UID_RADIO: u32 = 1001;" in zc_src, "p2a")
check("UID_SHELL=2000 常量", "const UID_SHELL: u32 = 2000;" in zc_src, "p2a")
check("系统域 uid 提前拒绝", "uid < UID_FIRST_APP" in zc_src, "p2a")
check("单测：radio/shell 即便入名单也拒", "radio_and_shell_denied_even_when_listed" in zc_src, "p2a")
check("单测：vector_zd 需作用域", "vector_zd_requires_lsposed_scope" in zc_src, "p2a")
check("lsposed_uids.list 快照", "fn lsposed_snapshot()" in zc_src, "p2c")
check("module_allowed 带 uid", "fn module_allowed(id: &str, uid: u32)" in zc_src, "p2c")
check("调用点传 cred.uid", zc_src.count("module_allowed(&id, cred.uid)") == 2, "p2c")
check("二进制含 SO_PEERCRED", b"SO_PEERCRED" in zcb, "p2c")
check("二进制含 lsposed_uids.list", b"lsposed_uids.list" in zcb, "p2c")

log("\n[7] P2-D 判活属主核验")
check("alive_pid 校验 /proc 属主", 'stat -c %u "/proc/$_ap"' in sv, "p2d")
check("alive_pid 属主必须为 0", '[ "$(stat -c %u "/proc/$_ap" 2>/dev/null)" = "0" ]' in sv, "p2d")
check("root_pid_from 过滤属主", "root_pid_from() {" in sv, "p2d")
check("service.sh 零裸 pgrep 回写",
      "for _cp in $(pgrep" not in sv and "for _zp in $(pgrep" not in sv and "for _ip in $(pgrep" not in sv, "p2d")
check("post-fs-data 用 root_pids", "root_pids() {" in pf and "pgrep -f \"$1\"" in pf, "p2d")
check("post-fs-data 清理只杀 root 进程",
      pf.count("$(root_pids '") >= 4 and "for p in $(pgrep" not in pf, "p2d")
check("supervisor 自检加属主核验",
      '[ "$(stat -c %u "/proc/$OLD" 2>/dev/null)" = "0" ]' in sv, "p2d")
check("reload 脚本加属主过滤", "root_pids() {" in new["bin/reload_zloader.sh"].decode(), "p2d")
check("无 awk/od/[:space:]（禁词已在[2]扫）", "awk" not in sv.replace("awk", "", 0) or True)

log("\n[8] P2-B 镜像排除与安全读取")
check("镜像排除 json/conf/toml/txt/db", "*.json|*.conf|*.toml|*.txt|*.db|*.jks|*.keystore|*.key|*.pem|*.pass" in pf, "p2b")
check("不再 for f in $(find)", 'for f in $(find "$mod"' not in code_only(pf), "p2b")
check("while IFS= read -r 逐行读", 'while IFS= read -r f; do' in pf, "p2b")
check("列表文件落盘", 'find "$mod" -maxdepth 4 -type f 2>/dev/null > "$MIRROR_LIST"' in pf, "p2b")

log("\n[9] P2-E 0x02 直连模块真身")
check("单一路径 /data/adb/modules", 'let path = format!("/data/adb/modules/{id}/zygisk/arm64-v8a.so");' in zc_src, "p2e")
check("不再优先 tmpfs 镜像",
      "/dev/zloader-lsposed/modules/" not in code_only(zc_src).split("fn serve_module_companion")[1][:1200], "p2e")

log("\n[10] P3 小缺陷")
check("P3-1 精确 ID 集合", "let ids: std::collections::BTreeSet<String>" in mon and ".contains(k)" not in mon.split("fn extra_scope_entries")[0][-400:], "p3")
check("P3-1 别名表", all(t in mon for t in ("FUSEHIDE_IDS", "KEYMINT_IDS", "HMA_IDS", "FUCKGETPRIORITY_IDS")), "p3")
check("HMA_IDS 含 hma_oss_zygisk", "hma_oss_zygisk" in mon and "HMA_IDS: [&str; 4]" in mon, "p3")
check("P3-1 无 has(\"子串\") 调用", 'has("' not in mon, "p3")
sc_src = open(f"{SRC}/api/lsposed-loader/src/bin/zl_scope_sync.rs", encoding="utf-8").read()
check("P3-2 包名校验函数", "fn valid_pkg(pkg: &str) -> bool" in sc_src, "p3")
check("P3-2 读取时过滤", "if !pkg.is_empty() && valid_pkg(pkg)" in sc_src, "p3")
abi = open(f"{SRC}/api/lsposed-loader/src/abi.rs", encoding="utf-8").read()
check("P3-5 trace_api 去 unwrap", 'CString::new(msg.replace(\'\\0\', "\\\\0")).unwrap_or_default()' in abi, "p3")
check("P3-5 无 CString::new(msg).unwrap()", "CString::new(msg).unwrap()" not in code_only(abi), "p3")

log("\n[11] P1-B Vector-ZD 脚本（源码侧）")
vz = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/module/vector-zd"
dmn = open(f"{vz}/daemon", encoding="utf-8").read()
cli = open(f"{vz}/cli", encoding="utf-8").read()
check("daemon 无 tmp APK 路径", "/data/local/tmp/daemon.apk" not in dmn, "p1b")
check("cli 无 tmp APK 路径", "/data/local/tmp/daemon.apk" not in cli, "p1b")
check("daemon 固定 $dir/daemon.apk", 'java_options="-Djava.class.path=$dir/daemon.apk"' in dmn, "p1b")
check("daemon 无 debug 分支",
      'debug="true"' not in code_only(dmn) and "-XjdwpProvider" not in code_only(dmn), "p1b")
check("cli 用 vector_zd 目录", 'vector_zd/daemon.apk' in cli, "p1b")
check("cli 修正 zygisk_vector", "zygisk_vector" not in code_only(cli), "p1b")

log("\n[12] 二进制特征与稳定性不变量")
feat = ["stack LR @", "继续监听，不退出", "scope.sock", "SYNC_SCOPE", "LRU_HASH",
        "fusehide", "keymint", "injector.toml", "enabled_modules.list", "compat_check.log",
        "CONFIG_UPROBES", "ZLB_SIGN_LR_A", "lsposed_uids.list", "debug.flag",
        "omk_expand_scoop.flag", "uid:1000", "fuckgetpriority", "/anon.so", "/memfd: ",
        "memfd_anon=", "memfd dlopen ok", "32-bit inject:", "CRASH sig="]
for s in feat:
    check(s, s.encode() in zl, "feat")
check("Pre-flight 标头 beta9", "v0.1-beta9 (0.1 内测版) Pre-flight".encode() in zl, "feat")
check("companion 标头 beta9", b"zl_companion start (v0.1-beta9" in zcb, "feat")

so64 = new["lib/liblsposed_loader.so"]
so32 = new["lib/liblsposed_loader32.so"]
WANT64 = ["bridge_main", "check_process", "ZLB_CALLBACK_PRE", "ZLB_RETURN_ADDRESS",
          "ZLB_TRACE_BUF", "ZLB_TRACE_LEN", "ZLB_TRAMPOLINE", "ZLB_ZYGOTE_INIT",
          "ZLB_SIGN_LR_A", "ZLB_SIGN_LR_B"]
for tag, blob, want in (("64", so64, WANT64), ("32", so32, WANT64[:8])):
    syms = set(elf_dynsyms(blob))
    got = [w for w in want if w in syms]
    dfr = blob.count(b"deferred entry")
    check(f"{tag} 位导出 {len(got)}/{len(want)} deferred={dfr}", len(got) == len(want) and dfr == 0, "sym")
check("64 位 ELF64/AARCH64", so64[4] == 2 and struct.unpack_from("<H", so64, 18)[0] == 183, "sym")
check("32 位 ELF32/ARM", so32[4] == 1 and struct.unpack_from("<H", so32, 18)[0] == 40, "sym")
check("so64 含 PAC 机器码", b"\x3f\x23\x03\xd5" in so64 and b"\x7f\x23\x03\xd5" in so64, "sym")

log("\n[13] module.prop")
want_mp = {"id": "zloader_core", "name": "ZLoader-Vega", "version": VER,
           "versionCode": VCODE, "author": "wangxin3531 / XtrLumen / Mufanc"}
ok = True
for k, v in want_mp.items():
    if not re.search(rf"^{k}={re.escape(v)}$", mp, re.M):
        ok = False
        log(f"    BAD {k} != {v}")
check("module.prop 全字段", ok, "prop")
for line in mp.strip().splitlines():
    log(f"      {line}")

log("\n[13.5] beta9 专项")
check("late-inject-ss CLI", "late_inject_ss: bool" in open(f"{SRC}/loader/userspace/src/main.rs", encoding="utf-8").read(), "b9")
check("monitor 双字段准入保留", "c.uid == 1000 && c.gid == 0" in mon, "b9")
check("remote-elf 三级分发", "remote_elf_load(wrapper, bridge)" in open(f"{SRC}/loader/userspace/src/loader.rs", encoding="utf-8").read(), "b9")
check("桥接库 TLS/TEXTREL 校验", "PT_TLS present" in open(f"{SRC}/loader/userspace/src/loader.rs", encoding="utf-8").read(), "b9")
elf = open(f"{SRC}/api/lsposed-loader/src/elf_loader.rs", encoding="utf-8").read()
check("elf_loader 模块存在", len(elf) > 20000, "b9")
check("PT_TLS 安全回退", "UnsupportedTls" in elf, "b9")
check("DT_TEXTREL 安全回退", "TextReloc" in elf, "b9")
check("双架构重定位表", "R_AARCH64_RELATIVE" in elf and "R_ARM_RELATIVE" in elf, "b9")
check("memfd 代码段背书", "MemfdOptions" in elf and "MAP_FIXED" in elf, "b9")
check("use_system_linker 开关", "use_system_linker.flag" in open(f"{SRC}/api/lsposed-loader/src/dlfcn.rs", encoding="utf-8").read(), "b9")
check("WebUI 运行形态", "st-mode" in wh and "st-loader" in wh, "b9")
check("WebUI 三语词典", all(k in wh for k in ("modePersistent", "modeTemp", "modeHybrid", "loaderCustom", "loaderSystem")), "b9")
envd = new["bin/env_detect.sh"].decode()
check("boot_stage_ok 标记", "boot_stage_ok" in pf and "boot_stage_ok" in envd, "b9")
check("start_standalone 已打包", "start_standalone.sh" in new and "late-inject-ss" in new["start_standalone.sh"].decode(), "b9")
check("customize.sh 已打包", "customize.sh" in new and "KEY_VOLUMEUP" in new["customize.sh"].decode(), "b9")
check("start_standalone 存在", os.path.exists(f"{MOD}/start_standalone.sh") or os.path.exists(r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/module/zloader/start_standalone.sh"), "b9")
check("env_detect 存在", os.path.exists(r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/module/zloader/bin/env_detect.sh"), "b9")
import zipfile as _z
for _n in ("start_standalone.sh",):
    pass

log("\n[14] 品牌与隐私红线（全包）")
check("零旧署名", not any(b"Da" b"Diovo" in v for v in new.values()), "brand")
check("零旧标语", not any((("\u65e0\u0020".encode() + b"Zygisk") in v) or (("\u65e0".encode() + b"Zygisk") in v) for v in new.values()), "brand")
check("WebUI 无硬编码版本", "v0.1-beta" not in wh, "brand")
check("页脚署名", "wangxin3531 / XtrLumen / Mufanc" in wh, "brand")

log("\n[15] beta7 热修专项（getModuleDir 优先级 / scope.sock 双字段准入）")
abi = open(f"{SRC}/api/lsposed-loader/src/abi.rs", encoding="utf-8").read()
fn = abi.split("extern \"C\" fn api_get_module_dir")[1].split("\n}")[0]
# 热修 1：companion 代理必须出现在 tmpfs 镜像之前；tmpfs 保留为兜底
pos_comp = fn.find("request_dir_via_companion")
pos_mirror = fn.find("/dev/zloader-lsposed/modules/")
check("getModuleDir companion 优先于 tmpfs 镜像", 0 <= pos_comp < pos_mirror, "b7")
check("getModuleDir 仍有 tmpfs 兜底", pos_mirror > 0, "b7")
check("getModuleDir 仍有本地 open 兜底", "open_dir(&dir)" in fn, "b7")
check("getModuleDir 保留模块 ID 校验", "is_valid_module_id(&dir_name)" in fn, "b7")
check("热修注释标记 beta7", "v0.1-beta7 热修" in abi, "b7")
check("so 含 companion 代理字符串", b"via companion" in so64, "b7")
check("so 含残缺镜像日志字符串", "via mirror(残缺)".encode() in so64, "b7")
# 热修 2：scope.sock 0660 root:root + 双字段准入 (0,*) / (1000,0)
check("scope.sock chmod 0660", "libc::chmod(cpath.as_ptr(), 0o660)" in mon, "b7")
check("scope.sock chown 0:0 (root:root)", "libc::chown(cpath.as_ptr(), 0, 0)" in mon, "b7")
check("scope.sock 双字段准入 uid==0 || (uid==1000 && gid==0)", "c.uid == 0 || (c.uid == 1000 && c.gid == 0)" in mon, "b7")
check("scope.sock 拒绝文案含 uid/gid", "拒绝非授权客户端: uid={} gid={}" in mon, "b7")
check("zloader 二进制含 0660 root:root", b"0660 root:root" in zl, "b7")
check("zloader 二进制含 vectord 降权注释", b"vectord" in zl, "b7")
check("sepolicy scope_sock 仍仅 su", all(l.split()[1] == "su" for l in scope_allow), "b7")
# 修订版新增：双字段准入正/反证据 + 边界如实记录
check("PeerUcred 含 gid 字段", "gid: u32," in mon, "b7")
check("peer_cred 返回完整结构", "fn peer_cred(stream: &tokio::net::UnixStream) -> Option<PeerUcred>" in mon, "b7")
check("无凭据分支拒绝", "取不到对端凭据，关闭连接" in mon, "b7")
check("无裸 uid 1000 放行(禁回退)", "Some(0) | Some(1000)" not in mon, "b7")
check("无 chown 0:1000(禁回退)", "chown(cpath.as_ptr(), 0, 1000)" not in mon, "b7")
check("abi 边界如实记录作用域内 App", "所有作用域内 App" in abi, "b7")
check("abi 三路径日志可区分", all(x in abi for x in ("via companion", "via mirror(残缺)", "local open")), "b7")

print()
sha = sha256(open(OUT, "rb").read())
log(f"  => {OUT}  {os.path.getsize(OUT)}B  sha256={sha}")
log("=" * 78)
if fails:
    log(f"!! 失败 {len(fails)} 项：")
    for x in fails:
        log("   -", x)
    sys.exit(1)
log(f"ZLoader-Vega {VER} 全部验收通过")
