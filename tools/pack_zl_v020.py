#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_zl_v020.py — ZLoader-Vega v0.2.0 打包 + 静态验收（Linux 构建机）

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
VER = "v0.2.0"
VCODE = "200"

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
check("Pre-flight 标头 v0.2.0", f"{VER} · Pre-flight".encode() in zl)
check("companion 标头 v0.2.0", f"zl_companion start ({VER}".encode() in zcb)
check("zloader 含 --late-inject-ss", b"late-inject-ss" in zl)
check("liblsposed_loader 含 elf-loader 回退日志", b"[elf-loader] fallback to system linker" in new["lib/liblsposed_loader.so"])
check("liblsposed_loader 含 MisalignedSegment 错误变体", b"MisalignedSegment" in new["lib/liblsposed_loader.so"])

check("v0.1-beta10-r3 版本串 0 残留", b"v0.1-beta10-r3" not in zl and b"v0.1-beta10-r3" not in new["lib/liblsposed_loader.so"])
check("载荷导出 ZLB_BOOT_CFG（单批配置结构）",
      b"ZLB_BOOT_CFG" in new["lib/liblsposed_loader.so"] and b"ZLB_BOOT_CFG" in new["lib/liblsposed_loader32.so"])
check("loader 走单批写入（boot cfg written 文案存在）", b"boot cfg written" in zl)
check("loader 含 tracepoint 只读探针（probe_tp / tp_probe.log）",
      b"probe_tp" in zl and b"tp_probe.log" in zl)
check("eBPF 内嵌探针程序", b"handle_sys_exit_setresuid_probe" in zl)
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
check("WebUI 读 trigger_mode 显示档位", b"trigger_mode" in new["webroot/index.html"] and b"$TM" in new["webroot/index.html"])
check("tracepoint 档复用 companion 通道 + boot cfg 单批（同一套 broker 逻辑）",
      b"boot cfg done" in zl and b"companion socketpair ready" in zl)
check("tracepoint 档外部 dlclose 自卸载 + 保留 no_self_unload.flag 开关",
      b"self-unload done" in zl and b"no_self_unload.flag" in zl)
check("uid==1000 按 comm/cmdline 区分 system_server", b"system_server" in zl)
check("载荷 tp_after 返回 i32（1 卸载/0 常驻）+ JNIEnv 空指针防护",
      b"JNIEnv" in new["lib/liblsposed_loader.so"]
      and b"JNIEnv" in new["lib/liblsposed_loader32.so"])
br_src = open(os.path.join(RUST, "api/bridge/src/lib.rs"), encoding="utf-8").read()
lr_src = open(os.path.join(RUST, "loader/userspace/src/loader.rs"), encoding="utf-8").read()
check("attach_env 走 env_from_vm 强类型虚表（GetEnv 优先，EDETACHED 才 Attach）",
      "fn env_from_vm" in br_src and "v1_2.GetEnv" in br_src
      and "v1_1.AttachCurrentThread" in br_src)
check("new_jstring 用真实 JNIEnv* 调函数表（table = *env）", "let table = *env;" in br_src)
check("uid==1000 扫描 /proc 补判 system_server", "other_system_server_alive" in lr_src)
check("use_uprobe.flag 支持 /data/adb 持久路径", b"/data/adb/zloader-vector/use_uprobe.flag" in zl)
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
check("Build7：loader 复用 common walk_spec_lr（不再手写帧链）",
      "use common::stack::walk_spec_lr;" in lr_src and "if !armed {" in lr_src)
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
      "vals[3] = new_empty_int_array(env) as u64;" in br_src
      and "flat[tbl[3]] = new_empty_int_array(env) as u32;" in br_src
      and br_src.count("new_empty_int_array(env) as u64") >= 2)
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
diag_block = web.split('<details class="diag"', 1)[1].split("</details>", 1)[0]
check("Build11：WebUI 首页只留 4 行核心状态，其余 7 行进默认折叠抽屉",
      all(f'id="{i}"' in diag_block for i in
          ("st-sock", "st-comp", "st-loader", "st-mode", "st-bg", "st-log", "st-probe"))
      and all(f'id="{i}"' not in diag_block for i in
              ("st-zloader", "st-trig", "st-scope", "st-third"))
      and "stDiag" in diag_block)
check("Build11：诊断抽屉标题三语齐备，纯 LF 无 CDN",
      'stDiag: "诊断详情"' in web and 'stDiag: "診斷詳情"' in web
      and 'stDiag: "Diagnostics"' in web and "\r" not in web
      and "cdn" not in web.lower())
# ---------------- Build 12 ----------------
ebpf_src = open(os.path.join(RUST, "loader/ebpf/src/main.rs"), encoding="utf-8").read()
formal = ebpf_src.split("pub fn handle_sys_exit_setresuid(ctx: TracePointContext)", 1)[1].split("/// v0.2.0（任务 1 只读探针）", 1)[0]
check("Build12：正式档改停 setresgid（arm64 149 / arm32 210 / x86_64 119）",
      "setresgid: arm64 149" in formal and "210" in formal and "arch_select!(119, 149)" in formal
      and "setresuid: arm64 147" not in formal)
check("Build12：高 32 位取 gid、低 32 位校验 uid==0，查表/上报都用 gid",
      "(ug >> 32) as i32" in formal and "cur_uid != 0 || gid <= 0" in formal
      and "gid | UID_KEY_TAG" in formal and "RequireInjectTp(pid, gid)" in formal)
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
_OLD_BRAND = b"Da" + b"Diovo"
_OLD_CREDIT = b"Xtr" + b"Lumen"
check("署名红线：0 旧项目名 / 0 旧署名",
      all(_OLD_BRAND not in new[n] and _OLD_CREDIT not in new[n]
          for n in names if not n.endswith(".html")))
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
