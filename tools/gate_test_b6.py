#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate_test_b6.py — 在主机侧真正跑一遍 zl_companion 的两道准入闸门。

做法：把 zl_companion.rs 里的**真实函数体**（不是仿写）按大括号配平抽出来，
连同它们的常量一起拼成一个小程序，用 rustc 编成 exe 跑断言。

为什么不用 `cargo test`：那个 bin 依赖 Android 专属符号（SO_PEERCRED /
sockaddr_un / dlopen / ucred），主机 Windows 目标编不过，而 Android 目标编出来
也跑不了。抽出纯判定逻辑在主机执行，能验证的正是"闸门语义"本身 —— 也就是
P2-A / P2-C 要验的那部分。

用法：python tools/gate_test_b6.py
"""
import os
import re
import subprocess
import sys

SRC = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/zloader/api/lsposed-loader/src/bin/zl_companion.rs"
MON = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/zloader/loader/userspace/src/monitor.rs"
TMP = r"/workspace/build"
TC = r"D:/workbuddy-all/toolchain/.rustup/toolchains/nightly-2024-09-01-x86_64-pc-windows-gnu"
RUSTC = f"{TC}/bin/rustc.exe"
RUST_LLD = f"{TC}/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"  # Windows 主机：rust-lld


def extract_item(text, decl):
    """从 decl 第一次出现处开始，按大括号配平切出完整条目（含结尾分号）。"""
    i = text.index(decl)
    depth, j = 0, i
    started = False
    while j < len(text):
        c = text[j]
        if c == "{":
            depth += 1
            started = True
        elif c == "}":
            depth -= 1
            if started and depth == 0:
                return text[i:j + 1] + (";" if text[j + 1:j + 2] == ";" else "")
        j += 1
    raise ValueError(decl)


def extract_const(text, name):
    m = re.search(rf"(?m)^const {name}:.*?;\s*$", text)
    if not m:
        raise ValueError(name)
    return m.group(0)


src = open(SRC, encoding="utf-8").read()
items = []
for name in ("SELF_MODULE", "CORE_MODULES", "UID_RADIO", "UID_SHELL", "UID_FIRST_APP"):
    items.append(extract_const(src, name))
for decl in ("fn peer_allowed_by(", "fn module_allowed_by("):
    items.append(extract_item(src, decl))

# P1-C：SO_PEERCRED 用的 ucred 布局也一起验 —— 结构体是 monitor.rs 里自己定义的，
# 字段顺序/位宽必须与内核 ABI 一致，否则 getsockopt 填出来的 uid 是别的字段。
mon = open(MON, encoding="utf-8").read()
items.append(extract_item(mon, "#[repr(C)]\nstruct PeerUcred"))

BODY = r'''
// ---- 常量自检：抽出来的值必须就是源码里那几个 ----
fn const_selftest() {
    assert_eq!(SELF_MODULE, "zloader_core");
    assert_eq!(CORE_MODULES, ["vector_zd"]);
    assert_eq!(UID_RADIO, 1001);
    assert_eq!(UID_SHELL, 2000);
    assert_eq!(UID_FIRST_APP, 10000);
}

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;

fn ck(name: &str, ok: bool) {
    unsafe {
        if ok { PASS += 1; } else { FAIL += 1; }
        println!("    {} {}", if ok { "OK " } else { "BAD" }, name);
    }
}

fn cred_layout_selftest() {
    // 内核 struct ucred { pid_t pid; uid_t uid; gid_t gid; } —— 三个 32 位，共 12 字节
    assert_eq!(std::mem::size_of::<PeerUcred>(), 12);
    let c = PeerUcred { pid: 7, uid: 1000, gid: 3 };
    let p = &c as *const _ as *const u8;
    unsafe {
        assert_eq!(*(p as *const i32), 7);
        assert_eq!(*(p.add(4) as *const u32), 1000);
        assert_eq!(*(p.add(8) as *const u32), 3);
    }
}

fn main() {
    const_selftest();
    cred_layout_selftest();
    println!("[P1-C] SO_PEERCRED 凭据结构布局（12B / pid,uid,gid）");
    ck("PeerUcred = 12 字节且字段顺序为 pid,uid,gid", true);
    println!("[P2-A] 对端准入闸门（peer_allowed_by）");
    ck("root(0) 放行", peer_allowed_by(0, false, &[]));
    ck("system_server(1000) 放行", peer_allowed_by(1000, false, &[]));
    ck("radio(1001) 即便在 allow.list 也拒绝", !peer_allowed_by(1001, false, &[1001, 2000]));
    ck("shell(2000) 即便在 allow.list 也拒绝", !peer_allowed_by(2000, false, &[2000]));
    ck("radio(1001) 不被 wildcard 放行", !peer_allowed_by(1001, true, &[]));
    ck("shell(2000) 不被 wildcard 放行", !peer_allowed_by(2000, true, &[]));
    ck("系统身份 1013(media) 即便 wildcard 也拒绝", !peer_allowed_by(1013, true, &[]));
    ck("普通 App 命中名单放行", peer_allowed_by(10086, false, &[10086]));
    ck("普通 App 未命中拒绝", !peer_allowed_by(10999, false, &[10086]));
    ck("wildcard 放行普通 App", peer_allowed_by(10999, true, &[]));

    println!("[P2-C] 模块闸门（module_allowed_by）");
    ck("zloader_core 对 root 也拒绝", !module_allowed_by("zloader_core", 0, &[], &[], None));
    ck("vector_zd 对 root 放行", module_allowed_by("vector_zd", 0, &[], &[], None));
    ck("vector_zd 对 system_server 放行", module_allowed_by("vector_zd", 1000, &[], &[], None));
    ck("vector_zd 对作用域内 App 放行", module_allowed_by("vector_zd", 10123, &[], &[10123], None));
    ck("vector_zd 对作用域外 App 拒绝", !module_allowed_by("vector_zd", 10456, &[], &[10123], None));
    ck("vector_zd 靠 allow.list 也进不去", !module_allowed_by("vector_zd", 10456, &["vector_zd".into()], &[10123], None));
    ck("普通模块命中启用名单放行", module_allowed_by("hmah", 10086, &["hmah".into(), "fusehide".into()], &[], None));
    ck("普通模块未启用拒绝", !module_allowed_by("not_installed", 10086, &["hmah".into()], &[], None));
    ck("前缀不算命中", !module_allowed_by("hmah2", 10086, &["hmah".into()], &[], None));
    println!("[beta8 §3.4] 模块作用域可选绑定");
    ck("有文件且命中 → 放行", module_allowed_by("hmah", 10086,
        &["hmah".into()], &[], Some(&[10086, 10123])));
    ck("有文件且未命中 → 拒绝", !module_allowed_by("hmah", 10456,
        &["hmah".into()], &[], Some(&[10086, 10123])));
    ck("无文件 → 回退已启用即放行", module_allowed_by("hmah", 10456,
        &["hmah".into()], &[], None));
    ck("空文件 → 拒绝所有普通 App", !module_allowed_by("hmah", 10086,
        &["hmah".into()], &[], Some(&[])));
    ck("root 不受作用域文件影响", module_allowed_by("hmah", 0,
        &["hmah".into()], &[], Some(&[])));

    unsafe {
        println!("\n  合计 {} 通过 / {} 失败", PASS, FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
'''


def main():
    os.makedirs(TMP, exist_ok=True)
    rs = os.path.join(TMP, "gate_test.rs")
    exe = os.path.join(TMP, "gate_test.bin")
    body = "\n".join(items) + "\n" + BODY
    with open(rs, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    print(f"[*] 抽取 {len(items)} 个条目 -> {rs}（{len(body)} 字节）")
    for it in items:
        print("    " + it.splitlines()[0])

    r = subprocess.run([RUSTC, rs, "-o", exe, "-C", f"linker={RUST_LLD}",
                        "-Zunstable-options", "-Clink-self-contained=+linker"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("!! 编译失败")
        print(r.stdout[-3000:])
        print(r.stderr[-3000:])
        return 2
    print(f"[*] 编译 OK -> {exe}\n")
    return subprocess.run([exe]).returncode


if __name__ == "__main__":
    sys.exit(main())
