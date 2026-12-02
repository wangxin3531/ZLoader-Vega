#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
beta7 修订版 scope.sock 双字段准入单测。

做法：从 monitor.rs 的真实源码里抽取 `match peer_cred(&stream)` 的 guard 表达式，
拼进一个最小 Rust 宿主程序编译执行，对 6 组 (uid, gid) + 无凭据验证准入结果。
这样测的是源码里的真实判定式，而不是复刻的近似逻辑。

判定契约（修订版任务书 3.2 / 4.2）：
  (0, *)      放行   root（euid==0，任意 gid）
  (1000, 0)   放行   降权后的 vectord（仅 seteuid）
  (1000, 1000) 拒绝  system_server / 共享 uid 应用
  (2000, 2000) 拒绝  adb shell
  (1001, 1001) 拒绝  radio
  None        拒绝   SO_PEERCRED 失败
"""
import os
import re
import subprocess
import sys
import tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MON = os.path.join(BASE, "zloader", "loader", "userspace", "src", "monitor.rs")
RUSTC = "/root/.rustup/toolchains/nightly-2024-09-01-x86_64-unknown-linux-gnu/bin/rustc"

src = open(MON, encoding="utf-8").read()

# 抽取 peer_cred 的准入 guard：Some(c) if <GUARD> => {}
m = re.search(r"match peer_cred\(&stream\)\s*\{(.*?)\n\s*\}", src, re.S)
if not m:
    print("FAIL: 找不到 match peer_cred(&stream) 块")
    sys.exit(2)
block = m.group(1)
g = re.search(r"Some\(c\)\s+if\s+(.+?)\s*=>\s*\{\}", block, re.S)
if not g:
    print("FAIL: 找不到 Some(c) if <guard> => {} 准入分支")
    sys.exit(2)
guard = " ".join(g.group(1).split())
print(f"[guard] {guard}")

# 断言 guard 确实是修订版双字段式，防止误抽取到旧逻辑
assert "c.uid == 0" in guard and "c.uid == 1000" in guard and "c.gid == 0" in guard, \
    f"guard 不是修订版双字段式: {guard}"

rust = f"""
#[repr(C)]
#[derive(Clone, Copy)]
struct PeerUcred {{ pid: i32, uid: u32, gid: u32 }}

fn scope_allowed(c: Option<PeerUcred>) -> bool {{
    match c {{
        Some(c) if {guard} => true,
        Some(_) => false,
        None => false,
    }}
}}

fn main() {{
    let cases: &[(&str, Option<PeerUcred>, bool)] = &[
        ("root (0, 0)",        Some(PeerUcred{{pid:1, uid:0,    gid:0}}),    true),
        ("root (0, 1000)",     Some(PeerUcred{{pid:1, uid:0,    gid:1000}}), true),
        ("vectord (1000,0)",   Some(PeerUcred{{pid:1, uid:1000, gid:0}}),    true),
        ("system (1000,1000)", Some(PeerUcred{{pid:1, uid:1000, gid:1000}}), false),
        ("shell (2000,2000)",  Some(PeerUcred{{pid:1, uid:2000, gid:2000}}), false),
        ("radio (1001,1001)",  Some(PeerUcred{{pid:1, uid:1001, gid:1001}}), false),
        ("no cred (None)",     None,                                          false),
    ];
    let mut bad = 0;
    for (name, cred, want) in cases {{
        let got = scope_allowed(*cred);
        let tag = if got == *want {{ "OK  " }} else {{ bad += 1; "BAD " }};
        println!("  {{}} {{:<22}} want={{:<5}} got={{}}", tag, name, want, got);
    }}
    if bad > 0 {{
        eprintln!("准入单测失败 {{}} 项", bad);
        std::process::exit(1);
    }}
    println!("scope.sock 双字段准入单测 7 项全部通过");
}}
"""

tmp = tempfile.mkdtemp(prefix="b7scope_")
rs = os.path.join(tmp, "scope.rs")
bin_ = os.path.join(tmp, "scope")
open(rs, "w", encoding="utf-8").write(rust)
r = subprocess.run([RUSTC, "-O", "-o", bin_, rs], capture_output=True, text=True)
if r.returncode != 0:
    print("Rust 编译失败:\n", r.stderr[-2000:])
    sys.exit(3)
r = subprocess.run([bin_], capture_output=True, text=True)
print(r.stdout)
if r.returncode != 0:
    print(r.stderr)
    sys.exit(4)
sys.exit(0)
