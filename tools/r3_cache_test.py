#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""r3_cache_test.py — 主机侧真跑 elf_loader.rs 的 exec_cache_ranges 纯函数。

Windows 主机编不过整个 lsposed-loader crate（依赖 Android libc 与 sqlite3 C 源），
故沿用 beta9 elf_test_b9.py 的办法：按大括号配平原样抽出真实函数体，拼成
独立 Rust 程序编译执行。断言 16 KB 对齐 .so 在 4 KB 页设备上的 PROT_NONE
空洞不会被指令缓存刷新区间覆盖。
"""
import re
import subprocess
import os

SRC = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9-r3/zloader/api/lsposed-loader/src/elf_loader.rs"
TMP = r"D:/workbuddy-all/build"
TC = r"D:/workbuddy-all/toolchain/.rustup/toolchains/nightly-2024-09-01-x86_64-pc-windows-gnu"
RUSTC = TC + "/bin/rustc.exe"
LLD = TC + "/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"


def extract_item(text, decl):
    i = text.index(decl)
    depth, j, started = 0, i, False
    while j < len(text):
        c = text[j]
        if c == "{":
            depth += 1; started = True
        elif c == "}":
            depth -= 1
            if started and depth == 0:
                end = j + 1
                if text[end:end+1] == ";":
                    end += 1
                return text[i:end]
        j += 1
    raise ValueError(decl)


src = open(SRC, encoding="utf-8").read()
items = []
head = src[src.index("const ET_DYN"):src.index("// 重定位类型")]
for line in head.splitlines():
    if re.match(r"^const [A-Z0-9_]+:", line.strip()):
        items.append(line.strip())
items.append(extract_item(src, "#[derive(Debug, Clone, Copy, Default)]\nstruct Segment"))
for decl in ("fn align_down(", "fn align_up(", "fn exec_cache_ranges("):
    items.append(extract_item(src, decl))

BODY = r'''
fn main() {
    let ps = 4096usize;
    let bias = 0x7000_0000usize;
    let loads = vec![
        Segment { offset: 0, vaddr: 0, filesz: 0x127270, memsz: 0x127270, flags: PF_X, align: 0x4000 },
        Segment { offset: 0x12b270, vaddr: 0x12b270, filesz: 0x7d90, memsz: 0x7d90, flags: PF_W, align: 0x4000 },
    ];
    let ranges = exec_cache_ranges(&loads, bias, ps);
    assert_eq!(ranges.len(), 1, "only PF_X segment needs icache flush");
    let (start, end) = ranges[0];
    assert_eq!(start, bias);
    assert_eq!(end, bias + 0x128000, "page-aligned end must be 0x128000");
    let gap_start = bias + 0x128000;
    let gap_end = bias + 0x12b000;
    for (cs, ce) in &ranges {
        assert!(*ce <= gap_start || *cs >= gap_end, "range {}..{} hits PROT_NONE gap", cs - bias, ce - bias);
    }
    // 空区间守卫：全 RW 段时无刷新区间
    let rw_only = vec![loads[1]];
    assert!(exec_cache_ranges(&rw_only, bias, ps).is_empty());
    println!("OK  exec_cache_ranges: 1 PF_X range, gap 0x128000..0x12b000 untouched");
    println!("OK  empty ranges for RW-only segment");
}
'''

os.makedirs(TMP, exist_ok=True)
rs = TMP + "/r3_cache_test.rs"
exe = TMP + "/r3_cache_test.exe"
open(rs, "w", encoding="utf-8").write("\n".join(items) + "\n" + BODY)
r = subprocess.run([RUSTC, "--edition=2021", "-C", "linker=" + LLD,
                    "-Zunstable-options", "-Clink-self-contained=+linker",
                    rs, "-o", exe], capture_output=True, text=True)
if r.returncode != 0:
    print(r.stdout, r.stderr)
    raise SystemExit(1)
r = subprocess.run([exe], capture_output=True, text=True)
print(r.stdout, r.stderr)
if r.returncode != 0:
    raise SystemExit(1)

# 静态断言：只扫生产代码（剥掉 #[cfg(test)] 之后的测试模块，避免注释里的旧写法自命中）
prod = src[:src.index("#[cfg(test)]")] if "#[cfg(test)]" in src else src
assert "clear_cache(base, base + total)" not in prod, "bulk clear_cache still present"
assert "dline.min(iline)" in prod, "min line size missing"
assert "if start >= end { return; }" in prod, "empty range guard missing"
print("OK  static: no bulk clear_cache / dline.min(iline) / empty-range guard")
print("合计 3 项通过 / 0 失败")
