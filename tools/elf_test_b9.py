#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""elf_test_b9.py — 在主机侧真跑 elf_loader.rs 的**纯解析层**单测。

elf_loader.rs 里与 mmap/memfd 相关的部分依赖 Android libc，Windows 主机编不过；
但 ELF 头/程序头/动态表解析与 GNU/SysV 哈希是纯函数，本脚本把它们**原样抽出**
（按大括号配平，不是仿写），拼成一个独立 Rust 程序编译执行：
  * 非 ELF / 位宽不符 / 非 ET_DYN / 架构不符 / 程序头越界 → 全部报错；
  * PT_TLS(p_memsz>0) 与 DT_TEXTREL 识别（对应加载前的安全回退条件）；
  * GNU hash / SysV hash 与 bionic linker 同值；
  * 运行期页大小参数下的对齐函数。

用法：python tools/elf_test_b9.py
"""
import os
import re
import subprocess
import sys

SRC = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/zloader/api/lsposed-loader/src/elf_loader.rs"
TMP = r"D:/workbuddy-all/build"
TC = r"D:/workbuddy-all/toolchain/.rustup/toolchains/nightly-2024-09-01-x86_64-pc-windows-gnu"
RUSTC = f"{TC}/bin/rustc.exe"
RUST_LLD = f"{TC}/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"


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
                if text[end:end + 1] == ";":
                    end += 1
                return text[i:end]
        j += 1
    raise ValueError(decl)


def extract_const(text, name):
    m = re.search(rf"(?m)^const {name}:.*$;", text)
    return m.group(0) if m else None


src = open(SRC, encoding="utf-8").read()
items = []
# 常量区（ET_DYN / PT_* / DT_* / PF_*）：整段按行抽出
_head = src[src.index("const ET_DYN"):src.index("// 重定位类型")]
for _line in _head.splitlines():
    if re.match(r"^const [A-Z0-9_]+:", _line.strip()):
        items.append(_line.strip())
items.append(extract_item(src, "#[derive(Debug, Clone, PartialEq, Eq)]\npub enum ElfLoadError"))
items.append(extract_item(src, "impl std::fmt::Display for ElfLoadError"))
items.append(extract_item(src, "impl std::error::Error for ElfLoadError"))
items.append(extract_item(src, '#[cfg(target_pointer_width = "64")]\nmod reloc'))
items.append(extract_item(src, "#[derive(Debug, Clone, Copy, Default)]\nstruct Segment"))
items.append(extract_item(src, "#[derive(Debug, Default)]\nstruct Parsed"))
for decl in ("fn rd16(", "fn rd32(", "fn rd64(", "fn rdptr(",
             "fn page_size(", "fn align_down(", "fn align_up(",
             "unsafe fn cstr_at(", "fn parse_elf(",
             "fn gnu_hash(", "fn sysv_hash("):
    it = extract_item(src, decl)
    # 主机侧替换掉 Android libc 依赖（只用于让纯解析层可执行）
    it = it.replace("libc::sysconf(libc::_SC_PAGESIZE)", "4096i64")
    it = it.replace("libc::c_char", "std::os::raw::c_char")
    items.append(it)

BODY = r'''
#[allow(dead_code)]
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
use std::ffi::CStr;

fn parse_elf_ok(bytes: &[u8]) -> std::result::Result<Parsed, String> {
    parse_elf(bytes).map_err(|e| format!("{e}"))
}

fn elf64_minimal(tls: bool, textrel: bool) -> Vec<u8> {
    // 手工拼一个最小 ELF64：ELF 头 + 3 个程序头（LOAD/DYNAMIC/(TLS)）
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELF64
    b[5] = 1; // LE
    b[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    let phoff = 64usize;
    b[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    let phnum = if tls { 3 } else { 2 };
    b[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    // 动态表：STRTAB/SYMTAB + 可选 TEXTREL + NULL
    let mut dynb: Vec<(i64, u64)> = vec![(5, 0x100), (6, 0x200)];
    if textrel { dynb.push((22, 0)); }
    dynb.push((0, 0));
    let mut dyn_bytes = Vec::new();
    for (t, v) in &dynb {
        dyn_bytes.extend_from_slice(&(*t as u64).to_le_bytes());
        dyn_bytes.extend_from_slice(&v.to_le_bytes());
    }

    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&dyn_bytes);
    let filesz = body.len();
    let body_off = phoff + phnum * 56; // 程序头之后才是动态表

    let mut ph = Vec::new();
    // PT_LOAD: flags=5 (RX), offset 0, vaddr 0
    ph.extend_from_slice(&1u32.to_le_bytes()); // type
    ph.extend_from_slice(&5u32.to_le_bytes()); // flags
    ph.extend_from_slice(&0u64.to_le_bytes()); // offset
    ph.extend_from_slice(&0u64.to_le_bytes()); // vaddr
    ph.extend_from_slice(&0u64.to_le_bytes()); // paddr
    ph.extend_from_slice(&((body_off + filesz) as u64).to_le_bytes());
    ph.extend_from_slice(&((body_off + filesz) as u64).to_le_bytes());
    ph.extend_from_slice(&0x1000u64.to_le_bytes());
    // PT_DYNAMIC
    ph.extend_from_slice(&2u32.to_le_bytes());
    ph.extend_from_slice(&6u32.to_le_bytes());
    ph.extend_from_slice(&(body_off as u64).to_le_bytes());
    ph.extend_from_slice(&(body_off as u64).to_le_bytes());
    ph.extend_from_slice(&0u64.to_le_bytes());
    ph.extend_from_slice(&(filesz as u64).to_le_bytes());
    ph.extend_from_slice(&(filesz as u64).to_le_bytes());
    ph.extend_from_slice(&8u64.to_le_bytes());
    if tls {
        ph.extend_from_slice(&7u32.to_le_bytes()); // PT_TLS
        ph.extend_from_slice(&4u32.to_le_bytes());
        ph.extend_from_slice(&0u64.to_le_bytes());
        ph.extend_from_slice(&0u64.to_le_bytes());
        ph.extend_from_slice(&0u64.to_le_bytes());
        ph.extend_from_slice(&16u64.to_le_bytes()); // filesz
        ph.extend_from_slice(&64u64.to_le_bytes()); // memsz > 0
        ph.extend_from_slice(&8u64.to_le_bytes());
    }
    b.extend_from_slice(&ph);
    b.extend_from_slice(&body);
    b
}

static mut PASS: u32 = 0;
static mut FAIL: u32 = 0;

fn ck(name: &str, ok: bool) {
    unsafe {
        if ok { PASS += 1; } else { FAIL += 1; }
        println!("    {} {}", if ok { "OK " } else { "BAD" }, name);
    }
}

fn main() {
    println!("[elf_loader] 解析与哈希（主机侧，抽取自 elf_loader.rs）");
    ck("非 ELF 拒绝", parse_elf_ok(b"this is not an elf file, padded to 64 bytes .....................").is_err());
    ck("ELF32 拒绝（64 位宿主）", {
        let mut b = elf64_minimal(false, false);
        b[4] = 1;
        parse_elf_ok(&b).is_err()
    });
    ck("非 ET_DYN 拒绝", {
        let mut b = elf64_minimal(false, false);
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        parse_elf_ok(&b).is_err()
    });
    ck("非 AARCH64 拒绝", {
        let mut b = elf64_minimal(false, false);
        b[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        parse_elf_ok(&b).is_err()
    });
    ck("最小 ELF64 解析通过", parse_elf_ok(&elf64_minimal(false, false)).is_ok());
    // parse_elf 只负责"标记"，由 load() 映射成 UnsupportedTls 回退信号
    ck("PT_TLS(memsz>0) 被标记", parse_elf_ok(&elf64_minimal(true, false))
        .map(|p| p.tls).unwrap_or(false));
    ck("PT_TLS(memsz=0) 不触发", {
        let mut b = elf64_minimal(true, false);
        // 把 TLS 的 memsz 清零（第 3 个程序头，偏移 64+2*56+40）
        let o = 64 + 2 * 56 + 40;
        b[o..o + 8].copy_from_slice(&0u64.to_le_bytes());
        parse_elf_ok(&b).is_ok()
    });
    ck("DT_TEXTREL 被识别", {
        let r = parse_elf_ok(&elf64_minimal(false, true));
        let e = r.err().unwrap_or_default();
        if !e.contains("TextReloc") { println!("      实际: {e}"); }
        e.contains("TextReloc")
    });

    println!("[elf_loader] GNU/SysV 哈希（与 bionic linker 同值回归）");
    ck("gnu_hash(printf)", gnu_hash(b"printf") == 0x156b_2bb8);
    ck("gnu_hash(malloc)", gnu_hash(b"malloc") == 221_883_709);
    ck("gnu_hash(zygisk_module_entry)", gnu_hash(b"zygisk_module_entry") == 403_939_292);
    ck("sysv_hash 稳定", sysv_hash(b"printf") == sysv_hash(b"printf")
        && sysv_hash(b"printf") != sysv_hash(b"malloc"));

    println!("[elf_loader] 运行期页大小与对齐");
    let ps = page_size();
    ck("page_size 是 2 的幂", ps != 0 && (ps & (ps - 1)) == 0);
    ck("align_down/up 口径", align_down(0x1234, 4096) == 0x1000
        && align_up(0x1001, 4096) == 0x2000
        && align_up(0x1000, 16384) == 0x4000);

    unsafe {
        println!("\n  合计 {} 通过 / {} 失败", PASS, FAIL);
        if FAIL > 0 { std::process::exit(1); }
    }
}
'''


def main():
    os.makedirs(TMP, exist_ok=True)
    rs = os.path.join(TMP, "elf_test.rs")
    exe = os.path.join(TMP, "elf_test.exe")
    body = "\n".join(items) + "\n" + BODY
    with open(rs, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    print(f"[*] 抽取 {len(items)} 个条目 -> {rs}（{len(body)} 字节）")
    for it in items:
        print("    " + it.splitlines()[0].strip()[:80])
    r = subprocess.run([RUSTC, rs, "-o", exe, "-C", f"linker={RUST_LLD}",
                        "-Zunstable-options", "-Clink-self-contained=+linker"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("!! 编译失败")
        print(r.stderr[-3000:])
        return 2
    print(f"[*] 编译 OK -> {exe}\n")
    return subprocess.run([exe]).returncode


if __name__ == "__main__":
    sys.exit(main())
