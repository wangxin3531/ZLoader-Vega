// v0.6.2 F6：ELF 隐蔽与符号辅助。
//
// - `cleanup_module_atexit`：显式按模块 `__dso_handle` 调用私有 `__cxa_finalize`，
//   不触碰宿主 bionic 全局 exit-handler 表。
// - `extract_gnu_debugdata_section`：最小 ELF64 解析，提取 `.gnu_debugdata` 原始字节，
//   供符号回退逻辑自行解压（XZ 或 legacy LZMA-alone）。

/// 显式清理指定 dso 的私有 atexit 回调。`dso_handle == 0` 时拒绝执行，
/// 避免误把其它模块队列项一并清空。
///
/// # Safety
/// 调用者必须保证模块仍处于映射状态，且 dso_handle 来自本模块。
pub unsafe fn cleanup_module_atexit(dso_handle: usize) {
    if dso_handle != 0 {
        private_cxa_finalize(dso_handle);
    }
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// 从 ELF64 little-endian 字节中提取 `.gnu_debugdata` 的原始内容（未解压）。
/// 输入不是合法 ELF64 / 缺段 / 越界时返回 None，绝不 panic。
pub fn extract_gnu_debugdata_section(elf_bytes: &[u8]) -> Option<Vec<u8>> {
    if elf_bytes.len() < 64 || &elf_bytes[0..4] != b"\x7fELF" {
        return None;
    }
    if elf_bytes[4] != 2 || elf_bytes[5] != 1 {
        return None;
    }
    let shoff = rd_u64(elf_bytes, 0x28)? as usize;
    let shentsize = rd_u16(elf_bytes, 0x3a)? as usize;
    let shnum = rd_u16(elf_bytes, 0x3c)? as usize;
    let shstrndx = rd_u16(elf_bytes, 0x3e)? as usize;
    if shentsize < 64 || shnum == 0 || shstrndx >= shnum {
        return None;
    }
    let sh_end = shoff.checked_add(shnum.checked_mul(shentsize)?)?;
    if sh_end > elf_bytes.len() {
        return None;
    }
    let sec = |idx: usize| -> Option<&[u8]> {
        let off = shoff.checked_add(idx.checked_mul(shentsize)?)?;
        elf_bytes.get(off..off + shentsize)
    };
    let str_hdr = sec(shstrndx)?;
    let str_off = rd_u64(str_hdr, 24)? as usize;
    let str_size = rd_u64(str_hdr, 32)? as usize;
    let str_end = str_off.checked_add(str_size)?;
    let strtab = elf_bytes.get(str_off..str_end)?;
    for idx in 0..shnum {
        let hdr = sec(idx)?;
        let name_off = rd_u32(hdr, 0)? as usize;
        if name_off >= strtab.len() {
            continue;
        }
        let tail = &strtab[name_off..];
        let name_end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
        if &tail[..name_end] != b".gnu_debugdata" {
            continue;
        }
        let off = rd_u64(hdr, 24)? as usize;
        let size = rd_u64(hdr, 32)? as usize;
        let end = off.checked_add(size)?;
        return elf_bytes.get(off..end).map(|s| s.to_vec());
    }
    None
}

/// 将 `.gnu_debugdata` 解压为内嵌 ELF 字节：优先 XZ，回退 legacy LZMA-alone。
/// 带输出上限保护，防止压缩炸弹。
pub fn decompress_gnu_debugdata(raw: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err("empty .gnu_debugdata".into());
    }
    struct Capped { buf: Vec<u8>, cap: usize }
    impl std::io::Write for Capped {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if self.buf.len().saturating_add(data.len()) > self.cap {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "debugdata output cap exceeded"));
            }
            self.buf.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut out = Capped { buf: Vec::new(), cap: limit };
    const XZ_MAGIC: &[u8] = &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
    if raw.starts_with(XZ_MAGIC) {
        let mut cur = std::io::Cursor::new(raw);
        lzma_rs::xz_decompress(&mut cur, &mut out).map_err(|e| format!("xz: {e:?}"))?;
    } else {
        if raw.len() < 13 {
            return Err("lzma: header too short".into());
        }
        let mut cur = std::io::BufReader::new(std::io::Cursor::new(raw));
        let opts = lzma_rs::decompress::Options { memlimit: Some(limit), ..Default::default() };
        lzma_rs::lzma_decompress_with_options(&mut cur, &mut out, &opts)
            .map_err(|e| format!("lzma: {e:?}"))?;
    }
    if out.buf.len() > limit {
        return Err(format!("debugdata output {} > cap {limit}", out.buf.len()));
    }
    Ok(out.buf)
}

#[cfg(test)]
mod elf_ext_tests {
    use super::*;

    fn build_elf_with_section(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut shstr = vec![0u8];
        let name_off = shstr.len() as u32;
        shstr.extend_from_slice(name.as_bytes());
        shstr.push(0);
        let str_name_off = shstr.len() as u32;
        shstr.extend_from_slice(b".shstrtab");
        shstr.push(0);
        let shoff = 64usize;
        let shentsize = 64usize;
        let shnum = 3usize;
        let payload_off = shoff + shentsize * shnum;
        let str_off = payload_off + payload.len();
        let mut buf = vec![0u8; str_off + shstr.len()];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; buf[5] = 1;
        buf[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        buf[0x3a..0x3c].copy_from_slice(&(shentsize as u16).to_le_bytes());
        buf[0x3c..0x3e].copy_from_slice(&(shnum as u16).to_le_bytes());
        buf[0x3e..0x40].copy_from_slice(&2u16.to_le_bytes());
        // section 1: .gnu_debugdata
        let s1 = shoff + shentsize;
        buf[s1..s1+4].copy_from_slice(&name_off.to_le_bytes());
        buf[s1+4..s1+8].copy_from_slice(&1u32.to_le_bytes());
        buf[s1+24..s1+32].copy_from_slice(&(payload_off as u64).to_le_bytes());
        buf[s1+32..s1+40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        // section 2: .shstrtab
        let s2 = shoff + shentsize * 2;
        buf[s2..s2+4].copy_from_slice(&str_name_off.to_le_bytes());
        buf[s2+4..s2+8].copy_from_slice(&3u32.to_le_bytes());
        buf[s2+24..s2+32].copy_from_slice(&(str_off as u64).to_le_bytes());
        buf[s2+32..s2+40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());
        buf[payload_off..payload_off+payload.len()].copy_from_slice(payload);
        buf[str_off..str_off+shstr.len()].copy_from_slice(&shstr);
        buf
    }

    #[test]
    fn extracts_gnu_debugdata_and_rejects_garbage() {
        let elf = build_elf_with_section(".gnu_debugdata", b"mini-debug");
        assert_eq!(extract_gnu_debugdata_section(&elf).unwrap(), b"mini-debug");
        assert!(extract_gnu_debugdata_section(b"not elf").is_none());
        let empty = build_elf_with_section(".other", b"zzz");
        assert!(extract_gnu_debugdata_section(&empty).is_none());
    }

    #[test]
    fn decompress_rejects_bad_payload_and_cleanup_zero_is_noop() {
        assert!(decompress_gnu_debugdata(b"", 1024).is_err());
        assert!(decompress_gnu_debugdata(b"short", 1024).is_err());
        let before = CXA_QUEUE.lock().unwrap_or_else(|e| e.into_inner()).len();
        unsafe { cleanup_module_atexit(0); }
        let after = CXA_QUEUE.lock().unwrap_or_else(|e| e.into_inner()).len();
        assert_eq!(after, before, "dso_handle=0 must not drain shared queue");
    }
}
