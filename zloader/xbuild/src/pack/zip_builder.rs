//! 成品包读写：固定 2026-12-04 0:00:00 时间戳、UNIX 属主、DEFLATE 9。

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read, Write};

use zip::write::FileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

#[derive(Default)]
pub struct ZipContents {
    pub entries: BTreeMap<String, Vec<u8>>,
    pub attrs: BTreeMap<String, u32>,
}

pub fn read_zip(path: &str) -> Result<ZipContents, String> {
    let f = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut ar = ZipArchive::new(BufReader::new(f)).map_err(|e| format!("zip open {path}: {e}"))?;
    let mut out = ZipContents::default();
    for i in 0..ar.len() {
        let mut zf = ar.by_index(i).map_err(|e| format!("zip entry {i}: {e}"))?;
        if zf.name().ends_with('/') {
            continue;
        }
        let name = zf.name().to_string();
        let attr = zf.unix_mode().map(|m| (0o100000u32 | (m & 0o777)) << 16).unwrap_or(0);
        let mut buf = Vec::with_capacity(zf.size() as usize);
        zf.read_to_end(&mut buf).map_err(|e| format!("zip read {name}: {e}"))?;
        out.attrs.insert(name.clone(), attr);
        out.entries.insert(name, buf);
    }
    Ok(out)
}

pub fn fixed_time() -> DateTime {
    DateTime::from_date_and_time(2026, 12, 4, 0, 0, 0).expect("fixed zip timestamp")
}

/// 并行 deflate 压缩单条目（原始 deflate 流，ZIP 格式要求 level 9）。
fn deflate_entry(data: &[u8], level: u32) -> Result<(Vec<u8>, u32), String> {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    let crc = crc32fast::hash(data);
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::new(level));
    enc.write_all(data).map_err(|e| format!("deflate: {e}"))?;
    let out = enc.finish().map_err(|e| format!("deflate finish: {e}"))?;
    Ok((out, crc))
}

fn put16(v: &mut Vec<u8>, x: u16) { v.extend_from_slice(&x.to_le_bytes()); }
fn put32(v: &mut Vec<u8>, x: u32) { v.extend_from_slice(&x.to_le_bytes()); }

/// 写出成品包（条目按名排序；`is_exec` 决定 0755 / 0644）。
/// 4 线程并行压缩，输出为确定性标准 ZIP（固定时间戳、UNIX 权限、无 extra/comment）。
pub fn write_zip(
    out_path: &str,
    entries: &BTreeMap<String, Vec<u8>>,
    is_exec: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    write_zip_with_level(out_path, entries, is_exec, 9)
}

/// 源码包用低压缩档（大文件多、吞吐优先），输出格式同样为标准确定性 ZIP。
pub fn write_zip_with_level(
    out_path: &str,
    entries: &BTreeMap<String, Vec<u8>>,
    is_exec: &dyn Fn(&str) -> bool,
    level: u32,
) -> Result<(), String> {
    if let Some(dir) = std::path::Path::new(out_path).parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        }
    }
    let items: Vec<(&String, &Vec<u8>, u32)> = entries
        .iter()
        .map(|(n, d)| (n, d, if is_exec(n) { 0o100755 } else { 0o100644 }))
        .collect();
    // 并行压缩：大文件优先分配到最忙的槽位，按索引稳定回填。
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(items[i].1.len()));
    let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).clamp(1, 4);
    let mut packed: Vec<Option<(Vec<u8>, u32)>> = vec![None; items.len()];
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<Result<(usize, Vec<u8>, u32), String>> = std::thread::scope(|sc| {
        let mut hs = Vec::new();
        for _ in 0..workers.min(items.len().max(1)) {
            hs.push(sc.spawn(|| -> Result<Vec<(usize, Vec<u8>, u32)>, String> {
                let mut local = Vec::new();
                loop {
                    let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k >= order.len() { break; }
                    let idx = order[k];
                    let (c, crc) = deflate_entry(items[idx].1, level)?;
                    local.push((idx, c, crc));
                }
                Ok(local)
            }));
        }
        let mut all: Vec<Result<(usize, Vec<u8>, u32), String>> = Vec::new();
        for h in hs {
            match h.join() {
                Ok(Ok(v)) => all.extend(v.into_iter().map(Ok)),
                Ok(Err(e)) => all.push(Err(e)),
                Err(_) => all.push(Err("zip worker panic".to_string())),
            }
        }
        all
    });
    for r in results {
        match r {
            Ok((idx, c, crc)) => packed[idx] = Some((c, crc)),
            Err(e) => return Err(e),
        }
    }

    let f = File::create(out_path).map_err(|e| format!("create {out_path}: {e}"))?;
    let mut w = std::io::BufWriter::new(f);
    let mut central: Vec<u8> = Vec::new();
    let mut offset: u32 = 0;
    let dos_time: u16 = 0;
    let dos_date: u16 = ((2026u16 - 1980) << 9) | (12 << 5) | 4;
    for (i, (name, data, mode)) in items.iter().enumerate() {
        let (comp, crc) = packed[i].take().unwrap_or_default();
        let name_b = name.as_bytes();
        let local_off = offset;
        // Local file header
        let mut lh = Vec::with_capacity(30 + name_b.len());
        put32(&mut lh, 0x0403_4b50);
        put16(&mut lh, 20); // version needed
        put16(&mut lh, 0); // flags
        put16(&mut lh, 8); // deflate
        put16(&mut lh, dos_time);
        put16(&mut lh, dos_date);
        put32(&mut lh, crc);
        put32(&mut lh, comp.len() as u32);
        put32(&mut lh, data.len() as u32);
        put16(&mut lh, name_b.len() as u16);
        put16(&mut lh, 0);
        lh.extend_from_slice(name_b);
        w.write_all(&lh).map_err(|e| format!("zip write {name}: {e}"))?;
        w.write_all(&comp).map_err(|e| format!("zip write {name}: {e}"))?;
        offset = offset.wrapping_add(lh.len() as u32).wrapping_add(comp.len() as u32);
        // Central directory record
        put32(&mut central, 0x0201_4b50);
        put16(&mut central, (3 << 8) | 20); // made by: UNIX, v2.0
        put16(&mut central, 20);
        put16(&mut central, 0);
        put16(&mut central, 8);
        put16(&mut central, dos_time);
        put16(&mut central, dos_date);
        put32(&mut central, crc);
        put32(&mut central, comp.len() as u32);
        put32(&mut central, data.len() as u32);
        put16(&mut central, name_b.len() as u16);
        put16(&mut central, 0); // extra
        put16(&mut central, 0); // comment
        put16(&mut central, 0); // disk
        put16(&mut central, 0); // internal attrs
        put32(&mut central, (*mode & 0xFFFF) << 16);
        put32(&mut central, local_off);
        central.extend_from_slice(name_b);
    }
    let cd_off = offset;
    w.write_all(&central).map_err(|e| format!("zip central: {e}"))?;
    // End of central directory
    let mut eocd = Vec::with_capacity(22);
    put32(&mut eocd, 0x0605_4b50);
    put16(&mut eocd, 0);
    put16(&mut eocd, 0);
    put16(&mut eocd, items.len() as u16);
    put16(&mut eocd, items.len() as u16);
    put32(&mut eocd, central.len() as u32);
    put32(&mut eocd, cd_off);
    put16(&mut eocd, 0);
    w.write_all(&eocd).map_err(|e| format!("zip eocd: {e}"))?;
    w.flush().map_err(|e| format!("zip flush: {e}"))?;
    Ok(())
}
