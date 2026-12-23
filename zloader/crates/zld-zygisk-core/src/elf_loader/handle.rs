
// ---------------------------------------------------------------------------
// 加载句柄
// ---------------------------------------------------------------------------

pub struct CustomLibraryHandle {
    base: usize,
    total_size: usize,
    symbols: HashMap<String, usize>,
    /// 默认导出符号的版本名；None 表示无版本段/未版本化。
    symbol_versions: HashMap<String, Option<String>>,
    /// 隐藏历史版本标记；同名默认版本存在时以默认为准。
    symbol_hidden: HashMap<String, bool>,
    fini: Vec<usize>,
}

unsafe impl Send for CustomLibraryHandle {}
unsafe impl Sync for CustomLibraryHandle {}

impl CustomLibraryHandle {
    pub fn find_symbol(&self, name: &str) -> Option<*const c_void> {
        self.find_symbol_versioned(name, None)
    }

    /// 版本感知查找：None 取默认；Some 要求 `symbol_versions` 精确匹配且非隐藏。
    pub fn find_symbol_versioned(&self, name: &str, want_ver: Option<&str>) -> Option<*const c_void> {
        if self.symbol_hidden.get(name).copied().unwrap_or(false) { return None; }
        let addr = *self.symbols.get(name)?;
        match want_ver {
            None => Some(addr as *const c_void),
            Some(want) => self.symbol_versions.get(name)
                .and_then(|v| v.as_deref())
                .filter(|got| *got == want)
                .map(|_| addr as *const c_void),
        }
    }


    /// vega101 W4：卸载全对称路径——先注销 PT_GNU_EH_FRAME/私有 dladdr 快照，
    /// 清理模块私有 atexit 回调记录并执行 fini，再 mprotect(PROT_NONE) 后解除映射。
    /// 私有 ELF 从未进入系统 soinfo，严禁调用 dlclose 强制二次卸载。
    pub unsafe fn unload(self) {
        let base = self.base;
        let total = self.total_size;
        // T4 严格有序清场状态机（顺序不可交换）：
        // ① cleanup_module_atexit → ② 注销 PT_GNU_EH_FRAME / dladdr 快照
        // → ③ mprotect(PROT_NONE) → ④ munmap。
        // 模块私有 atexit 记录必须先清；先按隐藏 `__dso_handle` 显式触发私有
        // __cxa_finalize，再按地址区间兜底 drain，只作用于本模块，绝不碰宿主队列。
        if let Some(dso) = self.symbols.get("__dso_handle").copied() {
            cleanup_module_atexit(dso);
        } else {
            cleanup_module_atexit(base);
        }
        finalize_module_range(base, base.saturating_add(total));
        for &f in self.fini.iter().rev() {
            if f != 0 {
                let call: extern "C" fn() = std::mem::transmute(f);
                call();
            }
        }
        // ② 对称注销：移除 dl_iterate_phdr / PT_GNU_EH_FRAME / dladdr 快照并递增 dlpi_subs。
        let _removed = deregister_private_eh_frame(base);
        // ③ 撤销全部访问/执行权限，④ 再整段解除映射；不依赖 dlclose。
        let _ = libc::mprotect(base as *mut c_void, total, libc::PROT_NONE);
        libc::munmap(base as *mut c_void, total);
    }
}

/// 参与映射的 PT_LOAD 集合 + 对齐校验（纯函数，便于单测）。
/// 保留**全部** `p_memsz > 0` 的 PT_LOAD，包括只读的第一个段。
fn select_loads(parsed: &Parsed, ps: usize) -> Result<Vec<Segment>> {
    let loads: Vec<Segment> = parsed.segments.iter().copied().filter(|s| s.memsz > 0).collect();
    if loads.is_empty() {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    for s in &loads {
        if s.align > 1 && (s.align & (s.align - 1)) != 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        // 按页把文件内容映射到 vaddr 的前提：offset ≡ vaddr (mod page)。4K 对齐的库
        // 跑在 16K 页设备上不满足，硬映射会把代码段错位 4K/8K/12K。
        if (s.offset ^ s.vaddr) & (ps - 1) != 0 {
            return Err(ElfLoadError::MisalignedSegment.into());
        }
    }
    Ok(loads)
}

/// SLEB128 解码（DT_ANDROID_REL[A] 的 APS2 流用它编码偏移/信息/加数）。
fn decode_sleb128(data: &[u8], pos: &mut usize) -> Result<isize> {
    // 用 i128 累积再收窄，避免恶意长编码把 `1isize << shift` 移出位宽触发 panic。
    let mut value: i128 = 0;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos).ok_or(ElfLoadError::OutOfBounds)?;
        *pos += 1;
        if shift >= 128 { return Err(ElfLoadError::InvalidHeader.into()); }
        value |= ((b & 0x7f) as i128) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 128 && b & 0x40 != 0 {
                value |= -1i128 << shift;
            }
            if value < isize::MIN as i128 || value > isize::MAX as i128 {
                return Err(ElfLoadError::InvalidHeader.into());
            }
            return Ok(value as isize);
        }
        if shift >= 128 { return Err(ElfLoadError::InvalidHeader.into()); }
    }
}

const APS2_GROUPED_BY_INFO: u64 = 1 << 0;
const APS2_GROUPED_BY_OFFSET_DELTA: u64 = 1 << 1;
const APS2_GROUPED_BY_ADDEND: u64 = 1 << 2;
const APS2_GROUP_HAS_ADDEND: u64 = 1 << 3;

/// 解析标准 `APS2`（`DT_ANDROID_REL[A]`）分组流，并逐条交给 `apply`。
///
/// 格式：`APS2` → num_relocs(SLEB) → initial_offset(SLEB)，随后每组：
/// group_size(SLEB) → group_flags(SLEB) → [共享 info] → [共享 offset_delta]
/// → [共享 addend]，组内再按未分组的字段逐条读取。
fn decode_android_relocs<F>(
    data: &[u8],
    is_rela: bool,
    ptr_sz: usize,
    mut apply: F,
) -> Result<()>
where
    F: FnMut(usize, usize, u32, Option<isize>) -> Result<()>,
{
    if data.len() < 4 || &data[0..4] != b"APS2" {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let mut pos = 4usize;
    let num_relocs = decode_sleb128(data, &mut pos)?;
    if num_relocs < 0 || num_relocs as usize > 1_000_000 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let num_relocs = num_relocs as usize;
    let initial = decode_sleb128(data, &mut pos)?;
    if initial < 0 || initial as i128 > usize::MAX as i128 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let mut offset: i128 = initial as i128;
    let mut addend: i128 = 0;
    let mut done = 0usize;

    while done < num_relocs {
        if pos >= data.len() { return Err(ElfLoadError::InvalidHeader.into()); }
        let group_size = decode_sleb128(data, &mut pos)?;
        if group_size <= 0 || group_size as usize > num_relocs - done {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        let group_size = group_size as usize;
        let flags = decode_sleb128(data, &mut pos)?;
        if flags < 0 || (flags as u64) & !0xf != 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        let flags = flags as u64;
        // AOSP：DT_ANDROID_REL 明确禁止 addend 相关 flag；DT_ANDROID_RELA 允许
        // 整组省略 HAS_ADDEND（GLOB_DAT/ABS64 等零加数组），此时本组 addend=0。
        if !is_rela && flags & (APS2_GROUPED_BY_ADDEND | APS2_GROUP_HAS_ADDEND) != 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        if flags & APS2_GROUPED_BY_ADDEND != 0 && flags & APS2_GROUP_HAS_ADDEND == 0 {
            return Err(ElfLoadError::InvalidHeader.into());
        }
        let has_addend = is_rela && flags & APS2_GROUP_HAS_ADDEND != 0;
        if is_rela && !has_addend {
            // 本组没有 HAS_ADDEND：按 AOSP 语义把差分状态归零，不读字段。
            addend = 0;
        }

        let shared_info = if flags & APS2_GROUPED_BY_INFO != 0 {
            decode_sleb128(data, &mut pos)?
        } else { 0 };
        let shared_delta = if flags & APS2_GROUPED_BY_OFFSET_DELTA != 0 {
            decode_sleb128(data, &mut pos)?
        } else { 0 };
        let shared_addend = if has_addend && flags & APS2_GROUPED_BY_ADDEND != 0 {
            let delta = decode_sleb128(data, &mut pos)?;
            addend = addend.checked_add(delta as i128)
                .ok_or(ElfLoadError::RelocOutOfBounds)?;
            if addend < isize::MIN as i128 || addend > isize::MAX as i128 {
                return Err(ElfLoadError::InvalidHeader.into());
            }
            Some(addend as isize)
        } else { None };

        for _ in 0..group_size {
            let delta = if flags & APS2_GROUPED_BY_OFFSET_DELTA != 0 {
                shared_delta
            } else {
                decode_sleb128(data, &mut pos)?
            };
            offset = offset.checked_add(delta as i128)
                .ok_or(ElfLoadError::RelocOutOfBounds)?;
            if offset < 0 || offset > usize::MAX as i128 {
                return Err(ElfLoadError::RelocOutOfBounds.into());
            }
            let info = if flags & APS2_GROUPED_BY_INFO != 0 {
                shared_info
            } else {
                decode_sleb128(data, &mut pos)?
            };
            // SLEB 解出的 info 可能为负；按目标字宽截断成无符号 r_info 位型。
            let info_bits = if ptr_sz == 8 { info as u64 } else { (info as u32) as u64 };
            let sym_idx = (info_bits >> reloc::SYM_INDEX_SHIFT) as usize;
            let typ = (info_bits & reloc::TYPE_MASK) as u32;
            let addend_val = if is_rela {
                if has_addend {
                    if flags & APS2_GROUPED_BY_ADDEND != 0 {
                        shared_addend
                    } else {
                        let delta = decode_sleb128(data, &mut pos)?;
                        addend = addend.checked_add(delta as i128)
                            .ok_or(ElfLoadError::RelocOutOfBounds)?;
                        if addend < isize::MIN as i128 || addend > isize::MAX as i128 {
                            return Err(ElfLoadError::InvalidHeader.into());
                        }
                        Some(addend as isize)
                    }
                } else { Some(0) }
            } else { None };
            apply(offset as usize, sym_idx, typ, addend_val)?;
            done += 1;
        }
    }
    if done != num_relocs {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    // 允许节尾 0 对齐填充，但拒绝夹带非零数据，防止解析长度与计数不一致。
    while pos < data.len() {
        if data[pos] != 0 { return Err(ElfLoadError::InvalidHeader.into()); }
        pos += 1;
    }
    Ok(())
}

/// v0.5.5：进入 RELR 解码前先校验元数据，避免 `sz` 非指针宽度倍数时静默截断，
/// 也避免非标准 `ent` 被当成默认宽度解释。空表直接跳过。
fn validate_relr_layout(table_sz: usize, ent: usize, ptr_sz: usize) -> Result<()> {
    if table_sz == 0 { return Ok(()); }
    if (ent != 0 && ent != ptr_sz) || table_sz % ptr_sz != 0 {
        return Err(ElfLoadError::RelocOutOfBounds.into());
    }
    Ok(())
}

/// 执行一张 RELR 表。RELR 与 Android RELR 共用此实现；所有 entry/cursor 偏移都做
/// checked 校验，任何越界都返回 RelocOutOfBounds，交给 Guard munmap。
fn apply_relr_table<F>(
    bias: usize, table_vaddr: usize, table_sz: usize, ent: usize,
    ptr_sz: usize, in_range: F,
) -> Result<()>
where
    F: Fn(usize, usize) -> bool,
{
    let ent = if ent == 0 { ptr_sz } else { ent };
    if ent != ptr_sz { return Err(ElfLoadError::InvalidHeader.into()); }
    let table = bias.checked_add(table_vaddr).ok_or(ElfLoadError::RelocOutOfBounds)?;
    if !in_range(table, table_sz) {
        return Err(ElfLoadError::RelocOutOfBounds.into());
    }
    let n = table_sz / ent;
    let mut cursor: usize = 0;
    for i in 0..n {
        let entry_addr = table.checked_add(i.checked_mul(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?)
            .ok_or(ElfLoadError::RelocOutOfBounds)?;
        let entry = unsafe { *(entry_addr as *const usize) };
        if entry & 1 == 0 {
            cursor = entry;
            let target = bias.checked_add(cursor).ok_or(ElfLoadError::RelocOutOfBounds)?;
            if !in_range(target, ptr_sz) {
                return Err(ElfLoadError::RelocOutOfBounds.into());
            }
            let p = target as *mut usize;
            unsafe { *p = (*p).wrapping_add(bias); }
            cursor = cursor.checked_add(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?;
        } else {
            let mut bits = entry >> 1;
            let mut j = 0usize;
            while bits != 0 {
                if bits & 1 != 0 {
                    let off = cursor.checked_add(
                        j.checked_mul(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?
                    ).ok_or(ElfLoadError::RelocOutOfBounds)?;
                    let target = bias.checked_add(off).ok_or(ElfLoadError::RelocOutOfBounds)?;
                    if !in_range(target, ptr_sz) {
                        return Err(ElfLoadError::RelocOutOfBounds.into());
                    }
                    let p = target as *mut usize;
                    unsafe { *p = (*p).wrapping_add(bias); }
                }
                bits >>= 1;
                j += 1;
            }
            cursor = cursor.checked_add(
                (ptr_sz * 8 - 1).checked_mul(ptr_sz).ok_or(ElfLoadError::RelocOutOfBounds)?
            ).ok_or(ElfLoadError::RelocOutOfBounds)?;
        }
    }
    Ok(())
}

/// 只有“纯可执行、非可写、无文件尾部空洞、且不与其他 PT_LOAD 共享页”的
/// 独立 PF_X 段才允许用文件背书映射；其余段继续走匿名整块预留。
fn can_file_back_exec_segment(seg: &Segment, loads: &[Segment], ps: usize) -> bool {
    if seg.flags & PF_X == 0 || seg.flags & PF_W != 0 {
        return false;
    }
    if seg.memsz == 0 || seg.memsz > seg.filesz {
        return false;
    }
    let start = align_down(seg.vaddr, ps);
    let end = match seg.vaddr.checked_add(seg.memsz.max(seg.filesz)) {
        Some(v) => align_up(v, ps),
        None => return false,
    };
    if start >= end {
        return false;
    }
    let self_ptr = seg as *const Segment;
    for other in loads {
        if other as *const Segment == self_ptr {
            continue;
        }
        if other.memsz == 0 && other.filesz == 0 {
            continue;
        }
        let other_start = align_down(other.vaddr, ps);
        let other_end = match other.vaddr.checked_add(other.memsz.max(other.filesz)) {
            Some(v) => align_up(v, ps),
            None => return false,
        };
        if start < other_end && other_start < end {
            return false;
        }
    }
    true
}

/// 创建空名密封 memfd，写入完整 ELF bytes，并截到整页。
/// `MFD_CLOEXEC` 保证 exec 子进程不会继承；密封失败只在老内核上降级。
fn create_sealed_exec_memfd(bytes: &[u8], ps: usize) -> Result<OwnedFd> {
    if bytes.is_empty() || ps == 0 {
        return Err(ElfLoadError::InvalidHeader.into());
    }
    let raw = unsafe {
        libc::syscall(libc::SYS_memfd_create, ::common::memfd::MEMFD_NAME_C.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    } as libc::c_int;
    if raw < 0 {
        return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut written = 0usize;
    while written < bytes.len() {
        let n = unsafe {
            libc::write(fd.as_raw_fd(), bytes[written..].as_ptr() as *const c_void,
                bytes.len() - written)
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) { continue; }
            return Err(ElfLoadError::MapFailed(err.raw_os_error().unwrap_or(0)).into());
        }
        if n == 0 { return Err(ElfLoadError::MapFailed(libc::EIO).into()); }
        written += n as usize;
    }
    let page_len = align_up(bytes.len(), ps);
    if unsafe { libc::ftruncate(fd.as_raw_fd(), page_len as libc::off_t) } != 0 {
        return Err(ElfLoadError::MapFailed(std::io::Error::last_os_error().raw_os_error().unwrap_or(0)).into());
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK;
    let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    if rc != 0 {
        // 老内核可能不支持 F_ADD_SEALS（EINVAL/ENOSYS）时降级；其他错误
        // （尤其 GKI 5.10–6.x 上的 EPERM/EBUSY）必须拒绝，不能把未密封的
        // memfd 当成合格的代码背书继续映射。
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINVAL) || err.raw_os_error() == Some(libc::ENOSYS) {
            eprintln!("[elf-loader] F_ADD_SEALS unsupported, fallback without seal: {err}");
        } else {
            return Err(ElfLoadError::MapFailed(err.raw_os_error().unwrap_or(0)).into());
        }
    }
    Ok(fd)
}
