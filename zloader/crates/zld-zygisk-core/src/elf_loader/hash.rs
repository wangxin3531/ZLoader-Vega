
unsafe fn gnu_symbol_count(base: usize) -> Result<usize> {
    // 扫 buckets + chains 估算 dynsym 数量：nbuckets 后是 bloom，再是 buckets，
    // 最后一个 bucket 的 chain 走到终止位即最后一个符号。
    let p = std::slice::from_raw_parts(base as *const u8, 16);
    let nbuckets = rd32(p, 0)? as usize;
    let symoffset = rd32(p, 4)? as usize;
    let bloom_size = rd32(p, 8)? as usize;
    let word = if cfg!(target_pointer_width = "64") { 8 } else { 4 };
    let buckets = (base + 16 + bloom_size * word) as *const u32;
    // 空 bucket 时不能把 symoffset 当链起点：GNU hash 的 chain 下标是
    // `sym_index - symoffset`，若没有任何 bucket 指向 >= symoffset，那里根本没有
    // 属于 hash 的 chain，读 chains.add(0) 会越界到 bloom/bucket 后面。
    let mut last = 0usize;
    for i in 0..nbuckets {
        let b = *buckets.add(i) as usize;
        if b > last { last = b; }
    }
    if last < symoffset || last == 0 {
        return Ok(symoffset);
    }
    let chains = (base + 16 + bloom_size * word + nbuckets * 4) as *const u32;
    let mut i = last;
    let mut guard = 0;
    loop {
        let c = *chains.add(i - symoffset);
        i += 1;
        guard += 1;
        if c & 1 != 0 || guard > 200_000 { break; }
    }
    Ok(i)
}
