
// ---------------------------------------------------------------------------
// 单测：只测纯解析与哈希，不碰 mmap
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    include!("tests/part_a.rs");
    include!("tests/part_b.rs");
    include!("tests/part_c.rs");
    include!("tests/part_d.rs");
}
