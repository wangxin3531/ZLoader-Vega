//! `XIPC` —— XLoader (M4) × ZLoader-Vega (ZLD-100) 匿名控制通道帧协议 v0.2。
//!
//! 本模块只做**纯字节编解码 + 常量**，不依赖 `aya` / eBPF / `tokio` / 任何文件系统，
//! 也不持有 socket。XLoader M4-A 直接以 path/git 依赖引入 `zld-zygisk-core` 复用，
//! 两侧的 magic / 版本 / opcode / 错误码不允许各自复制一份。
//!
//! 帧格式（全部小端）：
//!
//! ```text
//! +0x00 u32 magic      = 0x5849_5043 ("XIPC")
//! +0x04 u16 version    = 1
//! +0x06 u16 opcode
//! +0x08 i32 status     （请求恒 0；响应为 0 或负 errno）
//! +0x0c u32 payload_len
//! 之后紧跟 payload_len 字节 payload；伴随 fd 走 SCM_RIGHTS，不占 payload。
//! ```

/// `"XIPC"` 的 ASCII 值，用于快速识别非本协议的字节流。
pub const XIPC_MAGIC: u32 = 0x5849_5043;
/// v0.2 定稿版本号。版本不匹配一律拒绝，不做"尽力解析"。
pub const XIPC_VERSION: u16 = 1;

/// 帧头固定 16 字节（64 位与 32 位一致，全部用定宽整数）。
pub const XIPC_HEADER_LEN: usize = 16;

/// 单批最多携带的伴随 fd 数（SCM_RIGHTS 一次最多 253 个，这里取更保守的 64）。
pub const XIPC_MAX_FDS_PER_BATCH: usize = 64;

/// 单帧 payload 上限：64 KiB。超过即视为恶意/错位帧，直接拒绝。
pub const XIPC_MAX_PAYLOAD: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Opcode（v0.2 冻结，数值不得重排）
// ---------------------------------------------------------------------------

/// 拉取某个进程应加载的模块描述符批次。
pub const OP_FETCH_MODULES: u16 = 0x0001;
/// 为某个模块建立 companion 连接。
pub const OP_CONNECT_COMPANION: u16 = 0x0002;
/// 请求对该进程执行强制卸载（`setOption(FORCE_DENYLIST_UNMOUNT)`）。
pub const OP_FORCE_UNMOUNT: u16 = 0x0003;
/// 上报模块最终运行状态。
pub const OP_REPORT_STATUS: u16 = 0x0004;
/// 封口：此后不再接受任何请求。
pub const OP_SEAL_BYE: u16 = 0x0005;

/// v0.2 冻结的全部 opcode，供两侧做白名单校验与遍历测试。
pub const XIPC_OPCODES: [u16; 5] = [
    OP_FETCH_MODULES,
    OP_CONNECT_COMPANION,
    OP_FORCE_UNMOUNT,
    OP_REPORT_STATUS,
    OP_SEAL_BYE,
];

// ---------------------------------------------------------------------------
// 标准错误码（负值；0 表示成功）
// ---------------------------------------------------------------------------

/// 控制通道已封口，拒绝新请求。
pub const ERR_SEALED: i32 = -1;
/// v0.2 标准 errno：目标不存在（`-ENOENT`）。
pub const ERR_ENOENT: i32 = -2;
/// v0.2 标准 errno：暂时不可用（`-EAGAIN`）。
pub const ERR_EAGAIN: i32 = -11;
/// v0.2 标准 errno：参数非法（`-EINVAL`）。
pub const ERR_EINVAL: i32 = -22;
/// v0.2 标准 errno：超时（`-ETIMEDOUT`）。
pub const ERR_ETIMEDOUT: i32 = -110;

// 协议内部诊断码（不与标准 errno 冲突，避免响应里语义混淆）。
/// magic 不匹配（不是 XIPC 流）。
pub const ERR_BAD_MAGIC: i32 = -3;
/// 版本号不受支持。
pub const ERR_BAD_VERSION: i32 = -4;
/// 字节数不足一帧。
pub const ERR_TRUNCATED: i32 = -5;
/// payload 超长。
pub const ERR_TOO_LARGE: i32 = -6;
/// 对端已断开。
pub const ERR_PEER_CLOSED: i32 = -7;

/// 参数非法的统一出口（v0.2 对齐 `-EINVAL`）。
pub const ERR_INVALID_ARG: i32 = ERR_EINVAL;

/// 帧头。`#[repr(C)]` 且全定宽字段，读写两侧布局一致。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XipcHeader {
    pub magic: u32,
    pub version: u16,
    pub opcode: u16,
    /// 请求恒为 0；响应为 0 或负 errno。
    pub status: i32,
    pub payload_len: u32,
}

// 编译期布局断言：任何字段顺序/宽度改动都直接编不过。
const _: () = assert!(core::mem::size_of::<XipcHeader>() == XIPC_HEADER_LEN);
const _: () = assert!(core::mem::offset_of!(XipcHeader, magic) == 0x00);
const _: () = assert!(core::mem::offset_of!(XipcHeader, version) == 0x04);
const _: () = assert!(core::mem::offset_of!(XipcHeader, opcode) == 0x06);
const _: () = assert!(core::mem::offset_of!(XipcHeader, status) == 0x08);
const _: () = assert!(core::mem::offset_of!(XipcHeader, payload_len) == 0x0c);

impl XipcHeader {
    /// 构造一个 v0.2 标准帧头。
    pub const fn new(opcode: u16, payload_len: u32) -> Self {
        Self { magic: XIPC_MAGIC, version: XIPC_VERSION, opcode, status: 0, payload_len }
    }

    /// 带响应状态（0 或负 errno）构造帧头。
    pub const fn with_status(opcode: u16, status: i32, payload_len: u32) -> Self {
        Self { magic: XIPC_MAGIC, version: XIPC_VERSION, opcode, status, payload_len }
    }

    /// 序列化为 16 字节小端。
    pub fn encode(&self) -> [u8; XIPC_HEADER_LEN] {
        let mut out = [0u8; XIPC_HEADER_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.opcode.to_le_bytes());
        out[8..12].copy_from_slice(&self.status.to_le_bytes());
        out[12..16].copy_from_slice(&self.payload_len.to_le_bytes());
        out
    }

    /// 从至少 16 字节的缓冲区解析帧头，并做 magic / 版本 / 长度校验。
    pub fn decode(buf: &[u8]) -> Result<Self, i32> {
        if buf.len() < XIPC_HEADER_LEN {
            return Err(ERR_TRUNCATED);
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != XIPC_MAGIC {
            return Err(ERR_BAD_MAGIC);
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != XIPC_VERSION {
            return Err(ERR_BAD_VERSION);
        }
        let opcode = u16::from_le_bytes([buf[6], buf[7]]);
        let status = i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let payload_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if payload_len as usize > XIPC_MAX_PAYLOAD {
            return Err(ERR_TOO_LARGE);
        }
        if !XIPC_OPCODES.contains(&opcode) {
            return Err(ERR_INVALID_ARG);
        }
        Ok(Self { magic, version, opcode, status, payload_len })
    }

    /// 整帧长度（头 + payload）。
    pub fn frame_len(&self) -> usize {
        XIPC_HEADER_LEN + self.payload_len as usize
    }
}

/// 一帧完整数据（头 + payload 切片）。
#[derive(Debug, Clone, Copy)]
pub struct XipcFrame<'a> {
    pub header: XipcHeader,
    pub payload: &'a [u8],
}

/// 把 `opcode + payload` 编成一整帧（头 + 体）。
pub fn encode_frame(opcode: u16, payload: &[u8]) -> Result<Vec<u8>, i32> {
    if !XIPC_OPCODES.contains(&opcode) || payload.len() > XIPC_MAX_PAYLOAD {
        return Err(ERR_INVALID_ARG);
    }
    let header = XipcHeader::new(opcode, payload.len() as u32);
    let mut out = Vec::with_capacity(XIPC_HEADER_LEN + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    Ok(out)
}

/// 从缓冲区切出一帧；字节不够时返回 `ERR_TRUNCATED`，调用方保留缓冲区等下一批。
pub fn decode_frame(buf: &[u8]) -> Result<XipcFrame<'_>, i32> {
    let header = XipcHeader::decode(buf)?;
    let end = XIPC_HEADER_LEN + header.payload_len as usize;
    if buf.len() < end {
        return Err(ERR_TRUNCATED);
    }
    Ok(XipcFrame { header, payload: &buf[XIPC_HEADER_LEN..end] })
}

/// payload 编码辅助：`u32 len + utf8 bytes`（模块 ID / 包名等短字符串）。
pub fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), i32> {
    if s.len() > u16::MAX as usize {
        return Err(ERR_INVALID_ARG);
    }
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// 与 [`put_str`] 配套的读取：返回 (字符串, 已消费字节数)。
pub fn get_str(buf: &[u8]) -> Result<(&str, usize), i32> {
    if buf.len() < 2 {
        return Err(ERR_TRUNCATED);
    }
    let len = u16::from_le_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return Err(ERR_TRUNCATED);
    }
    core::str::from_utf8(&buf[2..2 + len])
        .map(|s| (s, 2 + len))
        .map_err(|_| ERR_INVALID_ARG)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_frozen_16_bytes() {
        assert_eq!(core::mem::size_of::<XipcHeader>(), 16);
        let h = XipcHeader::new(OP_FETCH_MODULES, 7);
        let bytes = h.encode();
        assert_eq!(bytes.len(), 16);
        // 常量按网络序书写（0x58495043 读作 "XIPC"），落盘按小端，
        // 因此字节序列是 "CPIX"。两端都以常量做比较，不要按 ASCII 硬认。
        assert_eq!(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), XIPC_MAGIC);
        assert_eq!(&bytes[0..4], b"CPIX");
        assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), XIPC_VERSION);
        assert_eq!(u16::from_le_bytes([bytes[6], bytes[7]]), OP_FETCH_MODULES);
        assert_eq!(i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]), 0);
        assert_eq!(u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]), 7);
        assert_eq!(XipcHeader::decode(&bytes), Ok(h));
        // v0.2：响应状态位可承载负 errno，且不影响 payload_len。
        let resp = XipcHeader::with_status(OP_FETCH_MODULES, ERR_EAGAIN, 3);
        assert_eq!(XipcHeader::decode(&resp.encode()), Ok(resp));
        assert_eq!(resp.status, -11);
        assert_eq!(resp.payload_len, 3);
    }

    #[test]
    fn all_five_opcodes_roundtrip() {
        assert_eq!(XIPC_OPCODES.len(), 5);
        for op in XIPC_OPCODES {
            let payload = format!("module-{op}");
            let frame = encode_frame(op, payload.as_bytes()).expect("编码必须成功");
            let got = decode_frame(&frame).expect("解码必须成功");
            assert_eq!(got.header.opcode, op);
            assert_eq!(got.payload, payload.as_bytes());
            assert_eq!(got.header.frame_len(), frame.len());
        }
    }

    #[test]
    fn rejects_bad_magic_version_and_opcode() {
        let mut bytes = XipcHeader::new(OP_SEAL_BYE, 0).encode();
        bytes[0] ^= 0xFF;
        assert_eq!(XipcHeader::decode(&bytes), Err(ERR_BAD_MAGIC));

        let mut bytes = XipcHeader::new(OP_SEAL_BYE, 0).encode();
        bytes[4] = 2;
        assert_eq!(XipcHeader::decode(&bytes), Err(ERR_BAD_VERSION));

        let mut bytes = XipcHeader::new(OP_SEAL_BYE, 0).encode();
        bytes[6] = 0x7f;
        assert_eq!(XipcHeader::decode(&bytes), Err(ERR_INVALID_ARG));
    }

    #[test]
    fn truncation_is_distinguishable() {
        assert_eq!(XipcHeader::decode(&[0u8; 15]), Err(ERR_TRUNCATED));
        let frame = encode_frame(OP_REPORT_STATUS, b"abc").unwrap();
        assert_eq!(decode_frame(&frame[..frame.len() - 1]).err(), Some(ERR_TRUNCATED));
        assert!(decode_frame(&frame).is_ok());
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let mut h = XipcHeader::new(OP_FETCH_MODULES, 0);
        h.payload_len = (XIPC_MAX_PAYLOAD + 1) as u32;
        assert_eq!(XipcHeader::decode(&h.encode()), Err(ERR_TOO_LARGE));
        assert_eq!(encode_frame(OP_FETCH_MODULES, &vec![0u8; XIPC_MAX_PAYLOAD + 1]), Err(ERR_INVALID_ARG));
    }

    #[test]
    fn string_codec_is_symmetric() {
        let mut buf = Vec::new();
        put_str(&mut buf, "zygisk_vector").unwrap();
        put_str(&mut buf, "").unwrap();
        let (a, n1) = get_str(&buf).unwrap();
        assert_eq!(a, "zygisk_vector");
        let (b, _) = get_str(&buf[n1..]).unwrap();
        assert_eq!(b, "");
        assert_eq!(get_str(&[0u8; 1]).err(), Some(ERR_TRUNCATED));
        assert_eq!(get_str(&[2, 0, b'\xff', b'\xff']).err(), Some(ERR_INVALID_ARG));
    }

    #[test]
    fn error_codes_are_distinct_and_negative() {
        let all = [
            ERR_SEALED, ERR_ENOENT, ERR_EAGAIN, ERR_EINVAL, ERR_ETIMEDOUT,
            ERR_BAD_MAGIC, ERR_BAD_VERSION, ERR_TRUNCATED, ERR_TOO_LARGE, ERR_PEER_CLOSED,
        ];
        assert!(all.iter().all(|v| *v < 0));
        for i in 0..all.len() {
            for j in (i + 1)..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
        assert_eq!(ERR_INVALID_ARG, ERR_EINVAL);
        assert_eq!((ERR_ENOENT, ERR_EAGAIN, ERR_EINVAL, ERR_ETIMEDOUT), (-2, -11, -22, -110));
    }
}