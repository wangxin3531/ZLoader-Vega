//! zld100-debug W4 属性测试（确定性 SplitMix64，无外部依赖）：
//! - Prop-A：`XipcHeader` 帧头编解码往返、字段偏移、拒绝路径。
//! - Prop-B：`classify_zone` 三分区路由与模型 oracle 一致。

use crate::backend::ScopeZone;
use crate::engine::classify_zone;
use crate::xipc::*;

struct Sm64(u64);
impl Sm64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Prop-A：xipc 帧头/整帧编解码的确定性随机属性。
#[test]
fn prop_a_xipc_header_and_frame_roundtrip() {
    let mut rng = Sm64(0xA11CE_0000_0001);
    let len_edges = [0usize, 1, 2, 15, 16, 255, 4096, XIPC_MAX_PAYLOAD - 1, XIPC_MAX_PAYLOAD];
    for step in 0..4000 {
        let opcode = XIPC_OPCODES[rng.below(XIPC_OPCODES.len())];
        let plen = if step % 3 == 0 {
            len_edges[rng.below(len_edges.len())]
        } else {
            rng.below(XIPC_MAX_PAYLOAD + 1)
        };
        let status = if rng.below(2) == 0 { 0 } else { -(rng.below(2000) as i32) - 1 };
        let h = XipcHeader { magic: XIPC_MAGIC, version: XIPC_VERSION, opcode, status, payload_len: plen as u32 };
        let raw = h.encode();
        assert_eq!(raw.len(), XIPC_HEADER_LEN, "step {step}");
        // 字段偏移（v0.2 合同：magic@0x00 version@0x04 opcode@0x06 status@0x08 payload_len@0x0c，全 LE）
        assert_eq!(&raw[0..4], &XIPC_MAGIC.to_le_bytes());
        assert_eq!(&raw[4..6], &1u16.to_le_bytes());
        assert_eq!(&raw[6..8], &opcode.to_le_bytes());
        assert_eq!(&raw[8..12], &status.to_le_bytes());
        assert_eq!(&raw[12..16], &(plen as u32).to_le_bytes());
        // 往返
        let back = XipcHeader::decode(&raw).expect("valid header must decode");
        assert_eq!(back, h, "step {step}");
        assert_eq!(back.frame_len(), XIPC_HEADER_LEN + plen, "step {step}");

        // 整帧往返 + 尾部多余字节不影响切帧
        let payload: Vec<u8> = (0..plen.min(64)).map(|i| (i as u8).wrapping_mul(31).wrapping_add(step as u8)).collect();
        let frame = encode_frame(opcode, &payload).expect("valid frame");
        assert_eq!(frame.len(), XIPC_HEADER_LEN + payload.len());
        let mut with_tail = frame.clone();
        with_tail.extend_from_slice(&[0xEE, 0xFF, 0x00]);
        let f = decode_frame(&with_tail).expect("decode frame");
        assert_eq!(f.header.opcode, opcode);
        assert_eq!(f.header.status, 0);
        assert_eq!(f.payload, payload.as_slice());
        assert_eq!(f.header.payload_len as usize, payload.len());

        // 拒绝路径：任意截断（<16 头，或 payload 不足）
        if plen > 0 && step % 5 == 0 {
            let cut = rng.below(frame.len());
            if cut < frame.len() {
                let e = decode_frame(&frame[..cut]).unwrap_err();
                assert!(e == ERR_TRUNCATED || e == ERR_BAD_MAGIC || e == ERR_BAD_VERSION || e == ERR_TOO_LARGE || e == ERR_INVALID_ARG, "step {step} cut={cut} err={e}");
                if cut >= XIPC_HEADER_LEN {
                    assert_eq!(e, ERR_TRUNCATED, "step {step}: header complete but payload cut must be TRUNCATED");
                }
            }
        }
        // 拒绝路径：魔数/版本/超长/未知 opcode
        if step % 7 == 0 {
            let mut bad = raw;
            bad[rng.below(4)] ^= 1 << rng.below(8);
            assert_eq!(XipcHeader::decode(&bad).unwrap_err(), ERR_BAD_MAGIC, "step {step}");
            let mut bad = raw;
            let b = 4 + rng.below(2);
            bad[b] ^= 0x40;
            assert_eq!(XipcHeader::decode(&bad).unwrap_err(), ERR_BAD_VERSION, "step {step}");
            let mut bad = raw;
            let huge = (XIPC_MAX_PAYLOAD as u32 + 1 + rng.below(1000) as u32).to_le_bytes();
            bad[12..16].copy_from_slice(&huge);
            assert_eq!(XipcHeader::decode(&bad).unwrap_err(), ERR_TOO_LARGE, "step {step}");
            let mut bad = raw;
            let mut bad_op = 0u16;
            while XIPC_OPCODES.contains(&bad_op) {
                bad_op = bad_op.wrapping_add(1);
            }
            bad[6..8].copy_from_slice(&bad_op.to_le_bytes());
            assert_eq!(XipcHeader::decode(&bad).unwrap_err(), ERR_INVALID_ARG, "step {step}");
        }
    }
    // encode_frame 守卫
    assert_eq!(encode_frame(0xFFFF, b"").unwrap_err(), ERR_INVALID_ARG);
    assert_eq!(encode_frame(XIPC_OPCODES[0], &vec![0u8; XIPC_MAX_PAYLOAD + 1]).unwrap_err(), ERR_INVALID_ARG);
    assert_eq!(XipcHeader::decode(&[0u8; 15]).unwrap_err(), ERR_TRUNCATED);
    assert!(encode_frame(XIPC_OPCODES[0], &vec![0u8; XIPC_MAX_PAYLOAD]).is_ok());
}

const MEDIA_NAMES: [&str; 3] = ["com.android.providers.media.module", "com.google.android.providers.media.module", "com.android.providers.media"];

fn oracle_zone(is_ss: bool, uid: i32, name: Option<&str>) -> ScopeZone {
    if let Some(n) = name {
        let base = n.split(':').next().unwrap_or("");
        if MEDIA_NAMES.contains(&base) {
            return ScopeZone::MediaFuse;
        }
    }
    if is_ss {
        ScopeZone::CoreSystem
    } else if uid < 0 {
        ScopeZone::Unknown
    } else {
        ScopeZone::App
    }
}

/// Prop-B：三分区路由随机属性（MediaFuse 优先级最高，uid=1000 非 server 不再是 CoreSystem）。
#[test]
fn prop_b_classify_zone_three_way() {
    let mut rng = Sm64(0xB000_0000_0002);
    let names: Vec<Option<&str>> = vec![
        None,
        Some("com.android.providers.media.module"),
        Some("com.google.android.providers.media.module"),
        Some("com.android.providers.media"),
        Some("com.android.providers.media:remote"),
        Some("com.android.providers.media.module:remote"),
        Some("com.google.android.providers.media.module:sandbox"),
        Some("com.android.providers.media.module.evil"),
        Some("com.example.media.module"),
        Some("system_server"),
        Some("com.example.app"),
        Some("com.example.app:service"),
        Some(""),
        Some(":onlysuffix"),
    ];
    let uids = [-1i32, 0, 1000, 1001, 2000, 10000, 10123, 99999];
    let mut counts = [0usize; 4];
    for step in 0..4000 {
        let is_ss = rng.below(4) == 0;
        let uid = uids[rng.below(uids.len())];
        let name = names[rng.below(names.len())];
        let got = classify_zone(is_ss, uid, name);
        let want = oracle_zone(is_ss, uid, name);
        assert_eq!(got, want, "step {step} is_ss={is_ss} uid={uid} name={name:?}");
        let idx = match got {
            ScopeZone::Unknown => 0,
            ScopeZone::CoreSystem => 1,
            ScopeZone::MediaFuse => 2,
            ScopeZone::App => 3,
        };
        counts[idx] += 1;
    }
    // 四个分区都必须被随机序列覆盖到（避免 oracle 退化）
    assert!(counts.iter().all(|c| *c > 50), "counts={counts:?}");
    // 显式不变量
    assert_eq!(classify_zone(true, 1000, Some("com.android.providers.media.module:foo")), ScopeZone::MediaFuse);
    assert_eq!(classify_zone(false, 1000, Some("system_server")), ScopeZone::App);
    assert_eq!(classify_zone(true, 1000, Some("system_server")), ScopeZone::CoreSystem);
    assert_eq!(classify_zone(false, -1, None), ScopeZone::Unknown);
    assert_eq!(classify_zone(true, -1, None), ScopeZone::CoreSystem);
    assert_eq!(classify_zone(false, 10123, Some("com.android.providers.media.module.evil")), ScopeZone::App);
    // repr 合同：u8 数值冻结
    assert_eq!(ScopeZone::Unknown as u8, 0);
    assert_eq!(ScopeZone::CoreSystem as u8, 1);
    assert_eq!(ScopeZone::MediaFuse as u8, 2);
    assert_eq!(ScopeZone::App as u8, 3);
}