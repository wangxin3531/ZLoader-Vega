//! v0.6.2 F7：KernelSU / SukiSU 双协议探测。
//!
//! 优先新版 `ioctl` supercall（兼容 12B / 8B / 16B `GET_INFO`），失败自动回退旧版
//! `prctl(PR_KSU_GET_VERSION)`；宿主测试只验证纯函数选择逻辑，不触发真实 syscall。

#[cfg(any(target_os = "android", test))]
use std::os::raw::{c_int, c_ulong};

#[cfg(any(target_os = "android", test))]
pub const KSU_INSTALL_MAGIC1: u32 = 0xDEADBEEF;
#[cfg(any(target_os = "android", test))]
pub const KSU_INSTALL_MAGIC2: u32 = 0xCAFEBABE;
#[cfg(any(target_os = "android", test))]
pub const KSU_IOCTL_GET_INFO_12: c_ulong = 0x800C_4B02; // 新版 KSU / SukiSU Nova: version, flags, features
#[cfg(any(target_os = "android", test))]
pub const KSU_IOCTL_GET_INFO_8: c_ulong = 0x8008_4B02; // 旧版 KSU: version, flags
#[cfg(any(target_os = "android", test))]
pub const KSU_IOCTL_GET_INFO_16: c_ulong = 0x8010_4B02; // 兼容扩展分支
#[cfg(any(target_os = "android", test))]
#[cfg_attr(not(test), allow(dead_code))] // 仅保留历史门禁/单测兼容别名；生产统一用 16/12/8 探测表
pub const KSU_IOCTL_GET_INFO: c_ulong = 0x8008_4B02;
#[cfg(any(target_os = "android", test))]
pub const PR_KSU_GET_VERSION: c_int = 2;

/// v0.6.2-114 P0-1：按 16B -> 12B -> 8B 顺序探测，优先命中 FinaSU / 新版内核。
#[cfg(any(target_os = "android", test))]
const KSU_IOCTL_CANDIDATES: [c_ulong; 3] = [
    KSU_IOCTL_GET_INFO_16,
    KSU_IOCTL_GET_INFO_12,
    KSU_IOCTL_GET_INFO_8,
];

#[cfg(any(target_os = "android", test))]
#[repr(C)]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct KsuInfo {
    pub version: u32,
    pub flags: u32,
    pub features: u32,
    pub reserved: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// 宿主构建只返回 Unavailable；Ioctl/PrctlFallback 由 Android 探测与单测构造。
#[cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]
pub enum KsuProtocol {
    Ioctl(u32),
    PrctlFallback(u32),
    Unavailable,
}

/// 纯函数：根据 ioctl / prctl 两次探测结果决定协议，便于宿主单测。
#[cfg(any(target_os = "android", test))]
pub fn choose_ksu_protocol(ioctl_version: Option<u32>, prctl_version: Option<u32>) -> KsuProtocol {
    if let Some(v) = ioctl_version.filter(|v| *v > 0) {
        return KsuProtocol::Ioctl(v);
    }
    if let Some(v) = prctl_version.filter(|v| *v > 0) {
        return KsuProtocol::PrctlFallback(v);
    }
    KsuProtocol::Unavailable
}

#[cfg(any(target_os = "android", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KsuIoctlOutcome {
    cmd: c_ulong,
    rc: c_int,
    errno: i32,
    info: KsuInfo,
}

#[cfg(any(target_os = "android", test))]
fn ioctl_retryable(rc: c_int, errno: i32) -> bool {
    rc == -1 && (errno == libc::ENOTTY || errno == libc::EINVAL)
}

/// v0.6.2-r5 P0-1 / v0.6.2-114 P0-1：SYS_reboot 在 SukiSU Nova 上可能返回 -EINVAL
/// （rc == -1），但内核仍会写回合法 `driver_fd`；探测分支只以 `driver_fd >= 0` 为准，
/// 按候选命令依次探测，无论 ioctl 成败都在 probe 返回后无条件关闭 FD，避免泄漏。
#[cfg(any(target_os = "android", test))]
fn probe_ksu_ioctl_commands(
    _reboot_rc: i64,
    driver_fd: c_int,
    commands: &[c_ulong],
    mut probe: impl FnMut(c_int, c_ulong) -> (c_int, i32, KsuInfo),
    close_fd: impl FnOnce(c_int),
) -> Option<KsuIoctlOutcome> {
    if driver_fd >= 0 {
        let mut last = None;
        for &cmd in commands {
            let (rc, errno, info) = probe(driver_fd, cmd);
            let hit = rc == 0 && info.version > 0;
            // 命中时清零 errno，避免读取到上一次 ENOTTY 试错残留的 25。
            let recorded_errno = if hit { 0 } else { errno };
            last = Some(KsuIoctlOutcome { cmd, rc, errno: recorded_errno, info });
            if hit {
                break;
            }
            if !ioctl_retryable(rc, errno) {
                break;
            }
        }
        close_fd(driver_fd);
        last
    } else {
        None
    }
}

/// Android 目标上执行真实多尺寸探测；宿主 Linux 测试环境直接返回 Unavailable，
/// 避免误触 `reboot`/`prctl` 危险 syscall。
#[cfg(target_os = "android")]
pub fn detect_ksu_protocol() -> (KsuProtocol, String) {
    let mut ioctl_ver = None;
    let mut driver_fd: c_int = -1;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_reboot,
            KSU_INSTALL_MAGIC1 as libc::c_long,
            KSU_INSTALL_MAGIC2 as libc::c_long,
            0 as libc::c_long,
            &mut driver_fd as *mut c_int,
        )
    };
    let reboot_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    log::info!(
        "[ksu_bridge] SYS_reboot rc={rc} driver_fd={driver_fd} errno={reboot_errno}"
    );
    let ioctl_out = probe_ksu_ioctl_commands(
        rc as i64,
        driver_fd,
        &KSU_IOCTL_CANDIDATES,
        |fd, cmd| {
            let mut info = KsuInfo::default();
            let ioctl_rc = unsafe {
                libc::ioctl(fd, cmd as _, &mut info as *mut KsuInfo)
            };
            let ioctl_errno = if ioctl_rc == 0 {
                0
            } else {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            };
            log::info!(
                "[ksu_bridge] ioctl(KSU_IOCTL_GET_INFO) rc={ioctl_rc} errno={ioctl_errno} cmd=0x{cmd:08X} version={} flags={} features={}",
                info.version, info.flags, info.features
            );
            (ioctl_rc, ioctl_errno, info)
        },
        |fd| unsafe { libc::close(fd); },
    );
    let ioctl_diag = match ioctl_out {
        Some(o) => {
            if o.rc == 0 && o.info.version > 0 {
                ioctl_ver = Some(o.info.version);
            }
            format!(
                "ioctl_cmd=0x{:08X},ioctl_rc={},ioctl_errno={},ioctl_ver={}",
                o.cmd, o.rc, o.errno, o.info.version
            )
        }
        None => "ioctl_cmd=none,ioctl_rc=skipped,ioctl_errno=0,ioctl_ver=0".to_string(),
    };
    let mut prctl_ver = None;
    let prctl_diag = if ioctl_ver.is_none() {
        let mut version: u32 = 0;
        let mut flags: u32 = 0;
        let pr_rc = unsafe {
            libc::prctl(
                KSU_INSTALL_MAGIC1 as c_int,
                PR_KSU_GET_VERSION,
                &mut version as *mut u32,
                &mut flags as *mut u32,
                0,
            )
        };
        let prctl_errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        log::info!(
            "[ksu_bridge] prctl(PR_KSU_GET_VERSION) rc={pr_rc} errno={prctl_errno} version={version} flags={flags}"
        );
        if version > 0 {
            prctl_ver = Some(version);
        }
        format!("prctl_rc={pr_rc},prctl_errno={prctl_errno},prctl_ver={version}")
    } else {
        "prctl_rc=skipped,prctl_errno=0,prctl_ver=0".to_string()
    };
    let protocol = choose_ksu_protocol(ioctl_ver, prctl_ver);
    log::info!("[ksu_bridge] chosen protocol: {:?}", protocol);
    let diag = format!(
        "reboot_rc={rc},fd={driver_fd},errno={reboot_errno},{ioctl_diag},{prctl_diag}"
    );
    (protocol, diag)
}

#[cfg(not(target_os = "android"))]
pub fn detect_ksu_protocol() -> (KsuProtocol, String) {
    (
        KsuProtocol::Unavailable,
        "reboot_rc=host,fd=-1,errno=0,ioctl_cmd=none,ioctl_rc=host,ioctl_errno=0,ioctl_ver=0,prctl_rc=host,prctl_errno=0,prctl_ver=0"
            .to_string(),
    )
}

pub fn protocol_label(p: KsuProtocol) -> String {
    match p {
        KsuProtocol::Ioctl(v) => format!("ioctl:{v}"),
        KsuProtocol::PrctlFallback(v) => format!("prctl:{v}"),
        KsuProtocol::Unavailable => "unavailable".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(version: u32, flags: u32, features: u32) -> KsuInfo {
        KsuInfo { version, flags, features, reserved: 0 }
    }

    #[test]
    fn ioctl_preferred_then_prctl_fallback() {
        assert_eq!(choose_ksu_protocol(Some(20000), Some(100)), KsuProtocol::Ioctl(20000));
        assert_eq!(choose_ksu_protocol(None, Some(100)), KsuProtocol::PrctlFallback(100));
        assert_eq!(choose_ksu_protocol(Some(0), Some(0)), KsuProtocol::Unavailable);
        assert_eq!(choose_ksu_protocol(None, None), KsuProtocol::Unavailable);
        assert_eq!(choose_ksu_protocol(Some(7), None), KsuProtocol::Ioctl(7));
    }

    #[test]
    fn rc_negative_with_valid_driver_fd_enters_ioctl_and_closes_fd() {
        let mut probed = None;
        let mut closed = None;
        let out = probe_ksu_ioctl_commands(
            -1,
            42,
            &[KSU_IOCTL_GET_INFO_12],
            |fd, cmd| {
                probed = Some((fd, cmd));
                (0, 0, info(30001, 1, 2))
            },
            |fd| closed = Some(fd),
        );
        assert_eq!(probed, Some((42, KSU_IOCTL_GET_INFO_12)));
        assert_eq!(closed, Some(42));
        assert_eq!(out.map(|o| o.info.version), Some(30001));

        // ioctl 失败也必须关闭合法 FD
        let mut closed_err = None;
        let out = probe_ksu_ioctl_commands(
            -1,
            43,
            &[KSU_IOCTL_GET_INFO_12],
            |_fd, _cmd| (-1, libc::ENOTTY, KsuInfo::default()),
            |fd| closed_err = Some(fd),
        );
        assert_eq!(closed_err, Some(43));
        assert_eq!(out.map(|o| o.rc), Some(-1));
        assert_eq!(out.map(|o| o.errno), Some(libc::ENOTTY));

        // 非法 FD 不探测、不关闭
        let mut bad_probed = false;
        let out = probe_ksu_ioctl_commands(
            -1,
            -1,
            &[KSU_IOCTL_GET_INFO_12],
            |_fd, _cmd| { bad_probed = true; (0, 0, info(1, 0, 0)) },
            |_fd| {},
        );
        assert!(!bad_probed);
        assert_eq!(out, None);
    }

    #[test]
    fn ioctl_16_enotty_falls_back_to_12_and_clears_errno() {
        let mut calls = Vec::new();
        let mut closed = None;
        let out = probe_ksu_ioctl_commands(
            -1,
            77,
            &[KSU_IOCTL_GET_INFO_16, KSU_IOCTL_GET_INFO_12],
            |fd, cmd| {
                calls.push((fd, cmd));
                if cmd == KSU_IOCTL_GET_INFO_16 {
                    (-1, libc::ENOTTY, KsuInfo::default())
                } else {
                    // 故意模拟内核返回 0 时仍残留上一次 ENOTTY=25 的 errno 场景
                    (0, libc::ENOTTY, info(33448, 1, 0x10))
                }
            },
            |fd| closed = Some(fd),
        );
        assert_eq!(calls, vec![(77, KSU_IOCTL_GET_INFO_16), (77, KSU_IOCTL_GET_INFO_12)]);
        assert_eq!(closed, Some(77));
        let hit = out.expect("12B candidate should hit after 16B ENOTTY");
        assert_eq!(hit.cmd, KSU_IOCTL_GET_INFO_12);
        assert_eq!(hit.rc, 0);
        assert_eq!(hit.errno, 0, "hit must clear stale ENOTTY");
        assert_eq!(hit.info.version, 33448);
        assert_eq!(hit.info.features, 0x10);
    }

    #[test]
    fn ioctl_production_order_is_16_12_8_and_stops_on_first_hit() {
        assert_eq!(
            KSU_IOCTL_CANDIDATES,
            [KSU_IOCTL_GET_INFO_16, KSU_IOCTL_GET_INFO_12, KSU_IOCTL_GET_INFO_8]
        );
        let mut calls = Vec::new();
        let mut closed = None;
        let out = probe_ksu_ioctl_commands(
            -1,
            88,
            &KSU_IOCTL_CANDIDATES,
            |_fd, cmd| {
                calls.push(cmd);
                if cmd == KSU_IOCTL_GET_INFO_16 {
                    (-1, libc::ENOTTY, KsuInfo::default())
                } else if cmd == KSU_IOCTL_GET_INFO_12 {
                    (-1, libc::EINVAL, KsuInfo::default())
                } else {
                    (0, 0, info(21000, 0, 0))
                }
            },
            |fd| closed = Some(fd),
        );
        assert_eq!(
            calls,
            vec![KSU_IOCTL_GET_INFO_16, KSU_IOCTL_GET_INFO_12, KSU_IOCTL_GET_INFO_8]
        );
        assert_eq!(closed, Some(88));
        let hit = out.expect("8B fallback branch should hit");
        assert_eq!(hit.cmd, KSU_IOCTL_GET_INFO_8);
        assert_eq!(hit.errno, 0);
        assert_eq!(hit.info.version, 21000);

        let mut first_hit_calls = Vec::new();
        let out = probe_ksu_ioctl_commands(
            -1,
            89,
            &KSU_IOCTL_CANDIDATES,
            |_fd, cmd| {
                first_hit_calls.push(cmd);
                (0, libc::ENOTTY, info(33448, 0, 1))
            },
            |_fd| {},
        );
        assert_eq!(first_hit_calls, vec![KSU_IOCTL_GET_INFO_16]);
        let hit = out.expect("16B should hit first");
        assert_eq!(hit.cmd, KSU_IOCTL_GET_INFO_16);
        assert_eq!(hit.errno, 0);
        assert_eq!(hit.info.version, 33448);
    }

    #[test]
    fn constants_and_labels_are_stable() {
        assert_eq!(KSU_INSTALL_MAGIC2, 0xCAFEBABE);
        assert_eq!(KSU_IOCTL_GET_INFO, 0x8008_4B02);
        assert_eq!(KSU_IOCTL_GET_INFO_12, 0x800C_4B02);
        assert_eq!(KSU_IOCTL_GET_INFO_8, 0x8008_4B02);
        assert_eq!(KSU_IOCTL_GET_INFO_16, 0x8010_4B02);
        assert_eq!(PR_KSU_GET_VERSION, 2);
        assert_eq!(protocol_label(KsuProtocol::Ioctl(3)), "ioctl:3");
        assert_eq!(protocol_label(KsuProtocol::PrctlFallback(4)), "prctl:4");
        assert_eq!(protocol_label(KsuProtocol::Unavailable), "unavailable");
    }
}
