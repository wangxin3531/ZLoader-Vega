
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventBackend {
    RingBuf,
    PerfEventArray,
}

/// v0.3.5：BTF 自适应。aya 默认自动吃 `/sys/kernel/btf/vmlinux`；内核没有
/// BTF 或 CO-RE 重定位失败时，显式 `btf(None)` 再试一次，走偏移/无 BTF 路径。
fn load_blob_with_btf_fallback(data: &[u8], btf_ready: bool) -> Result<Ebpf> {
    match Ebpf::load(data) {
        Ok(b) => Ok(b),
        Err(err) => {
            let raw = format!("{err:#}");
            let low = raw.to_lowercase();
            let btf_related = low.contains("btf")
                || low.contains("co-re")
                || low.contains("core relocation")
                || low.contains("relocation");
            if btf_ready && !btf_related {
                return Err(err.into());
            }
            warn!("eBPF 加载失败，尝试无 BTF 模式：{raw}");
            crate::loader::tlog(format!("ebpf: BTF 加载失败，切无 BTF 重试（{raw}）"));
            let mut loader = EbpfLoader::new();
            loader.btf(None);
            loader
                .load(data)
                .context("无 BTF 模式重试仍失败")
        }
    }
}

/// v0.2.1：先载默认 RingBuf 字节码；内核不支持 RingBuf（EINVAL / ENOSYS /
/// EOPNOTSUPP 等）时自动改载 perf-channel 字节码，避免 5.10 裁剪内核上直接退出。
fn load_ebpf(btf_ready: bool) -> Result<(Ebpf, EventBackend)> {
    let ring_data = include_bytes_aligned!(
        concat!(
            env!("PROJECT_ROOT"),
            "/target/",
            env!("EBPF_TARGET"),
            "/",
            env!("PROFILE"),
            "/zloader-ebpf-ringbuf"
        )
    );

    match load_blob_with_btf_fallback(ring_data, btf_ready) {
        Ok(b) => Ok((b, EventBackend::RingBuf)),
        Err(err) => {
            let raw = format!("{err:#}");
            let low = raw.to_lowercase();
            let unsupported = low.contains("einval")
                || low.contains("invalid argument")
                || low.contains("enosys")
                || low.contains("eopnotsupp")
                || low.contains("not supported")
                || low.contains("unsupported");
            if !unsupported {
                return Err(err.into());
            }

            warn!("RingBuf 字节码加载失败（{raw}），尝试 PerfEventArray 备选字节码");
            crate::loader::tlog(format!(
                "ebpf: RingBuf 不受支持，切换 PerfEventArray 字节码（{raw}）"
            ));

            let perf_data = include_bytes_aligned!(
                concat!(
                    env!("PROJECT_ROOT"),
                    "/target/",
                    env!("EBPF_TARGET"),
                    "/",
                    env!("PROFILE"),
                    "/zloader-ebpf-perf"
                )
            );
            let b = load_blob_with_btf_fallback(perf_data, btf_ready)
                .context("PerfEventArray 备选字节码也加载失败")?;
            Ok((b, EventBackend::PerfEventArray))
        }
    }
}

/// eBPF 加载失败的**中文可读诊断**。
///
/// 老内核 / 厂商魔改内核上，aya 的原始报错是英文而且埋在多层 anyhow 链里，
/// 用户在 zloader.out 里根本看不出"是内核不支持 RingBuf 还是 SELinux 拦了"。
/// 这里按关键词归类，给出"原因 + 建议"，再原样附上原始错误供开发者排查。
fn diagnose_ebpf_failure(e: &anyhow::Error) -> String {
    let raw = format!("{e:#}");
    let low = raw.to_lowercase();

    let hint = if low.contains("ringbuf") || low.contains("ring buffer") || low.contains("ring_buf") {
        "内核不支持 BPF Ring Buffer（需 Linux 5.8+，Android 12+ 内核通常具备）。\
         旧内核请改用 perf_event_array 事件通道的兼容构建。"
    } else if low.contains("lruhash") || low.contains("lru_hash") || low.contains("lru") {
        "内核不支持 BPF_MAP_TYPE_LRU_HASH。旧内核请改用 BPF_MAP_TYPE_HASH（需自行处理容量上限）。"
    } else if low.contains("uprobe") || low.contains("u_probe") || low.contains("uprobes") {
        "内核不支持 uprobe（CONFIG_UPROBES / CONFIG_KPROBE_EVENTS 未开启），无法在 ART 函数上下断点。"
    } else if low.contains("operation not permitted")
        || low.contains("eperm")
        || low.contains("permission denied")
        || low.contains("eacces")
    {
        "无权限加载 eBPF：内核未允许 root 加载 BPF，或 SELinux 拒绝了 bpf 系统调用。\
         请确认内核 bpf 未设 unprivileged_bpf_disabled=2，且 sepolicy 允许本域 bpf { map_create prog_load }。"
    } else if low.contains("not supported")
        || low.contains("unsupported")
        || low.contains("einval")
        || low.contains("invalid argument")
        || low.contains("unknown")
    {
        "内核版本过低或缺少所需 BPF 特性（tracepoint / uprobe / map 类型），无法加载本模块的 eBPF 程序。"
    } else {
        "eBPF 程序加载失败，具体原因见下方原始错误。"
    };

    format!(
        "【ZLoader 启动失败】eBPF 无法加载：{hint}\n\
         原始错误：{raw}\n\n\
         {}",
        crate::compat::KERNEL_CONFIG_HINTS
    )
}

/// 把致命诊断同时写到 stderr（= zloader.out 的重定向目标）和状态目录，
/// 保证换机器/手工起进程时也能看到"为什么没起来"。
fn report_fatal(msg: &str) {
    use std::io::Write;
    eprintln!("{msg}");
    let _ = std::io::stderr().flush();
    let dir = state_dir();
    for path in [
        format!("{dir}/zloader.out"),
        format!("{dir}/zloader.exit"),
        "/data/adb/zloader-vector/zloader.out".to_string(),
        "/data/adb/zloader-vector/zloader.exit".to_string(),
    ] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{msg}");
            let _ = f.flush();
            break;
        }
    }
}


fn attach_tracepoint(bpf: &mut Ebpf, category: &str, name: &str) -> Result<TracePointLinkId> {
    let program_name = &format!("handle_{category}_{name}");
    let program: &mut TracePoint = bpf.program_mut(program_name).unwrap().try_into()?;

    program.load().context(format!("failed to load program {program_name}"))?;

    program.attach(category, name)
        .context(format!("failed to attach tracepoint: {category}/{name}"))
}
