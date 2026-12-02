#![feature(try_blocks)]
#![feature(duration_constructors)]

use anyhow::Result;
use clap::Parser;
use common::logcfg::log_level;
use common::utils::dump_tombstone_on_panic;

mod macros;
mod compat;
mod monitor;
mod symbols;
mod loader;

#[derive(Parser, Debug)]
struct Args {
    #[clap(index = 1)]
    bridge: String,
    
    #[clap(short, long)]
    filter: Option<String>
}

fn init_logger() {
    android_logger::init_once(
        android_logger::Config::default()
            .with_max_level(log_level())
            .with_tag("ZLoader-Core")
    );
}

/// zloader 是以 `setsid ... >>zloader.out 2>&1 &` 起的后台进程。
/// 早先它会在开机几分钟后**无声消失**（zloader.out 只有 0 字节），
/// 现场完全没有可查的证据。这里把退出码和原因同时写到 stderr（= zloader.out）
/// 和独立文件 zloader.exit，并带上时间戳，方便脚本与人工对照。
fn log_exit(code: i32, reason: &str) {
    use std::io::Write;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("[epoch={now} pid={}] zloader exiting code={code} reason={reason}",
                       std::process::id());

    eprintln!("{line}");
    let _ = std::io::stderr().flush();

    // stderr 通常已经被脚本重定向到 zloader.out，但换机器/手工起进程时会丢；
    // 这里显式再写一份，保证"退出原因"一定能在 zloader.out 里看到。
    // zloader.exit 保留给 service.sh 的守护循环做 tail 用。
    for path in [
        "/data/adb/zloader-vector/zloader.out",
        "/data/adb/zloader-vector/zloader.exit",
    ] {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
            let _ = f.flush();
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logger();
    dump_tombstone_on_panic();

    // panic 时不只有 tombstone，还要在 zloader.exit 里留一行
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log_exit(101, &format!("panic: {info}"));
        prev_hook(info);
    }));

    let args = match Args::try_parse() {
        Ok(a) => a,
        Err(e) => {
            log_exit(2, &format!("bad args: {e}"));
            std::process::exit(2);
        }
    };

    let result = monitor::main(&args.bridge, args.filter.as_deref()).await;

    match &result {
        Ok(()) => log_exit(0, "monitor::main returned Ok (loader should never return)"),
        Err(e) => log_exit(1, &format!("{e:#}")),
    }

    std::process::exit(if result.is_ok() { 0 } else { 1 });
}
