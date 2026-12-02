<#
  build_on_pc_win.ps1 — ZLoader 构建（Windows，2026-11-09 实机验证版）

  这是对 scripts/build_on_pc_win.ps1 的修订版，修掉 4 处会直接失败的地方：

    1. `cargo +nightly-2024-09-01`
       rustup 会把没有 host 后缀的名字补成 *默认 host*（msvc），而实际装的是
       gnu 那支 → 找不到工具链。必须写全 nightly-2024-09-01-x86_64-pc-windows-gnu。

    2. `xbuild --ebpf`
       xbuild 的 Args 只有 --device / --release / --run（xbuild/src/args.rs:4-14），
       没有 --ebpf，clap 会直接报错。eBPF 在 xbuild 里是固定最先编的。

    3. 缺 CARGO_CFG_BPF_TARGET_ARCH
       aya-ebpf 靠这个变量选 aarch64 / x86_64 的 pt_regs。不设 → 按 x86_64 编，
       报 `no field regs on type pt_regs`。xbuild 里对应 build.rs:73。

    4. 没有 PROFILE
       monitor.rs:77 的 include_bytes_aligned! 用 env!("PROFILE") 拼 eBPF 产物路径，
       不设就永远是 config.toml 里的 "debug"，release 构建会找不到文件。

  另外：eBPF 必须在 userspace **之前**编，产物会被内嵌进 zloader。

  用法：
    powershell -ExecutionPolicy Bypass -File scripts\build_on_pc_win.ps1
    powershell -ExecutionPolicy Bypass -File scripts\build_on_pc_win.ps1 -Profile debug
#>
param(
    [ValidateSet('release', 'debug')][string]$Profile = 'release',
    [string]$Ndk = '',        # 留空自动找
    [string]$Toolchain = 'nightly-2024-09-01-x86_64-pc-windows-gnu'
)

$ErrorActionPreference = 'Stop'
function Info($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Fail($m) { throw $m }

# ---- 定位源码树：支持 <root>\src\zloader（仓库布局）和 <root>\zloader（解压布局）----
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'src\zloader'
if (-not (Test-Path (Join-Path $src 'Cargo.toml'))) { $src = Join-Path $root 'zloader' }
if (-not (Test-Path (Join-Path $src 'Cargo.toml'))) { Fail "找不到 zloader 源码树（试过 $root\src\zloader 和 $root\zloader）" }

# ---- NDK ----
if (-not $Ndk) {
    $cands = @()
    if ($env:ANDROID_NDK) { $cands += $env:ANDROID_NDK }
    if ($env:LOCALAPPDATA) {
        $cands += Get-ChildItem "$env:LOCALAPPDATA\Android\Sdk\ndk" -Directory -ErrorAction SilentlyContinue |
                  Sort-Object Name -Descending | ForEach-Object { $_.FullName }
    }
    $cands += Get-ChildItem 'C:\Users\*\zloader-tc\android-ndk-*' -Directory -ErrorAction SilentlyContinue |
              ForEach-Object { $_.FullName }
    $Ndk = $cands | Where-Object { $_ -and (Test-Path "$_\toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe") } |
           Select-Object -First 1
}
if (-not $Ndk) { Fail '找不到 NDK（要 toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe）' }

$bin = "$Ndk\toolchains\llvm\prebuilt\windows-x86_64\bin"
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
if (-not (Test-Path $cargo)) { $cargo = 'cargo' }

# ---- bpf-linker 必须在 PATH 上（rustc 编 bpfel-unknown-none 时直接拿它当 linker）----
$bpfLinker = $null
$blCands = @(Get-Command bpf-linker.exe -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
$blCands += "$env:USERPROFILE\.cargo\bin\bpf-linker.exe"
$blCands += Get-ChildItem 'C:\Users\*\zloader-tc\bin\bpf-linker.exe' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName }
$blCands += Get-ChildItem 'C:\Users\*\zloader-tc\*\bpf-linker.exe' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.FullName }
$bpfLinker = $blCands | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($bpfLinker) {
    $blDir = Split-Path $bpfLinker -Parent
    Info "bpf-linker: $bpfLinker"
} else {
    Info 'bpf-linker: 没找到，eBPF 会链接失败（去下 aya-rs/bpf-linker 的 windows-gnullvm 预编译包）'
    $blDir = ''
}

Info "源码      : $src"
Info "NDK       : $Ndk"
Info "toolchain : $Toolchain"
Info "profile   : $Profile"

# ---- 环境 ----
$env:RUSTUP_TOOLCHAIN = $Toolchain
$env:ANDROID_NDK = $Ndk
$env:PROFILE = $Profile
$env:Path = "$env:USERPROFILE\.cargo\bin;$bin;$blDir;$env:Path"

# Windows 上不能拿 NDK 的 .cmd 当 linker：批处理会把 rustc 传的
# `-Wl,--version-script=C:\...` 吃坏，cdylib 链接直接 exit 255。
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "$bin\clang.exe"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS = '-C link-arg=--target=aarch64-linux-android26'
$env:CC_aarch64_linux_android = "$bin\clang.exe"
$env:CFLAGS_aarch64_linux_android = '--target=aarch64-linux-android26'
$env:AR_aarch64_linux_android = "$bin\llvm-ar.exe"

if ($Profile -eq 'debug') {
    # debug 默认带完整调试信息，zloader 会涨到 65 MB。剥符号但**保留 debug_assertions**，
    # 否则 debug_select! 会退回 Info 级别，阶段 1 想看的 debug 日志全没了。
    $env:CARGO_PROFILE_DEV_DEBUG = '0'
    $env:CARGO_PROFILE_DEV_STRIP = 'symbols'
}

$extra = @()
if ($Profile -eq 'release') { $extra += '--release' }

# ---- 1. eBPF（必须最先）----
Info '编译 eBPF'
$env:CARGO_CFG_BPF_TARGET_ARCH = 'aarch64'
$env:RUSTFLAGS = '--cfg ebpf_target_arch="aarch64"'
if ($Profile -eq 'release') { $env:RUSTFLAGS += ' --cfg is_debug' }   # 照上游 xbuild/src/build.rs:66-68

Push-Location (Join-Path $src 'loader\ebpf')
try {
    & $cargo build --target bpfel-unknown-none -Z build-std=core @extra
    if ($LASTEXITCODE -ne 0) { Fail 'eBPF 编译失败' }
} finally { Pop-Location }

$ebpfOut = Join-Path $src "target\bpfel-unknown-none\$Profile\zloader-ebpf"
if (-not (Test-Path $ebpfOut)) { Fail "eBPF 产物缺失：$ebpfOut" }

# ---- 2. userspace ----
$probeManifest = Join-Path $src 'api\zloader-probe\Cargo.toml'
$pkgs = @('-p', 'loader', '-p', 'lsposed-loader')
if (Test-Path $probeManifest) { $pkgs += @('-p', 'zloader-probe') }

Info '编译 userspace'
$env:RUSTFLAGS = ''
Push-Location $src
try {
    & $cargo build @extra --target aarch64-linux-android @pkgs
    if ($LASTEXITCODE -ne 0) { Fail 'userspace 编译失败' }
} finally { Pop-Location }

# ---- 3. 报告 ----
$outDir = Join-Path $src "target\aarch64-linux-android\$Profile"
Info "产物（$outDir）"
foreach ($f in @('zloader', 'liblsposed_loader.so', 'libzloader_probe.so')) {
    $p = Join-Path $outDir $f
    if (Test-Path $p) {
        $hdr = [Io.File]::ReadAllBytes($p)
        $m = [BitConverter]::ToUInt16($hdr, 18)
        $arch = if ($m -eq 0xB7) { 'AArch64' } else { "0x{0:x}" -f $m }
        "    {0,-24} {1,10:N0} B  {2}" -f $f, (Get-Item $p).Length, $arch
    }
}
"    {0,-24} {1,10:N0} B  BPF" -f 'zloader-ebpf', (Get-Item $ebpfOut).Length

Write-Host "`n[*] 打模块 zip：python package_module.py --module module\stage1 ..." -ForegroundColor Green
