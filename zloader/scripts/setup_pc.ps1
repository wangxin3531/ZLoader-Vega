# ============================================================
#  ZLoader 工具链一键安装（Windows 10/11）
#  用法（管理员 PowerShell）：
#    Set-ExecutionPolicy -Scope Process Bypass -Force
#    .\setup_pc.ps1
#  装完跑：.\setup_pc.ps1 -Verify
# ============================================================
param([switch]$Verify)

$ErrorActionPreference = "Stop"
function Info($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

function Have($exe){ return [bool](Get-Command $exe -ErrorAction SilentlyContinue) }

# ---------- 1. 基础工具 ----------
if (-not (Have winget)) {
  Warn "没有 winget，请先在 Microsoft Store 安装『应用安装程序』再重跑"
  exit 1
}

Info "安装 Git / VS Code / 7-Zip"
winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements --silent
winget install --id Microsoft.VisualStudioCode -e --accept-source-agreements --accept-package-agreements --silent
winget install --id 7zip.7zip -e --accept-source-agreements --accept-package-agreements --silent

# ---------- 2. JDK 17 ----------
Info "安装 JDK 17（Microsoft OpenJDK）"
winget install --id Microsoft.OpenJDK.17 -e --accept-source-agreements --accept-package-agreements --silent

$jdk = Get-ChildItem "C:\Program Files\Microsoft" -Directory -ErrorAction SilentlyContinue |
       Where-Object { $_.Name -like "jdk-17*" } | Select-Object -First 1
if ($jdk) {
  [Environment]::SetEnvironmentVariable("JAVA_HOME", $jdk.FullName, "User")
  Ok "JAVA_HOME=$($jdk.FullName)"
}

# ---------- 3. Android SDK + NDK ----------
$sdk = "$env:LOCALAPPDATA\Android\Sdk"
if (-not (Test-Path $sdk)) {
  Info "下载 Android commandline-tools"
  $zip = "$env:TEMP\cmdtools.zip"
  Invoke-WebRequest "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip" -OutFile $zip
  New-Item -ItemType Directory -Force -Path "$sdk\cmdline-tools" | Out-Null
  Expand-Archive $zip -DestinationPath "$sdk\cmdline-tools\tmp" -Force
  Move-Item "$sdk\cmdline-tools\tmp\cmdline-tools" "$sdk\cmdline-tools\latest" -Force
  Remove-Item "$sdk\cmdline-tools\tmp" -Recurse -Force -ErrorAction SilentlyContinue
}

[Environment]::SetEnvironmentVariable("ANDROID_HOME", $sdk, "User")
[Environment]::SetEnvironmentVariable("ANDROID_SDK_ROOT", $sdk, "User")
$env:ANDROID_HOME = $sdk

$sdkmanager = "$sdk\cmdline-tools\latest\bin\sdkmanager.bat"
if (Test-Path $sdkmanager) {
  Info "安装 platform-tools / platform 34 / build-tools 34 / NDK 26.1.10909125"
  & $sdkmanager --sdk_root=$sdk "platform-tools" "platforms;android-34" "build-tools;34.0.0" "ndk;26.1.10909125"
  $lic = "y`ny`ny`ny`ny`ny`ny`ny`n"
  $lic | & $sdkmanager --sdk_root=$sdk --licenses | Out-Null
} else {
  Warn "sdkmanager 没找到，Android SDK 需手动装"
}

# ---------- 4. Rust ----------
if (-not (Have rustc)) {
  Info "安装 Rust（rustup-init）"
  $ri = "$env:TEMP\rustup-init.exe"
  Invoke-WebRequest "https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe" -OutFile $ri
  & $ri -y --profile minimal --default-toolchain stable
}
$env:Path += ";$env:USERPROFILE\.cargo\bin"

# rustup 官方源在国内常超时 → 走 rsproxy 镜像
[Environment]::SetEnvironmentVariable("RUSTUP_DIST_SERVER","https://rsproxy.cn","User")
[Environment]::SetEnvironmentVariable("RUSTUP_UPDATE_ROOT","https://rsproxy.cn/rustup","User")
$env:RUSTUP_DIST_SERVER="https://rsproxy.cn"
$env:RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"

Info "添加工具链与目标"
# 锁定 nightly-2024-09-01：新版 nightly 改了 try 块的 From 语义，源码编译不过
rustup toolchain install nightly-2024-09-01 --profile minimal
rustup component add rust-src --toolchain nightly-2024-09-01
rustup target add aarch64-linux-android
rustup target add aarch64-linux-android --toolchain nightly-2024-09-01

# ---------- 5. cargo 国内镜像 ----------
$cargoCfg = "$env:USERPROFILE\.cargo\config.toml"
if (-not (Test-Path $cargoCfg)) {
  New-Item -ItemType Directory -Force -Path (Split-Path $cargoCfg) | Out-Null
  @"
[source.crates-io]
replace-with = "rsproxy-sparse"

[source.rsproxy-sparse]
registry = "sparse+https://rsproxy.cn/index/"

[net]
git-fetch-with-cli = true
"@ | Set-Content -Encoding UTF8 $cargoCfg
  Ok "写入 cargo 镜像：rsproxy.cn"
}

# ---------- 6. bpf-linker / aya 工具 ----------
Info "安装 bpf-linker（可能需要几分钟）"
cargo install bpf-linker --locked
Info "安装 cargo-ndk / cargo-xtask"
cargo install cargo-ndk --locked 2>$null
cargo install cargo-xtask 2>$null

# ---------- 7. Android 打包工具（编模块用）----------
Info "检查 aapt / d8 / apksigner"
$bt = "$sdk\build-tools\34.0.0"
foreach ($t in @("aapt.exe","d8.bat","apksigner.bat","zipalign.exe")) {
  if (Test-Path "$bt\$t") { Ok "$t 就绪" } else { Warn "$t 缺失（build-tools 34 未装好）" }
}

# ---------- 8. 验证 ----------
if ($Verify) {
  Write-Host "`n===== 环境检查 =====" -ForegroundColor Cyan
  rustc -V; cargo -V
  rustup target list --installed
  bpf-linker --version
  java -version 2>&1 | Select-Object -First 1
  Write-Host "ANDROID_HOME=$env:ANDROID_HOME"
  if (Test-Path "$sdk\ndk\26.1.10909125") { Ok "NDK 26.1.10909125 就绪" } else { Warn "NDK 未就绪" }
  if (Test-Path "$bt\aapt.exe") { Ok "build-tools 34 就绪" } else { Warn "build-tools 未就绪" }
}

Ok "完成。重开一个 PowerShell 让环境变量生效。"

# ---------- 9. 网络说明 ----------
Write-Host @"

[网络提示]
  · winget / JDK / Android SDK / LLVM  → 走微软与谷歌 CDN，国内一般可达
  · rustup                            → 已改用 rsproxy.cn 镜像
  · crates.io                         → 已改用 rsproxy.cn 镜像
  · GitHub（clone z-loader / KernelPatch）→ 国内常慢，建议开代理
     没代理时可用镜像：
       git clone https://ghproxy.net/https://github.com/Mufanc/z-loader.git
"@ -ForegroundColor Yellow

