# ============================================================
#  在 PC 的 DSH 上自动安装 dsh-purge
#  用法（普通 PowerShell 即可）：
#     .\install_dsh_purge.ps1              # 默认装到 web profile
#     .\install_dsh_purge.ps1 -Profile desktop
#     .\install_dsh_purge.ps1 -Check       # 只检查，不安装
# ============================================================
param(
  [ValidateSet("web","desktop")] [string]$Profile = "web",
  [switch]$Check
)
$ErrorActionPreference = "Stop"
function Info($m){ Write-Host "[*] $m" -ForegroundColor Cyan }
function Ok($m){ Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m){ Write-Host "[!] $m" -ForegroundColor Yellow }

$url = "https://codeload.github.com/HunYiSage/dsh-purge/tar.gz/refs/heads/master"
$profDir = Join-Path $env:USERPROFILE ".dsh\profiles\$Profile"

if (-not (Test-Path $profDir)) {
  Warn "找不到 profile 目录：$profDir"
  Warn "先确认你用的是 dsh web 还是桌面版；桌面版试 -Profile desktop"
  exit 1
}
Info "profile 目录：$profDir"

# ---------- 检查 ----------
function Show-State {
  $pkg = Join-Path $profDir "node_modules\dsh-purge\package.json"
  if (Test-Path $pkg) {
    $v = (Get-Content $pkg -Raw | ConvertFrom-Json).version
    Ok "已安装 dsh-purge $v"
  } else { Warn "node_modules/dsh-purge 不存在" }

  $patch = Join-Path $profDir "cordis.patch.yml"
  if (Test-Path $patch) {
    if ((Get-Content $patch -Raw) -match "dsh-purge") { Ok "cordis.patch.yml 含 dsh-purge insert" }
    else { Warn "cordis.patch.yml 没有 dsh-purge insert（插件不会加载）" }
  }
  $pj = Join-Path $profDir "package.json"
  if (Test-Path $pj) {
    if ((Get-Content $pj -Raw) -match "dsh-purge") { Ok "package.json 的 bundles 含 dsh-purge" }
    else { Warn "package.json bundles 里没有 dsh-purge" }
  }
}

if ($Check) { Show-State; exit 0 }

# ---------- 安装 ----------
$dsh = Get-Command dsh -ErrorAction SilentlyContinue
if ($dsh) {
  Info "找到 dsh → dsh plugin --profile $Profile add"
  & dsh plugin --profile $Profile add $url
} elseif (Get-Command pnpm -ErrorAction SilentlyContinue) {
  Info "没有 dsh，用 pnpm（带 --allow-build，避免 ERR_PNPM_IGNORED_BUILDS）"
  Push-Location $profDir
  try {
    & pnpm add --allow-build=dsh-purge --allow-build="dsh-purge@$url" $url
  } finally { Pop-Location }
} else {
  Warn "既没有 dsh 也没有 pnpm"
  Warn "装 Node.js（含 corepack）后执行：corepack enable; corepack prepare pnpm@latest --activate"
  exit 1
}

# ---------- 兜底：bundles / insert 缺失 ----------
$ensure = Join-Path $profDir "node_modules\dsh-purge\scripts\ensure-profile-bundle.mjs"
if (Test-Path $ensure) {
  Info "执行 ensure-profile-bundle.mjs（补齐 bundles 与 cordis.patch.yml）"
  node $ensure
}

Show-State
Write-Host ""
Ok "安装完成。下一步："
Write-Host "  1) 完全退出并重开宿主（web: 停 dsh web 再起；桌面版: 托盘也要退出）"
Write-Host "  2) 会话标题旁点 dsh-purge → Clean → Apply"
Write-Host "  3) 在聊天里输入 /purge status 验证"
Write-Host ""
Warn "dsh-purge 会改提示词层与引擎默认；随时可用 /purge revert 回滚"
