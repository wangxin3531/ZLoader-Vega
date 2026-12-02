# LSPosed 1.9.2(7181) 注入件准备（Windows）
# 用法： .\prep_lsposed_192.ps1 -ModuleDir .\module
param([string]$ModuleDir = ".\module")
$ErrorActionPreference = "Stop"
$ver="1.9.2"; $code="7024"  # 官方发布只有 7024；7181 为内测版，需自备 zip
$url="https://github.com/LSPosed/LSPosed/releases/download/v$ver/LSPosed-v$ver-$code-zygisk-release.zip"
$tmp=Join-Path $env:TEMP ("lsp_"+[guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
$zip=Join-Path $tmp "lsp.zip"

Write-Host "[*] 下载 LSPosed v$ver-$code" -ForegroundColor Cyan
Invoke-WebRequest $url -OutFile $zip
Expand-Archive $zip -DestinationPath (Join-Path $tmp "x") -Force

$lib = Get-ChildItem -Recurse (Join-Path $tmp "x") -Filter "libpreload64.so" | Select-Object -First 1
$dex = Get-ChildItem -Recurse (Join-Path $tmp "x") -Filter "framework.dex"   | Select-Object -First 1
if (-not $lib) { throw "没找到 libpreload64.so" }
if (-not $dex) { throw "没找到 framework.dex" }

$dst = Join-Path $ModuleDir "extras\lsposed"
New-Item -ItemType Directory -Force -Path $dst | Out-Null
Copy-Item $lib.FullName (Join-Path $dst "liblsposed.so") -Force
Copy-Item $dex.FullName (Join-Path $dst "framework.dex") -Force
Get-ChildItem (Join-Path $tmp "x") -Filter "daemon.apk" -Recurse |
  Select-Object -First 1 | ForEach-Object { Copy-Item $_.FullName (Join-Path $dst "daemon.apk") -Force }

Write-Host "[+] 已放入 $dst" -ForegroundColor Green
Get-ChildItem $dst | Format-Table Name,Length
Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
