<#
  verify_device.ps1 — 上机前置自检（只读，不改手机任何东西）

  在做阶段 1 之前先跑这个，把"一定会失败"的情况提前排掉：
    1. adb 能不能看到设备、有没有授权
    2. 工单第 0 节的硬性前提（内核 >= 5.10 / BTF / bpf 权限）
    3. root 与模块列表（会不会双注入）
    4. **风险 #1**：设备上 libandroid_runtime.so 里到底有没有那个写死的 SpecializeCommon 符号
       —— monitor.rs:230 把 mangled name 硬编码了，MTK 定制可能内联掉，这条不查就是盲刷

  用法：
    powershell -ExecutionPolicy Bypass -File verify_device.ps1
#>
param([string]$Serial = '')

function Sec($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "  [OK]   $m" -ForegroundColor Green }
function Bad($m)  { Write-Host "  [FAIL] $m" -ForegroundColor Red }
function Warn($m) { Write-Host "  [WARN] $m" -ForegroundColor Yellow }

$tc = if ($env:ZL_TC) { $env:ZL_TC } else { Join-Path $HOME 'zloader-tc' }
$adbCmd = Get-Command adb -ErrorAction SilentlyContinue
if ($adbCmd) { $adb = $adbCmd.Source } else { $adb = Join-Path $tc 'platform-tools\adb.exe' }
$llvm = Join-Path $tc 'android-ndk-r26d\toolchains\llvm\prebuilt\windows-x86_64\bin'
$nm  = Join-Path $llvm 'llvm-nm.exe'
$re  = Join-Path $llvm 'llvm-readelf.exe'
foreach ($p in @($nm, $re)) { if (-not (Test-Path $p)) { throw "缺工具: $p" } }
if (-not (Test-Path $adb)) { throw "缺工具: $adb" }

# adb 输出在 Windows 上带 \r，第一行是 "List of devices attached"，逐行 Trim 再匹配。
# 注意：筛出来只有一台时 PowerShell 会退化成标量，必须 @() 包住再取下标。
if ($Serial) {
    $Serial = $Serial.Trim()
} else {
    $found = @((& $adb devices) | ForEach-Object { $_.Trim() } |
               Where-Object { $_ -match '^\S+\s+device$' } |
               ForEach-Object { ($_ -split '\s+')[0] })
    $Serial = if ($found.Count -gt 0) { $found[0] } else { $null }
}
if (-not $Serial) {
    Bad 'adb 看不到已授权的设备'
    Write-Host '    → 开发者选项里打开「USB 调试」；插上后通知栏选「文件传输/MTP」'
    Write-Host '    → 手机上点「允许 USB 调试」（勾"一律允许"）'
    Write-Host '    → 换数据线 / 换直连主板的 USB 口'
    exit 1
}
Ok "设备: $Serial"

function Sh($cmd) {
    $o = & $adb -s $Serial shell $cmd 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $o) { return $null }
    return (($o | Out-String).Trim())
}
function Su($cmd) {
    $o = & $adb -s $Serial shell "su -c `"$cmd`"" 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $o) { return $null }
    return (($o | Out-String).Trim())
}

# ---- 1. 基本信息 ----
Sec '设备信息'
$model = Sh 'getprop ro.product.model'
$soc   = Sh 'getprop ro.soc.model'
$sdk   = Sh 'getprop ro.build.version.sdk'
$abi   = Sh 'getprop ro.product.cpu.abi'
$krel  = Sh 'uname -r'
Write-Host "  机型=$model  SoC=$soc  SDK=$sdk  ABI=$abi"
Write-Host "  内核=$krel"

# ---- 2. 硬性前提 ----
Sec '工单第 0 节：硬性前提'
if ($krel -and $krel -match '^(\d+)\.(\d+)') {
    $maj = [int]$matches[1]; $min = [int]$matches[2]
    if ($maj -gt 5 -or ($maj -eq 5 -and $min -ge 10)) { Ok "内核 $maj.$min >= 5.10" }
    else { Bad "内核 $maj.$min < 5.10 —— 工单说不做" }
} else { Warn "内核版本读不到" }

$btfSize = Su 'stat -c %s /sys/kernel/btf/vmlinux 2>/dev/null'
if (-not $btfSize) { $btfSize = Sh 'stat -c %s /sys/kernel/btf/vmlinux 2>/dev/null' }
if ($btfSize -match '^\d+$' -and [int64]$btfSize -gt 0) { Ok "BTF: $btfSize 字节" }
else { Bad '没有 /sys/kernel/btf/vmlinux，aya CO-RE 起不来' }

$ubpf = Sh 'cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null'
Write-Host "  unprivileged_bpf_disabled = $ubpf  （我们是 root，这条影响不大）"

# ---- 3. root 与模块 ----
Sec 'Root 与现有模块'
$who = Su 'id'
if ($who -and $who -match 'uid=0') { Ok "root 可用: $who" } else { Bad "su 不可用: $who" }

$modsRaw = Su 'ls /data/adb/modules'
$mods = @(); if ($modsRaw) { $mods = $modsRaw -split "[`r`n]+" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() } }
Write-Host "  已装模块: $($mods -join ', ')"
foreach ($m in @('zygisk_lsposed', 'zygisksu', 'hma_oss_zygisk', 'zloader_probe')) {
    if ($mods -contains $m) {
        $st = Su "test -e /data/adb/modules/$m/disable && echo disabled || echo enabled"
        if ($m -eq 'zloader_probe') { Warn "$m 已存在（$st）—— 重复刷入前先卸掉" }
        elseif ($st -eq 'enabled')  { Warn "$m 在启用中 —— 会双注入，刷之前先 touch disable" }
        else                        { Ok "$m 已禁用" }
    }
}

# ---- 4. 目标 App ----
Sec '注入目标'
$pkg  = 'com.dadi.whaleui'
$path = Sh "pm path $pkg"
if ($path -and $path -match '^package:') {
    Ok "$pkg 已安装"
    Write-Host "  $path"
    $cpuAbi = Sh "dumpsys package $pkg | grep primaryCpuAbi"
    if ($cpuAbi) { Write-Host "  $cpuAbi" }
    $is64 = Sh "dumpsys package $pkg | grep -c 'arm64'"
    if ($is64 -and [int]$is64 -eq 0) { Warn '看起来不是 64 位：当前 loader 只注入 64 位进程（阶段 3 才做 32 位）' }
} else { Warn "$pkg 没装（阶段 1 要注入它）" }

# ---- 5. 风险 #1：SpecializeCommon 符号 ----
Sec '风险 #1：libandroid_runtime.so 里的 SpecializeCommon'
$tmp = Join-Path $env:TEMP 'libandroid_runtime.so'
Remove-Item $tmp -ErrorAction SilentlyContinue

& $adb -s $Serial pull /system/lib64/libandroid_runtime.so $tmp 2>$null | Out-Null
if ((Test-Path $tmp) -and (Get-Item $tmp).Length -lt 1024) { Remove-Item $tmp -Force }

if (-not (Test-Path $tmp)) {
    # shell 读不了 /system 时走 root：把文件 cat 到 sdcard 再 pull
    $r = Su "cat /system/lib64/libandroid_runtime.so > /data/local/tmp/lar.so"
    & $adb -s $Serial pull /data/local/tmp/lar.so $tmp 2>$null | Out-Null
    Su "rm -f /data/local/tmp/lar.so" | Out-Null
}

if ((Test-Path $tmp) -and (Get-Item $tmp).Length -gt 1024) {
    Write-Host "  已拉到本地: $((Get-Item $tmp).Length) 字节"
    $hit = @(& $nm $tmp 2>$null | Select-String 'SpecializeCommon')
    if ($hit.Count -eq 0) { $hit = @(& $nm -D $tmp 2>$null | Select-String 'SpecializeCommon') }

    if ($hit.Count -gt 0) {
        Ok '符号在（loader 走 .symtab 这条路能过）'
        $hit | Select-Object -First 3 | ForEach-Object { Write-Host "    $($_.Line.Trim())" }
        $name = ($hit[0].Line -split '\s+')[-1]
        $expect = '_ZN12_GLOBAL__N_116SpecializeCommonE'
        if ($name.StartsWith($expect)) { Ok "前缀与 monitor.rs:230 写死的完全一致" }
        else { Bad "名字对不上！源码里是 $expect…，这台机上是 $name" }
    } else {
        Bad '符号表里没有 SpecializeCommon'
        $dbg = @(& $re -S $tmp 2>$null | Select-String 'gnu_debugdata')
        if ($dbg.Count -gt 0) { Warn '有 .gnu_debugdata，loader 会回退去解它（symbols.rs:89-96），可能仍能成' }
        else { Bad '也没有 .gnu_debugdata → resolve_for_uprobe 必定失败，阶段 1 会卡在启动' }
    }
} else { Warn '拉不到 /system/lib64/libandroid_runtime.so，这一项跳过（上机看日志）' }

Sec '结论'
Write-Host '  没有 [FAIL] 就可以刷：'
Write-Host '    adb push dist\ZLoader-Probe-v0.1.0-stage1-debug.zip /data/local/tmp/'
Write-Host '    adb shell su -c "ksud module install /data/local/tmp/ZLoader-Probe-v0.1.0-stage1-debug.zip"'
Write-Host '    adb reboot'
