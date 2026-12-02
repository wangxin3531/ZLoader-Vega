#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_vz_b6.py — Vector-ZD v0.1-beta6（红队 P1-B 收口）打包 + 静态验收。

只动脚本层，不动 APK：
  * daemon / cli —— 删除 /data/local/tmp/daemon.apk 调试后门，classpath 固定在模块目录；
  * module.prop —— v0.1-beta6 / 1001；
  * README.md —— 版本、安装说明与本次安全改动；
  * 以上四项重算 *.sha256。
daemon.apk / manager.apk 保持 beta4 的构建产物（本次没有重建 APK 的需求，也没有
可用的离线 Gradle 依赖缓存）：它们的内容与本次修复无关，字节不变即 sha256 不变。
纯离线，不碰设备、不跑 adb。
"""
import hashlib
import io
import os
import re
import subprocess
import sys
import zipfile

BASE = r"D:/workbuddy-all/deliverables/Vector-ZD-v0.1-beta4.zip"
VZ = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta6/module/vector-zd"
OUT = r"D:/workbuddy-all/deliverables/Vector-ZD-v0.1-beta6.zip"
VER = "v0.1-beta6"
VCODE = "1001"

EXEC = ("daemon", "cli", "action.sh", "customize.sh", "service.sh",
        "post-fs-data.sh", "uninstall.sh")

README = """# Vector-ZD v0.1-beta6

基于 Vector 源码构建（致谢 JingMatrix / Vector 及上游 LSPosed），适配 ZLoader-Vega
注入底座的 Xposed 实现。本分支的版本号与上游 `JingMatrix/Vector` 各自独立。

- 模块 ID：`vector_zd`
- 版本：`v0.1-beta6`（0.1 内测版第六迭代 · 安全收口）
- 版本码：`1001`
- 架构：`arm64-v8a` + `armeabi-v7a`（双架构）
- 依赖：KernelSU / APatch（Zygisk 形式加载），Android 14+ 64 位设备

## 本版（beta6）安全改动

- **移除 `daemon` / `cli` 的 `/data/local/tmp/daemon.apk` 调试入口**。
  旧实现优先加载该目录下的同名 APK，而该目录是 0771 `shell:shell` —— 任何
  `adb shell` 都能放一份替换包进去，重启后由 root 加载，等于把 root 执行权交给
  shell 用户。现在 classpath 只能是模块目录里的 `daemon.apk`，并去掉了随之附带的
  `-XjdwpProvider:adbconnection` 调试网关。
- `cli` 的模块目录名从上游遗留的 `zygisk_vector` 修正为 `vector_zd`。
- 源码仓库不再保存签名口令（`gradle.properties` 只留空键名），Release 构建
  拿不到 keystore 或口令时直接失败，不再静默退化为 debug 签名。

## 特性

- eBPF + ptrace 进程级注入白名单，作用域由 ZLoader 下发
- 64 位 `dex2oat` wrapper，作用域内 App 只关闭内联优化，
  不再改写全局 `dalvik.vm.dex2oat-flags`
- `daemon` 自带 PATH，KernelSU 下可直接 `resetprop` / `pgrep`
- `post-fs-data` 清锁 + `service.sh` 校验 cmdline，跨重启不再假死
- 系统信息卡片含「内核版本」，点击整行可复制（`uname -r` 原值）
- 日志默认 INFO 级，仅 `debug.flag` 存在时才升到 TRACE
- 离线构建：不检查、不拉取、不展示任何上游更新

## 安装

1. 在 KernelSU 中刷入本 zip，重启。
2. 打开管理器 `Vector-ZD`，为需要的 App 勾选作用域。
3. `logcat -s Vector` 应能看到 system_server 注入成功。

## 说明

本项目是基于 Vector（`JingMatrix/Vector`，上游承袭 LSPosed）源码构建的定制分支，
不是原版 LSPosed，也不宣称替代 Riru / LSPosed / Zygisk / Zygisk Next 的原生实现。
管理器不做任何联网更新检查，请以本项目发布的 zip 为准。
"""

fails = []


def log(*a):
    print(*a)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(name, ok, tag=""):
    log(f"    {'OK ' if ok else 'BAD'} {name}")
    if not ok:
        fails.append((tag + ":" if tag else "") + name)


# ---------------- 0. 前置 ----------------
log("[0] 输入检查")
for p in (BASE, f"{VZ}/daemon", f"{VZ}/cli", f"{VZ}/module.prop"):
    log(f"    {'OK ' if os.path.exists(p) else 'MISS'} {p}")
if not os.path.exists(BASE):
    sys.exit(1)

# ---------------- 1. 组装 ----------------
log("\n[1] 组装（基线 beta4 + 脚本层替换）")
base = zipfile.ZipFile(BASE)
new, order, attrs = {}, [], {}
for i in base.infolist():
    if i.filename.endswith("/"):
        continue
    new[i.filename] = base.read(i.filename)
    order.append(i.filename)
    attrs[i.filename] = i.external_attr

mp = open(f"{VZ}/module.prop", encoding="utf-8").read()
mp = re.sub(r"^version=.*$", f"version={VER}", mp, flags=re.M)
mp = re.sub(r"^versionCode=.*$", f"versionCode={VCODE}", mp, flags=re.M)

changed = {
    "daemon": open(f"{VZ}/daemon", "rb").read(),
    "cli": open(f"{VZ}/cli", "rb").read(),
    "module.prop": mp.encode(),
    "README.md": README.encode(),
}
for n, data in changed.items():
    if n not in new:
        order.append(n)
    new[n] = data
    new[n + ".sha256"] = (sha(data) + "  " + n + "\n").encode()
    if n + ".sha256" not in order:
        order.append(n + ".sha256")
log(f"    条目 {len(order)} 个（含 {sum(1 for x in order if x.endswith('.sha256'))} 个 .sha256）")

# ---------------- 2. 写 zip ----------------
log("\n[2] 写入 zip（daemon.apk 保持 STORED）")
if os.path.exists(OUT):
    os.remove(OUT)
with zipfile.ZipFile(OUT, "w") as z:
    for n in order:
        zi = zipfile.ZipInfo(n, date_time=(2026, 12, 1, 12, 0, 0))
        zi.compress_type = zipfile.ZIP_STORED if n == "daemon.apk" else zipfile.ZIP_DEFLATED
        a = attrs.get(n)
        zi.external_attr = a if a else ((0o100755 if n in EXEC else 0o100644) << 16)
        z.writestr(zi, new[n])

z = zipfile.ZipFile(OUT)
log(f"    体积 {os.path.getsize(OUT)} B")
log("=" * 78)
log(f"Vector-ZD {VER} · 打包与静态验收")
log("=" * 78)

# ---------------- 3. 验收 ----------------
log("[1] zip 完整性 / daemon.apk STORED")
tz = z.testzip()
dinfo = z.getinfo("daemon.apk")
check(f"条目 {len(z.infolist())} testzip={tz or 'OK'} STORED={dinfo.compress_type == zipfile.ZIP_STORED}",
      not tz and dinfo.compress_type == zipfile.ZIP_STORED)

log("\n[2] P1-B 后门清零")
for n in ("daemon", "cli"):
    body = new[n]
    check(f"{n} 无 /data/local/tmp/daemon.apk", b"/data/local/tmp/daemon.apk" not in body, "p1b")
    check(f"{n} 无 data/local/tmp 字样", b"/data/local/tmp" not in body, "p1b")
    check(f"{n} 无 jdwp 调试网关", b"-XjdwpProvider" not in body and b"Xrunjdwp" not in body, "p1b")
check("daemon classpath 固定模块目录", b'java_options="-Djava.class.path=$dir/daemon.apk"' in new["daemon"], "p1b")
check("cli 用 vector_zd", b"vector_zd/daemon.apk" in new["cli"], "p1b")
check("cli 无 zygisk_vector", b"zygisk_vector" not in new["cli"], "p1b")
check("daemon 保留 zygote 等待", b"/dev/socket/zygote" in new["daemon"], "reg")
check("daemon 保留 app_process 启动", b"org.matrix.vector.daemon.VectorDaemon" in new["daemon"], "reg")

log("\n[3] 脚本红线（LF / sh -n / 禁用词）")
FORBIDDEN = [r"\[:space:\]", r"sed\s+-i", r"read\s+-t\s+0"]
for n in ["daemon", "cli"] + [x for x in z.namelist() if x.endswith(".sh") and x not in ("daemon", "cli")]:
    d = z.read(n)
    t = d.decode("utf-8", "replace")
    bad = []
    if b"\r" in d:
        bad.append("CR")
    if subprocess.run(["bash", "-n", "-"], input=d, capture_output=True).returncode != 0:
        bad.append("sh-n")
    hits = [p for p in FORBIDDEN if re.search(p, t)]
    if hits:
        bad.append("禁词" + str(hits))
    check(f"{n:<26} {','.join(bad) or 'clean'}", not bad, "script")

log("\n[4] module.prop")
want = {"id": "vector_zd", "name": "Vector-ZD", "version": VER, "versionCode": VCODE,
        "author": "wangxin3531 / JingMatrix / LSPosed"}
ok = True
for k, v in want.items():
    if not re.search(rf"^{k}={re.escape(v)}$", mp, re.M):
        ok = False
        log(f"    BAD {k} != {v}")
check("module.prop 全字段", ok, "prop")
for line in mp.strip().splitlines():
    log(f"      {line}")

log("\n[5] .sha256 一致性")
bad = []
for n in order:
    if not n.endswith(".sha256"):
        continue
    tgt = n[:-7]
    if tgt not in new:
        continue
    if new[n].decode().split()[0] != sha(new[tgt]):
        bad.append(tgt)
check(f"{sum(1 for x in order if x.endswith('.sha256'))} 个 .sha256 全部匹配", not bad, "sha")

log("\n[6] 品牌红线")
blobs = [(n, v) for n, v in new.items() if not n.endswith(".sha256")]
brand_hits = []


def scan(label, blob):
    """查旧署名；APK 内部的签名证书（*.RSA 等）按任务书豁免。"""
    if b"Da" b"Diovo" not in blob:
        return
    if label.endswith(".apk"):
        try:
            az = zipfile.ZipFile(io.BytesIO(blob))
        except Exception:
            return
        for an in az.namelist():
            if an.upper().endswith((".RSA", ".DSA", ".EC", ".SF", ".MF")):
                continue
            if b"Da" b"Diovo" in az.read(an):
                brand_hits.append(f"{label}!{an}")
        return
    brand_hits.append(label)


for n, v in blobs:
    scan(n, v)
check(f"零旧署名（证书豁免）命中={brand_hits or '无'}", not brand_hits)
check("零旧标语", not any((("\u65e0\u0020".encode() + b"Zygisk") in v) or (("\u65e0".encode() + b"Zygisk") in v) for _, v in blobs))
check("README 写明 Vector 血统", "基于 Vector 源码构建" in README)
check("README 版本 beta6", "v0.1-beta6" in README)

print()
log(f"  => {OUT}  {os.path.getsize(OUT)}B  sha256={sha(open(OUT, 'rb').read())}")
log("=" * 78)
if fails:
    log(f"!! 失败 {len(fails)} 项：")
    for x in fails:
        log("   -", x)
    sys.exit(1)
log(f"Vector-ZD {VER} 全部验收通过")
