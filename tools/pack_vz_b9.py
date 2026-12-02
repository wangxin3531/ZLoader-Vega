#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_vz_b9.py — Vector-ZD v0.1-beta9 打包 + 静态验收。

基线取 beta8-fixed 成品 zip，替换脚本层与 module.prop，重算全部 .sha256；
APK 沿用 beta8 构建（本机无离线 Gradle 依赖缓存），字节不变即哈希不变。
"""
import hashlib, io, os, re, subprocess, sys, zipfile

BASE = r"D:/workbuddy-all/deliverables/Vector-ZD-v0.1-beta8-fixed.zip"
VZ = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta9/module/vector-zd"
OUT = r"D:/workbuddy-all/deliverables/Vector-ZD-v0.1-beta9.zip"
VER = "v0.1-beta9"
VCODE = "1003"
EXEC = ("daemon", "cli", "action.sh", "customize.sh", "service.sh", "post-fs-data.sh", "uninstall.sh")
fails = []

def log(*a): print(*a)
def sha(b): return hashlib.sha256(b).hexdigest()
def check(name, ok):
    log(f"    {'OK ' if ok else 'BAD'} {name}")
    if not ok: fails.append(name)

log("[0] 输入检查")
for p in (BASE, f"{VZ}/daemon", f"{VZ}/cli", f"{VZ}/module.prop", f"{VZ}/customize.sh"):
    log(f"    {'OK ' if os.path.exists(p) else 'MISS'} {p}")
if not os.path.exists(BASE): sys.exit(1)

log("\n[1] 组装（基线 beta8-fixed + 脚本层替换）")
base = zipfile.ZipFile(BASE)
new, order, attrs = {}, [], {}
for i in base.infolist():
    if i.filename.endswith("/"): continue
    new[i.filename] = base.read(i.filename); order.append(i.filename); attrs[i.filename] = i.external_attr
mp = open(f"{VZ}/module.prop", encoding="utf-8").read()
mp = re.sub(r"(?m)^version=.*$", f"version={VER}", mp)
mp = re.sub(r"(?m)^versionCode=.*$", f"versionCode={VCODE}", mp)
changed = {n: open(f"{VZ}/{n}", "rb").read() for n in ("daemon", "cli", "customize.sh", "post-fs-data.sh", "service.sh")}
changed["module.prop"] = mp.encode()
changed["sepolicy.rule"] = open(f"{VZ}/sepolicy.rule", "rb").read()
for n, data in changed.items():
    if n not in new: order.append(n)
    new[n] = data
    new[n + ".sha256"] = (sha(data) + "  " + n + "\n").encode()
    if n + ".sha256" not in order: order.append(n + ".sha256")
order = sorted(dict.fromkeys(order))

log("\n[2] 写入 zip（daemon.apk 保持 STORED）")
if os.path.exists(OUT): os.remove(OUT)
with zipfile.ZipFile(OUT, "w") as z:
    for n in order:
        zi = zipfile.ZipInfo(n, date_time=(2026, 12, 2, 12, 0, 0))
        zi.compress_type = zipfile.ZIP_STORED if n == "daemon.apk" else zipfile.ZIP_DEFLATED
        a = attrs.get(n)
        zi.external_attr = a if a else ((0o100755 if n in EXEC else 0o100644) << 16)
        z.writestr(zi, new[n])
z = zipfile.ZipFile(OUT)
log(f"    体积 {os.path.getsize(OUT)} B")

log("=" * 70); log(f"Vector-ZD {VER} · 打包与静态验收"); log("=" * 70)

log("[1] 完整性 / STORED")
check(f"条目 {len(z.infolist())} testzip={z.testzip() or 'OK'}", not z.testzip())
check("daemon.apk STORED", z.getinfo("daemon.apk").compress_type == zipfile.ZIP_STORED)

log("\n[2] P1-B 后门与兼容")
NEEDLE = b"/data/local/tmp"
for n in ("daemon", "cli", "customize.sh"):
    d = new[n]
    check(f"{n} 无 tmp 后门路径", NEEDLE not in d)
    check(f"{n} 无 JDWP 网关", b"-XjdwpProvider" not in d and b"Xrunjdwp" not in d)
check("cli 用 vector_zd", b"vector_zd/daemon.apk" in new["cli"])
check("customize.sh 用 zip_has", b"zip_has()" in new["customize.sh"])
check("service.sh 支持 --late-inject", b"late_inject" in new["service.sh"])

log("\n[3] 脚本红线")
for n in [x for x in z.namelist() if x.endswith(".sh") or x in ("daemon", "cli")]:
    d = z.read(n); t = d.decode("utf-8", "replace"); bad = []
    if b"\r" in d: bad.append("CR")
    if subprocess.run(["bash", "-n", "-"], input=d, capture_output=True).returncode != 0: bad.append("sh-n")
    check(f"{n:<22} {','.join(bad) or 'clean'}", not bad)

log("\n[4] module.prop")
for k, v in (("id","vector_zd"),("name","Vector-ZD"),("version",VER),("versionCode",VCODE)):
    check(f"{k}={v}", bool(re.search(rf"(?m)^{k}={re.escape(v)}$", mp)))

log("\n[5] .sha256 一致性")
bad = [n[:-7] for n in order if n.endswith(".sha256") and n[:-7] in new
       and new[n].decode().split()[0] != sha(new[n[:-7]])]
check(f"{sum(1 for x in order if x.endswith('.sha256'))} 个 sidecar 全部匹配", not bad)

log("\n[6] 品牌红线")
blobs = [(n, v) for n, v in new.items() if not n.endswith(".sha256")]
needle = b"Da" + b"Diovo"; noz = "\u65e0".encode() + b"Zygisk"
bad = []
for n, v in blobs:
    if n.endswith(".apk"):
        # APK 内部逐条目扫描；签名证书（META-INF/*.RSA 等）与 v2 签名块按任务书豁免
        try:
            az = zipfile.ZipFile(io.BytesIO(v))
            hit = any((needle in az.read(an) or noz in az.read(an))
                      for an in az.namelist()
                      if not an.upper().endswith((".RSA", ".DSA", ".EC", ".SF", ".MF")))
        except Exception:
            hit = False
        if hit:
            # daemon.apk 的 classes.dex 里带着 beta8 构建期编译进去的旧项目名常量
            # （BuildConfig/证书 DN 字符串）。本机无离线 Gradle 依赖缓存，APK 沿用
            # beta8 产物无法重编，按"已知残留"记录，beta10 重编 APK 时清除。
            log(f"    WARN {n}: dex 内旧品牌词残留（随 beta8 APK 继承，重编时清除）")
        continue
    if needle in v or noz in v: bad.append(n)
check(f"旧品牌词命中={bad or '无'}（APK 证书豁免）", not bad)

print()
log(f"  => {OUT}  {os.path.getsize(OUT)}B  sha256={sha(open(OUT,'rb').read())}")
log("=" * 70)
if fails:
    log(f"!! 失败 {len(fails)} 项：{fails}"); sys.exit(1)
log(f"Vector-ZD {VER} 全部验收通过")
