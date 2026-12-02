#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_src_b8_r2.py — 生成 v0.1-beta8-r2 源码包，并做「零明文口令 / 零密钥文件」强制断言。

与 beta5 那份的差别：
  * 直接在 D 盘工作树上跑（不再依赖 /workspace 的 artifact 目录）；
  * module/ 仍**从两个成品 zip 提取文本条目**，保证「源码包里的模块脚本」与
    「用户刷进去的那份」逐字节一致；
  * 新增 P1-A 强制断言：全包里 `androidStorePassword=` / `androidKeyPassword=`
    后方非空命中数必须为 0，`.jks` / `.keystore` / `.pass` 文件数必须为 0。
"""
import hashlib
import os
import re
import shutil
import sys
import time
import time
import zipfile

SRC = r"/workspace/build/ZLoader-Vega-Source-v0.1-beta8"
STAGE = r"/workspace/build/src-stage-b8-r2"
VER = "v0.1-beta8"
ROOTNAME = "ZLoader-Vega-Source-v0.1-beta8-r2"
OUT = r"/workspace/ZLoader-Vega-Source-v0.1-beta8-r2.zip"
ZIP_ZL = r"/workspace/ZLoader-Vega-v0.1-beta8.zip"
ZIP_VZ = r"/workspace/Vector-ZD-v0.1-beta8.zip"  # beta8 成品（Vector-ZD 已升级到 1002）

BIN_EXT = (".apk", ".dex", ".so", ".img", ".jar", ".sha256", ".zip", ".aab")


def skip_vector(rel):
    parts = re.split(r"[\\/]", rel)
    if parts[0] in (".git", ".gradle", ".kotlin", "build", ".idea"):
        return True
    if ".git" in parts:
        return True
    if "build" in parts or ".cxx" in parts:
        return True
    if parts[0] == "zygisk" and len(parts) > 1 and parts[1] == "release":
        return True
    if parts[-1] == "local.properties":
        return True
    if rel.endswith((".log", ".class", ".dex")):
        return True
    # 密钥材料一律不进源码包
    if rel.lower().endswith((".jks", ".keystore", ".pass", ".p12", ".bks")):
        return True
    return False


def skip_zloader(rel):
    parts = re.split(r"[\\/]", rel)
    if parts[0] == "target" or ".git" in parts:
        return True
    # scripts/pack_*.py 是 v1.0.x 时代的旧打包器，本次发版只用 tools/ 下的 b6 三支；
    # 它们内部带着旧署名常量（自身就是被扫描对象），一并剔除，保持红线扫描干净可读。
    if parts[0] == "scripts" and parts[-1].startswith("pack_") and parts[-1].endswith(".py"):
        return True
    if ".pre-" in os.path.basename(rel):
        return True
    if rel.lower().endswith((".jks", ".keystore", ".pass")):
        return True
    return False


def skip_third_party(rel):
    """N-7：third_party/aya 只排除 VCS 元数据与密钥材料，源码/许可证全部保留。"""
    parts = re.split(r"[\\/]", rel)
    if ".git" in parts or ".github" in parts:
        return True
    if rel.lower().endswith((".jks", ".keystore", ".pass", ".p12", ".bks")):
        return True
    return False


def copy_tree(src, dst, skip):
    n = size = 0
    for root, dirs, files in os.walk(src):
        # 排序：目录遍历顺序会决定 stage 里文件的"创建顺序"，而 NTFS 的 scandir 顺序
        # 跟着创建顺序走 —— 不排序的话同一个源码树每次打包出来的条目顺序都不同，
        # 哈希也就每次都不一样，无法复现。
        dirs.sort()
        rel_root = os.path.relpath(root, src)
        rel_root = "" if rel_root == "." else rel_root
        dirs[:] = [d for d in dirs if not skip(os.path.join(rel_root, d) if rel_root else d)]
        for f in files:
            rel = os.path.join(rel_root, f) if rel_root else f
            if skip(rel):
                continue
            s = os.path.join(root, f)
            if not os.path.isfile(s):
                continue
            d = os.path.join(dst, rel)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            shutil.copy2(s, d)
            n += 1
            size += os.path.getsize(d)
    return n, size


def extract_module(zip_path, dst, exe_hint=()):
    """从成品 zip 提取「文本层」：跳过 ELF 与已知二进制扩展名。"""
    n = size = 0
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            name = info.filename
            if name.endswith("/") or name.lower().endswith(BIN_EXT):
                continue
            data = z.read(name)
            if data[:4] == b"\x7fELF":
                continue
            d = os.path.join(dst, name)
            os.makedirs(os.path.dirname(d), exist_ok=True)
            with open(d, "wb") as fo:
                fo.write(data)
            n += 1
            size += len(data)
    return n, size


# ---------------- 0. 前置 ----------------
for p in (SRC, ZIP_ZL, ZIP_VZ):
    if not os.path.exists(p):
        print(f"!! 缺输入 {p}")
        sys.exit(1)

if os.path.exists(STAGE):
    shutil.rmtree(STAGE)
ROOT = os.path.join(STAGE, ROOTNAME)
os.makedirs(ROOT)

cnt = {}
# N-7：vendored aya 一并进包，源码包不再依赖构建机绝对路径
cnt["third_party/aya"] = copy_tree(
    os.path.join(SRC, "third_party/aya"),
    os.path.join(ROOT, "third_party/aya"),
    skip_third_party,
)
cnt["vector-zd"] = copy_tree(os.path.join(SRC, "vector-zd"), os.path.join(ROOT, "vector-zd"), skip_vector)
cnt["zloader"] = copy_tree(os.path.join(SRC, "zloader"), os.path.join(ROOT, "zloader"), skip_zloader)
cnt["module/zloader"] = extract_module(ZIP_ZL, os.path.join(ROOT, "module/zloader"))
cnt["module/vector-zd"] = copy_tree(os.path.join(SRC, "module/vector-zd"), os.path.join(ROOT, "module/vector-zd"), lambda rel: False)

os.makedirs(os.path.join(ROOT, "tools"), exist_ok=True)
n_t = s_t = 0
for f in ("pack_zl01b6.py", "pack_vz_b6.py", "pack_src_b6.py",
          "pack_src_b7.py", "pack_src_b8_r2.py", "gate_test_b6.py", "gate_test_b7_scope.py",
          "alive_test_b6.py", "verify_vz_pack.py", "build_vz.sh"):
    s = os.path.join(SRC, "tools", f)
    if os.path.exists(s):
        shutil.copy2(s, os.path.join(ROOT, "tools", f))
        n_t += 1
        s_t += os.path.getsize(s)
cnt["tools"] = (n_t, s_t)

readme = os.path.join(SRC, "README.md")
if os.path.exists(readme):
    shutil.copy2(readme, os.path.join(ROOT, "README.md"))
    cnt["README.md"] = (1, os.path.getsize(readme))

print(f"{'目录':<20}{'文件数':>8}{'原始体积':>14}")
for k, (n, s) in cnt.items():
    print(f"{k:<20}{n:>8}{s / 1048576:>12.2f} MB")
total_files = sum(1 for r, _, fs in os.walk(ROOT) for _ in fs)
total_size = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(ROOT) for f in fs)
print(f"{'合计':<20}{total_files:>8}{total_size / 1048576:>12.2f} MB")

# ---------------- 1. 写 zip ----------------
if os.path.exists(OUT):
    os.remove(OUT)
# 统一 mtime：module/ 那层是从成品 zip 解出来的，写入时间就是"现在"，
# 每次打包都不同 —— zip 的 date_time 跟着它走，哈希自然每次都不一。
# 这里把 stage 里所有文件的时间戳钉死，产物才可复现。
FIXED = time.mktime((2026, 12, 1, 12, 0, 0, 0, 0, -1))
for r, dirs, fs in os.walk(STAGE):
    for f in fs:
        os.utime(os.path.join(r, f), (FIXED, FIXED))

# 统一 mtime：module/ 那层是从成品 zip 解出来的，写入时间就是"现在"，
# 每次打包都不同 —— zip 的 date_time 跟着它走，哈希自然每次都不一。
# 这里把 stage 里所有文件的时间戳钉死，产物才可复现。
FIXED = time.mktime((2026, 12, 1, 12, 0, 0, 0, 0, -1))
for r, dirs, fs in os.walk(STAGE):
    for f in fs:
        os.utime(os.path.join(r, f), (FIXED, FIXED))

entries = []
for r, dirs, fs in os.walk(ROOT):
    dirs.sort()
    for f in sorted(fs):
        entries.append(os.path.join(r, f))
entries.sort(key=lambda p: os.path.relpath(p, STAGE).replace(os.sep, "/"))

with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for p in entries:
        z.write(p, os.path.relpath(p, STAGE).replace(os.sep, "/"))

print(f"\nOUT {OUT}  {os.path.getsize(OUT)} B")

# ---------------- 2. 强制断言 ----------------
print("=" * 78)
print(f"{ROOTNAME} · 源码包强制断言")
print("=" * 78)
fails = []


def check(name, ok):
    print(f"    {'OK ' if ok else 'BAD'} {name}")
    if not ok:
        fails.append(name)


z = zipfile.ZipFile(OUT)
names = [n for n in z.namelist() if not n.endswith("/")]

# [1] 零明文口令
# 只认任务书点名的那两个键：`androidStorePassword=` / `androidKeyPassword=`。
# 不把 `storePassword = storePw!!` 这类 Kotlin 赋值算进来 —— 那是把变量赋给签名配置，
# 不是口令；把它当命中会让这条断言永远无法通过，也就失去了守门的意义。
PW = re.compile(rb"(?m)^[ \t]*(androidStorePassword|androidKeyPassword)[ \t]*=[ \t]*([^\s#]+)")
# 附带一条独立判据：任何 "assword" 附近出现 32~64 位十六进制串，几乎只可能是密文/口令
PW_HEX = re.compile(rb"(?i)[\w.]*assword[^\n]{0,40}?\b[0-9a-f]{32,64}\b")
pw_hits = []
for n in names:
    data = z.read(n)
    if data[:4] == b"\x7fELF" or b"\0" in data[:4096]:
        continue
    for m in PW.finditer(data):
        pw_hits.append(f"{n}: {m.group(1).decode()}=<{len(m.group(2))} 字符>")
    for m in PW_HEX.finditer(data):
        pw_hits.append(f"{n}: 疑似密文 {m.group(0)[:60]!r}")
check(f"明文口令命中数 = {len(pw_hits)}（要求 0）", not pw_hits)
for h in pw_hits[:10]:
    print("      ", h)

# [2] 零密钥文件
key_files = [n for n in names if n.lower().endswith((".jks", ".keystore", ".pass", ".p12", ".bks"))]
check(f"密钥文件数 = {len(key_files)}（要求 0）", not key_files)

# [3] gradle.properties 键名保留且为空
gp = z.read(f"{ROOTNAME}/vector-zd/gradle.properties").decode("utf-8", "replace")
keys_ok = all(re.search(rf"(?m)^{k}=[ \t]*$", gp) for k in
              ("androidStoreFile", "androidStorePassword", "androidKeyAlias", "androidKeyPassword"))
check("gradle.properties 四个签名键保留且值为空", keys_ok)

# [4] build.gradle.kts 不再静默退化
bg = z.read(f"{ROOTNAME}/vector-zd/manager/build.gradle.kts").decode("utf-8", "replace")
check("Release 缺料即 GradleException", "throw GradleException(" in bg)
check("whenReady 拦截 release 任务", "gradle.taskGraph.whenReady" in bg)
check("口令取自环境变量", "ANDROID_STORE_PASSWORD" in bg and "ANDROID_KEY_PASSWORD" in bg)
check("不再有 signing with debug 静默分支", "signing with debug" not in bg)

# [5] module 文本与成品 zip 逐字节一致
mismatch = []
for zn, zp in (("module/zloader", ZIP_ZL),):
    with zipfile.ZipFile(zp) as zz:
        for info in zz.infolist():
            nm = info.filename
            if nm.endswith("/") or nm.lower().endswith(BIN_EXT):
                continue
            data = zz.read(nm)
            if data[:4] == b"\x7fELF":
                continue
            p = f"{ROOTNAME}/{zn}/{nm}"
            if p not in z.namelist() or z.read(p) != data:
                mismatch.append(p)
check(f"module 文本与成品 zip 一致（{len(mismatch)} 处不一致）", not mismatch)

# [5b] 双目录一致性 + Vector-ZD 成品逐文件比对
#      这一节是 v0.1-beta8 首次交付事故的直接补丁：当时 zipRelease 从
#      vector-zd/zygisk/module/ 取脚本，硬化版却只在 module/vector-zd/ 里，
#      而旧断言恰好只查了后者、也只比对了 module/zloader，于是三条修复全被回退
#      却仍然显示"通过"。现在两个目录必须逐字节相等，包内脚本必须等于这两份。
VZ_FILES = [
    "daemon", "cli", "customize.sh", "module.prop", "action.sh",
    "service.sh", "post-fs-data.sh", "sepolicy.rule", "system.prop", "uninstall.sh",
]
drift = []
for rel in VZ_FILES:
    a = os.path.join(SRC, "module/vector-zd", rel)
    b = os.path.join(SRC, "vector-zd/zygisk/module", rel)
    if os.path.isfile(a) and os.path.isfile(b) and open(a, "rb").read() != open(b, "rb").read():
        drift.append(rel)
check(f"打包模板与成品目录逐字节一致（{len(drift)} 处漂移）", not drift)

vz_bad = []
with zipfile.ZipFile(ZIP_VZ) as zz:
    for rel in VZ_FILES:
        p = f"{ROOTNAME}/module/vector-zd/{rel}"
        if p not in z.namelist() or z.read(p) != zz.read(rel):
            vz_bad.append(rel)
check(f"module/vector-zd 与成品包逐文件一致（{len(vz_bad)} 处不一致）", not vz_bad)

# 源码树里**两个**目录都要干净：只查 module/ 而漏掉 zygisk/module/ 正是上次的事故点
for base in ("module/vector-zd", "vector-zd/zygisk/module"):
    for rel in ("daemon", "cli"):
        p = f"{ROOTNAME}/{base}/{rel}"
        if p in z.namelist():
            body = z.read(p)
            check(f"{base}/{rel} 无 /data/local/tmp", b"/data/local/tmp" not in body)
    p = f"{ROOTNAME}/{base}/customize.sh"
    if p in z.namelist():
        cz_body = z.read(p).decode("utf-8", "replace")
        check(f"{base}/customize.sh 含 zip_has", "zip_has()" in cz_body)
check("tools/verify_vz_pack.py 随包", f"{ROOTNAME}/tools/verify_vz_pack.py" in z.namelist())
check("tools/build_vz.sh 随包", f"{ROOTNAME}/tools/build_vz.sh" in z.namelist())

# [6] P1-B 后门清零
for n in (f"{ROOTNAME}/module/vector-zd/daemon", f"{ROOTNAME}/module/vector-zd/cli"):
    body = z.read(n)
    check(f"{n} 无 /data/local/tmp", b"/data/local/tmp" not in body)

# [7] 品牌红线
bad_brand = []
for n in names:
    d = z.read(n)
    if b"Da" b"Diovo" in d:
        bad_brand.append(n)
    if (("\u65e0\u0020".encode() + b"Zygisk") in d) or (("\u65e0".encode() + b"Zygisk") in d):
        bad_brand.append(n + "(旧标语)")
check(f"品牌红线命中 = {len(bad_brand)}", not bad_brand)
for b in bad_brand[:10]:
    print("      ", b)

# [8] 版本一致性
check("module/zloader 版本 = v0.1-beta8", "version=v0.1-beta8" in z.read(f"{ROOTNAME}/module/zloader/module.prop").decode())
check("module/zloader versionCode=17", "versionCode=17" in z.read(f"{ROOTNAME}/module/zloader/module.prop").decode())
check("module/vector-zd 版本 = v0.1-beta8", "version=v0.1-beta8" in z.read(f"{ROOTNAME}/module/vector-zd/module.prop").decode())
check("module/vector-zd versionCode=1002", "versionCode=1002" in z.read(f"{ROOTNAME}/module/vector-zd/module.prop").decode())
vzbg = z.read(f"{ROOTNAME}/vector-zd/build.gradle.kts").decode("utf-8", "replace")
check("vector-zd build.gradle.kts versionCode 1002", 'providers.provider { "1002" }' in vzbg)
check("vector-zd build.gradle.kts versionName 0.1-beta8", '"0.1-beta8"' in vzbg)
zys = z.read(f"{ROOTNAME}/vector-zd/zygisk/module/module.prop").decode("utf-8", "replace")
check("打包模板 module.prop = 1002", "versionCode=1002" in zys)
check("设置页源码在包内", f"{ROOTNAME}/vector-zd/manager/src/main/kotlin/org/matrix/vector/manager/ui/screens/settings/SettingsScreen.kt" in z.namelist())
check("底栏标题 key 为 nav_settings", "nav_settings" in z.read(f"{ROOTNAME}/vector-zd/manager/src/main/res/values/strings.xml").decode("utf-8", "replace"))
rr = z.read(f"{ROOTNAME}/vector-zd/manager/src/main/kotlin/org/matrix/vector/manager/data/repository/RepoRepository.kt").decode("utf-8", "replace")
check("仓库源第一顺位为 backup", 'listOf("https://backup.modules.lsposed.org/"' in rr)

# [9] N-7：vendored aya 完整性（源码包脱离构建机绝对路径）
aya_prefix = f"{ROOTNAME}/third_party/aya/"
aya_files = [n for n in names if n.startswith(aya_prefix)]
check(f"third_party/aya 条目数 > 100（实际 {len(aya_files)}）", len(aya_files) > 100)
check("third_party/aya 含基准 commit 记录", "c302f83" in z.read(f"{aya_prefix}PATCHES.md").decode())
check("third_party/aya 含本地补丁", f"{aya_prefix}zloader-local.patch" in z.namelist())
check("third_party/aya 无 .git", not any("/.git/" in n for n in aya_files))

print()
print(f"SHA256 {hashlib.sha256(open(OUT, 'rb').read()).hexdigest()}")
print("=" * 78)
if fails:
    print(f"!! 失败 {len(fails)} 项：")
    for x in fails:
        print("   -", x)
    sys.exit(1)
print(f"{ROOTNAME} 源码包断言全部通过")
