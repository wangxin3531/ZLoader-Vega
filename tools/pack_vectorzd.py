#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pack_vectorzd.py — 以既有 Vector-ZD 包为模板，替换重编产物并重算全部 sidecar。

用法：
  python3 pack_vectorzd.py <模板目录> <源码树根> <manager.apk> <daemon.apk> <输出zip>

做的事：
  1. 复制模板目录（含 20 个 .sha256）；
  2. 用源码树的 module/vector-zd/module.prop、以及新编的 manager.apk / daemon.apk 覆盖；
  3. 对包内每个非 .sha256 文件重算 sha256（只写 64 位小写哈希，不带文件名，和原包一致）；
  4. 断言 20/20 sidecar 全部校验通过；
  5. 按扩展名给权限位（.sh / cli / daemon 0755，其余 0644）。
"""
import hashlib
import os
import shutil
import stat
import sys
import zipfile

TEMPLATE, SRC, MANAGER_APK, DAEMON_APK, OUT = sys.argv[1:6]
WORK = OUT + ".d"

if os.path.exists(WORK):
    shutil.rmtree(WORK)
shutil.copytree(TEMPLATE, WORK)

shutil.copyfile(os.path.join(SRC, "module/vector-zd/module.prop"), os.path.join(WORK, "module.prop"))
shutil.copyfile(MANAGER_APK, os.path.join(WORK, "manager.apk"))
shutil.copyfile(DAEMON_APK, os.path.join(WORK, "daemon.apk"))

EXEC = {".sh"}
EXEC_NAMES = {"cli", "daemon"}


def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


targets = []
for root, _dirs, files in os.walk(WORK):
    for name in files:
        if name.endswith(".sha256"):
            continue
        targets.append(os.path.join(root, name))

for path in targets:
    side = path + ".sha256"
    with open(side, "w", newline="\n") as f:
        f.write(digest(path))
    os.chmod(side, 0o644)

if os.path.exists(OUT):
    os.remove(OUT)

with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for root, dirs, files in os.walk(WORK):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, WORK).replace(os.sep, "/")
            zi = zipfile.ZipInfo(rel, date_time=(2026, 12, 3, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            if name.endswith(".sh") or name in EXEC_NAMES:
                zi.external_attr = (stat.S_IFREG | 0o755) << 16
            else:
                zi.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(zi, open(full, "rb").read())

print(f"[*] wrote {OUT}  {os.path.getsize(OUT)} B  sha256={digest(OUT)}")

# ---- 校验 20/20 ----
z = zipfile.ZipFile(OUT)
sides = [n for n in z.namelist() if n.endswith(".sha256")]
bad = []
for side in sides:
    base = side[:-7]
    if base not in z.namelist():
        bad.append(f"{side}: 目标缺失")
        continue
    want = z.read(side).decode().strip()
    got = hashlib.sha256(z.read(base)).hexdigest()
    if want != got:
        bad.append(f"{side}: {want} != {got}")
print(f"[*] sidecar: {len(sides)} 个，全部目标存在且哈希一致" if not bad else f"[!] {bad}")
print("[*] all checks passed" if not bad else "[*] FAILED")
sys.exit(1 if bad else 0)
