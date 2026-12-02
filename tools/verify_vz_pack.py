#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_vz_pack.py — Vector-ZD 发布包硬性验收闸门（防回退）

用法：
    python3 tools/verify_vz_pack.py <release.zip> [--src <源码树根>]

为什么会有这个脚本
------------------
v0.1-beta8 第一次交付时，`zipRelease` 从 `vector-zd/zygisk/module/` 取脚本，
而这三份脚本仍是上游原版；硬化版却躺在另一个目录 `module/vector-zd/` 里。
结果包内 `daemon` / `cli` / `customize.sh` 把三条既有修复全部回退：
  1) P1-B：`/data/local/tmp/daemon.apk` 调试后门（root 执行权可被 shell 用户劫持）
  2) cli 里上游遗留的模块目录名 `zygisk_vector`（本模块是 `vector_zd`，永远命中不了）
  3) BusyBox `unzip -l` 在 0 匹配时也返回 0 导致的兼容修复 `zip_has()`

当时的自检是 `grep /data/local/tmp module/vector-zd/daemon` —— 查的是"正确的那份"，
而打包吃的是"错误的那份"。**查错对象比不查更危险**，因为它会给出通过的假象。
所以本脚本只认最终 zip 的字节，外加双目录一致性，不再相信任何单点 grep。

退出码：0 全通过；1 有任一 BAD。
"""

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

PASS = []
FAIL = []

CERT_SHA256 = "80778d1080e48239a2044785b651ff0f37f52a2a30b5429e97faeb7fa2afac26"
# 允许出现旧模块名的唯一位置：安装时清理旧框架的 OLD_MOD 列表
OLD_MOD_LINE = re.compile(r"^for OLD_MOD in .*zygisk_vector.*;\s*do\s*$")

SHELL_FILES = [
    "daemon",
    "cli",
    "customize.sh",
    "action.sh",
    "service.sh",
    "post-fs-data.sh",
    "uninstall.sh",
    "META-INF/com/google/android/update-binary",
]


def ok(name, detail=""):
    PASS.append((name, detail))


def bad(name, detail=""):
    FAIL.append((name, detail))


def check(cond, name, detail=""):
    ok(name, detail) if cond else bad(name, detail)
    return cond


def text(z, name):
    try:
        return z.read(name).decode("utf-8", "replace")
    except KeyError:
        return None


def body_lines(s):
    """去掉整行注释，返回真正会被执行的代码行（含行号）。"""
    out = []
    for i, line in enumerate(s.splitlines(), 1):
        st = line.strip()
        if not st or st.startswith("#"):
            continue
        out.append((i, line))
    return out


def main():
    if len(sys.argv) < 2:
        print("用法: python3 tools/verify_vz_pack.py <release.zip> [--src <源码树根>]")
        return 2
    zpath = sys.argv[1]
    src = None
    if "--src" in sys.argv:
        src = sys.argv[sys.argv.index("--src") + 1]

    if not os.path.isfile(zpath):
        print("找不到包: %s" % zpath)
        return 2

    with zipfile.ZipFile(zpath) as z:
        names = z.namelist()

        # ---------- 1. 结构 ----------
        required = [
            "module.prop",
            "manager.apk",
            "daemon.apk",
            "daemon",
            "cli",
            "customize.sh",
            "service.sh",
            "post-fs-data.sh",
            "action.sh",
            "uninstall.sh",
            "sepolicy.rule",
            "system.prop",
            "META-INF/com/google/android/update-binary",
            "META-INF/com/google/android/updater-script",
        ]
        missing = [n for n in required if n not in names]
        check(not missing, "必需条目齐全", "缺: %s" % missing if missing else "%d 项" % len(required))

        # ---------- 2. 自校验哈希 ----------
        hash_bad = []
        for n in names:
            if not n.endswith(".sha256"):
                continue
            target = n[: -len(".sha256")]
            if target not in names:
                hash_bad.append("%s 无对应文件" % n)
                continue
            calc = __import__("hashlib").sha256(z.read(target)).hexdigest()
            decl = z.read(n).decode("ascii", "replace").split()[0].strip()
            if calc != decl:
                hash_bad.append(target)
        check(not hash_bad, "包内 sha256 自校验", "不一致: %s" % hash_bad[:4] if hash_bad else "全部一致")

        # ---------- 3. 脚本内容红线 ----------
        bodies = {}
        for n in SHELL_FILES:
            t = text(z, n)
            if t is not None:
                bodies[n] = t

        # 3.1 任何脚本都不得出现 /data/local/tmp
        tmp_hits = []
        for n, t in bodies.items():
            for ln, line in body_lines(t):
                if "/data/local/tmp" in line:
                    tmp_hits.append("%s:%d" % (n, ln))
        check(not tmp_hits, "P1-B 无 /data/local/tmp 引用", str(tmp_hits) if tmp_hits else "0 命中")

        # 3.2 daemon/cli 不得有 JDWP 调试网关
        jdwp_hits = []
        for n in ("daemon", "cli"):
            t = bodies.get(n, "")
            for ln, line in body_lines(t):
                if re.search(r"jdwp|debuggable|Xrunjdwp", line, re.I):
                    jdwp_hits.append("%s:%d" % (n, ln))
        check(not jdwp_hits, "P1-B 无 JDWP 网关", str(jdwp_hits) if jdwp_hits else "0 命中")

        # 3.3 daemon 的 classpath 只认模块目录
        d = bodies.get("daemon", "")
        d_code = "\n".join(l for _, l in body_lines(d))
        check(
            re.search(r'java_options="-Djava\.class\.path=\$dir/daemon\.apk"', d_code) is not None
            and "$tmpDaemonApk" not in d_code,
            "daemon classpath 固定为 $dir/daemon.apk",
        )

        # 3.4 cli 用 vector_zd，旧名只允许出现在 OLD_MOD 清理行
        c = bodies.get("cli", "")
        c_code = "\n".join(l for _, l in body_lines(c))
        check("vector_zd/daemon.apk" in c_code, "cli 模块目录名为 vector_zd")
        check(not re.search(r'DEXDIR/zygisk_vector"', c_code), "cli 不按 zygisk_vector 探测")

        cz = bodies.get("customize.sh", "")
        stray = []
        for ln, line in body_lines(cz):
            if "zygisk_vector" in line and not OLD_MOD_LINE.match(line.strip()):
                stray.append("customize.sh:%d" % ln)
        check(not stray, "旧模块名仅用于 OLD_MOD 清理", str(stray) if stray else "仅 1 处清理行")

        # 3.5 BusyBox unzip -l 兼容：必须定义 zip_has，且可选项都走它
        has_fn = re.search(r"^\s*zip_has\(\)\s*\{", cz, re.M) is not None
        check(has_fn, "customize.sh 定义 zip_has()")
        raw_unzip_test = []
        for ln, line in body_lines(cz):
            if re.match(r"\s*if\s+unzip\s+-l\s+", line):
                raw_unzip_test.append("customize.sh:%d" % ln)
        check(not raw_unzip_test, "无裸 `if unzip -l` 判存", str(raw_unzip_test) if raw_unzip_test else "0 命中")
        uses = len(re.findall(r"if\s+zip_has\s+", cz))
        check(uses >= 2, "可选条目均用 zip_has", "%d 处" % uses)

        # 3.6 其它通用红线
        other = []
        for n, t in bodies.items():
            for ln, line in body_lines(t):
                if re.search(r"\bsetenforce\s+0\b|chmod\s+777\b|chmod\s+-R\s+777\b", line):
                    other.append("%s:%d" % (n, ln))
        check(not other, "无 setenforce 0 / 777", str(other) if other else "0 命中")

        # ---------- 4. 版本 ----------
        prop = text(z, "module.prop") or ""
        check("id=vector_zd" in prop, "module.prop id=vector_zd")
        check("version=v0.1-beta9" in prop, "module.prop version=v0.1-beta9")
        check("versionCode=1003" in prop, "module.prop versionCode=1002")

        # ---------- 5. 双目录一致性（本次事故的直接防线）----------
        if src:
            pairs = [
                ("daemon", "daemon"),
                ("cli", "cli"),
                ("customize.sh", "customize.sh"),
                ("module.prop", "module.prop"),
                ("action.sh", "action.sh"),
                ("service.sh", "service.sh"),
                ("post-fs-data.sh", "post-fs-data.sh"),
                ("sepolicy.rule", "sepolicy.rule"),
                ("system.prop", "system.prop"),
                ("uninstall.sh", "uninstall.sh"),
            ]
            drift = []
            for rel, _ in pairs:
                a = os.path.join(src, "module/vector-zd", rel)
                b = os.path.join(src, "vector-zd/zygisk/module", rel)
                if not (os.path.isfile(a) and os.path.isfile(b)):
                    continue
                if open(a, "rb").read() != open(b, "rb").read():
                    drift.append(rel)
            check(
                not drift,
                "打包模板与成品目录逐字节一致",
                "漂移: %s" % drift if drift else "%d 个文件" % len(pairs),
            )

            # 包内脚本必须等于源码树里的那一份（防止"改了源码但包是旧的"）
            stale = []
            for rel, _ in pairs:
                p = os.path.join(src, "vector-zd/zygisk/module", rel)
                if not os.path.isfile(p) or rel not in names:
                    continue
                if z.read(rel) != open(p, "rb").read():
                    stale.append(rel)
            check(not stale, "包内脚本与源码树同步", "不一致: %s" % stale if stale else "同步")

    # ---------- 6. APK 版本与签名（需要 SDK 工具，缺失则跳过并标注）----------
    tmpd = tempfile.mkdtemp(prefix="vzverify_")
    try:
        with zipfile.ZipFile(zpath) as z:
            z.extract("manager.apk", tmpd)
        apk = os.path.join(tmpd, "manager.apk")
        sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or "/opt/android-sdk"
        aapt2 = os.path.join(sdk, "build-tools/37.0.0/aapt2")
        if not os.path.isfile(aapt2): aapt2 = aapt2 + ".exe"
        apksigner = os.path.join(sdk, "build-tools/37.0.0/apksigner")
        if not os.path.isfile(apksigner): apksigner = apksigner + ".bat"
        env = dict(os.environ)
        env.setdefault("JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64")
        env["PATH"] = os.path.join(env["JAVA_HOME"], "bin") + ":" + env.get("PATH", "")

        if os.path.isfile(aapt2):
            r = subprocess.run([aapt2, "dump", "badging", apk], capture_output=True, text=True)
            first = (r.stdout or "").splitlines()[0] if r.stdout else ""
            check("versionCode='1003'" in first, "manager.apk versionCode=1003")
            check("versionName='0.1-beta9'" in first, "manager.apk versionName=0.1-beta9")
        else:
            bad("manager.apk badging", "aapt2 缺失，未验证")

        if os.path.isfile(apksigner):
            r = subprocess.run(
                [apksigner, "verify", "--print-certs", apk], capture_output=True, text=True, env=env
            )
            if r.returncode != 0:
                bad("apksigner verify", (r.stderr or r.stdout).strip()[:120])
            else:
                h = re.search(r"SHA-256 digest:\s*([0-9a-f]{64})", r.stdout, re.I)
                got = h.group(1).lower() if h else ""
                check(got == CERT_SHA256, "签名证书 = beta4 同源", got[:16] + "…" if got else "未取到")
        else:
            bad("apksigner verify", "apksigner 缺失，未验证")
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)

    # ---------- 输出 ----------
    print("=" * 68)
    print("Vector-ZD 发布包验收  %s" % os.path.basename(zpath))
    print("=" * 68)
    for n, d in PASS:
        print("  [ OK ] %-38s %s" % (n, d))
    for n, d in FAIL:
        print("  [BAD ] %-38s %s" % (n, d))
    print("-" * 68)
    print("结果：%d OK / %d BAD" % (len(PASS), len(FAIL)))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
