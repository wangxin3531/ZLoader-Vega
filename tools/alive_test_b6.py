#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""alive_test_b6.py — 跑一遍 service.sh / post-fs-data.sh 的"属主核验"判定（P2-D）。

做法：从**真实脚本**里按行抽出判定语句，套一个假的 `stat`（放在 PATH 前面）当作
`/proc/<pid>` 的替身，然后让 sh 真跑：
  * 属主 0      -> 判定必须通过
  * 属主 10086  -> 判定必须拒绝（伪造 argv[0] 的普通 App）
再对 post-fs-data 的 `root_pids()` 做一次同样的替身测试：pgrep 返回两个 pid，
其中一个属主非 0，函数必须只吐出属主为 0 的那个。

为什么不在真机上测：这里验的是"判定语句本身"的语义，与内核是否填对 /proc 属主无关；
那一层由内核保证（/proc/<pid> 的 inode 属主 = 进程真实 uid），上机清单另列。

用法：python tools/alive_test_b6.py
"""
import os
import subprocess
import sys
import tempfile

BASE = r"D:/workbuddy-all/projects/ZLoader-Vega-Source-v0.1-beta6/module/zloader"
SH = None
for cand in (r"C:/Program Files/Git/bin/bash.exe", "bash", "sh"):
    try:
        if subprocess.run([cand, "-c", "true"], capture_output=True).returncode == 0:
            SH = cand
            break
    except OSError:
        continue

fails = []


def check(name, ok, extra=""):
    print(f"    {'OK ' if ok else 'BAD'} {name}{(' — ' + extra) if extra else ''}")
    if not ok:
        fails.append(name)


def lines_of(path):
    return open(path, encoding="utf-8").read().splitlines()


def extract_line(path, needle):
    for l in lines_of(path):
        if needle in l and not l.strip().startswith("#"):
            return l.strip()
    raise SystemExit(f"!! 在 {path} 里找不到含 {needle!r} 的代码行")


def posix(p):
    """Windows 路径 -> MSYS 形式（D:////x -> /d/x）。PATH 必须按 ':' 分隔给 sh。"""
    p = p.replace("\\", "/")
    if len(p) > 1 and p[1] == ":":
        p = "/" + p[0].lower() + p[2:]
    return p


def run_sh(script, cwd):
    # 不能直接把 Windows 的 PATH（';' 分隔）塞给 sh，会整串当成一个目录名；
    # 统一在脚本里用 POSIX 形式前置。
    pre = f"PATH='{posix(cwd)}':\"$PATH\"; export PATH\n"
    r = subprocess.run([SH, "-c", pre + script], capture_output=True, text=True, cwd=cwd)
    return r.returncode, (r.stdout + r.stderr).strip()


def main():
    if not SH:
        print("!! 没有可用的 sh，跳过")
        return 2
    tmp = tempfile.mkdtemp(prefix="alive-b6-")
    # 假 stat：无视参数，直接吐 $FAKE_UID
    with open(os.path.join(tmp, "stat"), "w", newline="\n") as f:
        f.write('#!/bin/sh\necho "$FAKE_UID"\n')
    os.chmod(os.path.join(tmp, "stat"), 0o755)
    # 假 pgrep -f：吐 $FAKE_PIDS
    with open(os.path.join(tmp, "pgrep"), "w", newline="\n") as f:
        f.write('#!/bin/sh\nfor p in $FAKE_PIDS; do echo "$p"; done\n')
    os.chmod(os.path.join(tmp, "pgrep"), 0o755)

    svc = os.path.join(BASE, "service.sh")
    pfd = os.path.join(BASE, "post-fs-data.sh")

    print("[P2-D] alive_pid 的属主核验（抽出 service.sh 的真实判定行）")
    pred = extract_line(svc, 'stat -c %u "/proc/$_ap"')
    print(f"    判定行：{pred}")

    def alive(uid):
        # 假 stat 只在 FAKE_UID 存在时才有输出，所以必须显式导出
        script = (f'FAKE_UID={uid}; export FAKE_UID\n'
                  f'f() {{\n  _ap=12345\n  {pred}\n  return 0\n}}\n'
                  f'f && echo PASS || echo FAIL\n')
        rc, out = run_sh(script, tmp)
        return out.strip().splitlines()[-1] if out.strip() else ""

    for uid, want in ((0, "PASS"), (10086, "FAIL"), (2000, "FAIL")):
        got = alive(uid)
        label = {0: "属主 0 → 判定通过", 10086: "属主 10086 → 判定拒绝",
                 2000: "属主 2000（shell）→ 判定拒绝"}[uid]
        check(label, got == want, f"实际 {got or '<空>'}")

    print("\n[P2-D] root_pids() 只吐出属主为 0 的进程（抽出 post-fs-data.sh 的整段函数）")
    src = open(pfd, encoding="utf-8").read()
    start = src.index("root_pids() {")
    end = src.index("\n}", start) + 2
    fn = src[start:end]
    print("    " + fn.replace("\n", "\n    "))

    # stat 替身按 pid 返回不同属主：111 -> 10086，222 -> 0
    with open(os.path.join(tmp, "stat"), "w", newline="\n") as f:
        # 注意 stat 的实参是 `-c %u /proc/<pid>`：路径在 $3，不在 $1
        f.write('#!/bin/sh\ncase "$3" in\n  */111) echo 10086 ;;\n'
                '  */222) echo 0 ;;\n  *) echo 2000 ;;\nesac\n')
    os.chmod(os.path.join(tmp, "stat"), 0o755)

    script = f'{fn}\nFAKE_PIDS="111 222"; export FAKE_PIDS\nroot_pids "[b]in/zloader"\n'
    rc, out = run_sh(script, tmp)
    got = out.split()
    check("只保留属主为 0 的 pid", got == ["222"], f"实际 {got}")

    script2 = f'{fn}\nFAKE_PIDS="111"; export FAKE_PIDS\nroot_pids "[b]in/zloader"\n'
    rc, out2 = run_sh(script2, tmp)
    check("全部非 root → 输出为空（不会假活）", out2.strip() == "", f"实际 {out2!r}")

    print()
    if fails:
        print(f"!! 失败 {len(fails)} 项：{fails}")
        return 1
    print("  P2-D 属主核验判定全部通过（3 + 2 项）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
