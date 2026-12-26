#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""rerun_risk001.py — RISK-001 补丁后完整重验的顺序驱动（交接块补二百一十一 步骤③）。

只读仓库：证据全部写回本目录；仓库内唯一会动的文件 = 过期哨兵 reports/.qa_verify_running
（存在且确认无 unittest / verify-arena 进程时才删，见 memory arena-qa-sentinel-residue）。
用法: python -I rerun_risk001.py [--no-probe] [--resume]
  --no-probe  probe_risk001 已单独跑过时跳过
  --resume    全量已在前一趟跑完：从「哨兵检查 → verify-arena」接着跑；前一趟摘要读自 *.pass1.json
控制台只打 ASCII；明细见 rerun_risk001_summary.json。
"""
import hashlib, json, os, re, subprocess, sys, time
from pathlib import Path

S = Path(__file__).resolve().parent
WORK = Path(r"D:/desk-top/NVIDIA DGX Spark黑客松")
A = WORK / "Overflow" / "agent-arena"
SENT = A / "reports" / ".qa_verify_running"
PY = sys.executable
DATE = time.strftime("%Y%m%d")
KEYS = {  # 运行前后哈希必须不变（补丁态）
    "quarantine.py": A / "agent/analysis/quarantine.py",
    "test_boundary": A / "tests/test_quarantine_boundary_escape.py",
    "test_parity": A / "tests/test_analysis_tools_parity.py",
    "closure": A / "docs/迁移依赖闭包与来源清单-v0.3.0.md",
    "receipt": A / "reports/p1-risk001-修复回执-20261226.md",
    "test_output": A / "reports/p1-risk001-测试输出-20261226.txt",
}
# 只认测试专用命令行；不匹配泛化的 python（WSL 内有 unattended-upgrades / searxng 等常驻 python 进程）
TEST_PROC = r"unittest|verify[-_]arena|test_qa_result_wiring"


def sha16(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()[:16]


def hashes():
    return {k: sha16(p) for k, p in KEYS.items()}


def git_bash():
    """可用 bash 的完整路径：按 PATH 顺序找 bash.exe 并试 --version，跳过 System32。

    Windows 上 subprocess.run(["bash", ...]) 按名称解析时 CreateProcess 先搜 System32，命中的是
    WSL 启动器 bash.exe（2026-12-26 实测：verify-arena 被带进 WSL，14 秒 rc=9）。找不到即中止，不回落。
    """
    for d in os.environ.get("PATH", "").split(os.pathsep):
        d = d.strip().strip('"')
        p = os.path.join(d, "bash.exe") if d and os.path.isabs(d) else ""
        if p and "system32" not in p.lower() and os.path.isfile(p):
            try:
                if subprocess.run([p, "--version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30).returncode == 0:
                    return p
            except Exception:  # noqa: BLE001  换下一个候选
                continue
    sys.exit("ABORT: no usable Git bash on PATH (refuse to fall back to System32 bash = WSL)")


def sh(cmd, cwd, out_name, banner=False, timeout=2400):
    """顺序执行；stdout+stderr 写入本目录 out_name（子进程 stdio 固定 UTF-8，不改文件默认编码）。"""
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    t0 = time.time()
    with open(S / out_name, "wb") as f:
        if banner:
            f.write(("Python %s\n" % sys.version.split()[0]).encode("ascii"))
        r = subprocess.run(cmd, cwd=str(cwd), stdout=f, stderr=subprocess.STDOUT, env=env, timeout=timeout)
    return {"cmd": " ".join(cmd), "cwd": "agent-arena" if Path(cwd) == A else "workspace",
            "rc": r.returncode, "secs": round(time.time() - t0, 1), "out": out_name}


def live_test_procs():
    """命令行含测试特征的 Windows 进程（排除本查询自身）。"""
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "Get-CimInstance Win32_Process | ForEach-Object { '{0}|{1}' -f $_.ProcessId, $_.CommandLine }"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        hit = []
        for line in r.stdout.decode("utf-8", "replace").splitlines():
            if "Get-CimInstance" in line or "Win32_Process" in line or "rerun_risk001.py" in line:
                continue  # 后两项是本查询自身与启动本脚本的包装命令行（其命令文本可能恰好含过滤词）
            if re.search(TEST_PROC, line):
                hit.append(line[:160])
        return hit
    except Exception as e:  # noqa: BLE001
        return ["ERR " + type(e).__name__]


def wsl_test_procs():
    try:
        r = subprocess.run(["wsl.exe", "-e", "ps", "-eo", "pid,args"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=60)
        txt = r.stdout.decode("utf-8", "replace")
        if r.returncode != 0:
            return ["ERR rc=%d %s" % (r.returncode, txt[:120].encode("ascii", "backslashreplace").decode())]
        return [l[:160] for l in txt.splitlines() if re.search(TEST_PROC, l) and "ps -eo" not in l]
    except Exception as e:  # noqa: BLE001
        return ["ERR " + type(e).__name__]


def sentinel(step):
    """哨兵存在 → 等 3 秒 → 两侧均无测试进程才删；否则原样保留并如实记录。"""
    st = {"step": step, "exists_at_check": SENT.exists()}
    if st["exists_at_check"]:
        time.sleep(3)
        st["exists_after_3s"] = SENT.exists()
        st["win"] = live_test_procs()
        st["wsl"] = wsl_test_procs()
        if st["exists_after_3s"] and not st["win"] and not st["wsl"]:
            try:
                SENT.unlink()
                st["action"] = "deleted (no live unittest/verify-arena process)"
            except OSError as e:
                st["action"] = "delete failed: " + type(e).__name__
        else:
            st["action"] = "left in place" if st["exists_after_3s"] else "vanished on its own"
        st["exists_after_action"] = SENT.exists()
    return st


def read(name):
    return (S / name).read_bytes().decode("utf-8", "replace")


def main():
    resume = "--resume" in sys.argv
    summ = {"date": DATE, "python": sys.version.split()[0], "started": time.strftime("%H:%M:%S"),
            "resumed": resume, "hashes_before": hashes(), "steps": []}
    if resume and (S / "rerun_risk001_summary.pass1.json").is_file():
        summ["pass1"] = json.loads((S / "rerun_risk001_summary.pass1.json").read_text(encoding="utf-8"))
    if not resume:
        if "--no-probe" not in sys.argv:
            summ["steps"].append(sh([PY, "-I", "-X", "utf8", str(S / "probe_risk001.py")], WORK, "probe_risk001_run.log"))
        summ["steps"].append(sh([PY, "-m", "unittest", "tests.test_quarantine_boundary_escape",
                                 "tests.test_analysis_tools_parity", "tests.test_analysis_tool_boundaries", "-v"],
                                A, "risk001-targeted-unittest-" + DATE + ".txt", banner=True))

    def finish(msg=None):
        summ["hashes_after"] = hashes()
        summ["hashes_unchanged_during_run"] = summ["hashes_before"] == summ["hashes_after"]
        summ["finished"] = time.strftime("%H:%M:%S")
        (S / "rerun_risk001_summary.json").write_text(json.dumps(summ, ensure_ascii=False, indent=2), encoding="utf-8")
        brief = {k: summ[k] for k in ("hashes_before", "hashes_unchanged_during_run") if k in summ}
        print(json.dumps({"steps": summ["steps"], **brief}, ensure_ascii=True, indent=1))
        for k in ("sentinel_pre_full", "sentinel_post_full", "sentinel_pre_verify", "sentinel_post_verify"):
            if k in summ:
                print(k, json.dumps(summ[k], ensure_ascii=True))
        for k in ("targeted", "full", "verify", "probes", "extra", "git"):
            if k in summ:
                print(k, json.dumps(summ[k], ensure_ascii=True))
        if msg:
            print("ABORT:", msg)
            sys.exit(1)

    if not resume:
        summ["sentinel_pre_full"] = sentinel("pre_full")
        if SENT.exists():
            return finish("sentinel present before full run; not a clean start")
        summ["steps"].append(sh([PY, "-m", "unittest", "discover", "-s", "tests", "-v"],
                                A, "risk001-unittest-" + DATE + ".txt", banner=True))
        summ["sentinel_post_full"] = sentinel("post_full")
        if SENT.exists():
            return finish("sentinel present before verify-arena; not a clean start")
    summ["sentinel_pre_verify"] = sentinel("pre_verify")
    if SENT.exists():
        return finish("sentinel present before verify-arena; not a clean start")
    summ["steps"].append(sh([git_bash(), "verify-arena.sh"], A, "risk001-verify-arena-" + DATE + ".txt"))
    summ["sentinel_post_verify"] = sentinel("post_verify")
    for suffix in ("", "_v3", "_v4"):
        summ["steps"].append(sh([PY, "-I", "-X", "utf8", str(S / ("probe_p1%s.py" % suffix))], WORK,
                                "probe_p1%s_run-%s.log" % (suffix, DATE)))
    # 补丁复核后新增的四个探针（结果 JSON 各自落盘；这里只记 rc 与首行）
    summ["extra"] = {}
    for name, log in (("probe_v1_quar_strip", "probe_v1_quar_strip_run-%s.log" % DATE),
                      ("probe_gpt17_repro", "probe_gpt17_repro_run-%s.log" % DATE),
                      ("negative_control_risk001", "negative_control_run.log"),
                      ("receipt_refs_check", "receipt_refs_check_run-%s.log" % DATE)):
        st = sh([PY, "-I", "-X", "utf8", str(S / (name + ".py"))], WORK, log)
        summ["steps"].append(st)
        first = read(log).splitlines()
        summ["extra"][name] = {"rc": st["rc"], "first_line": (first[0] if first else "")[:220]}

    def counts(txt):
        return {k: len(re.findall(r"\.\.\. " + pat + r"\s*$", txt, re.M)) for k, pat in
                [("ok", r"ok"), ("skipped", r"skipped.*"), ("expected_failure", r"expected failure"),
                 ("FAIL", r"FAIL.*"), ("ERROR", r"ERROR.*")]}

    def ran(txt):
        return re.findall(r"^Ran \d+ tests? in [\d.]+s", txt, re.M)

    def verdicts(txt):
        return re.findall(r"^(OK|FAILED).*$", txt, re.M)

    full = read("risk001-unittest-" + DATE + ".txt")
    summ["full"] = {"ran": ran(full), "verdict": verdicts(full), "counts": counts(full),
                    "r4_lines": [l[-120:] for l in full.splitlines() if re.search(r"[rR]4[-_][34]", l)][:8]}
    tgt = read("risk001-targeted-unittest-" + DATE + ".txt")
    summ["targeted"] = {"ran": ran(tgt), "verdict": verdicts(tgt), "counts": counts(tgt)}
    ver = read("risk001-verify-arena-" + DATE + ".txt")
    summ["verify"] = {"verify_lines": [l for l in ver.splitlines() if "verify-arena:" in l],
                      "ran": ran(ver), "verdict": verdicts(ver), "tail": ver.splitlines()[-6:]}
    summ["probes"] = {}
    for suffix in ("", "_v3", "_v4"):
        summ["probes"]["v1" if not suffix else "v" + suffix[2:]] = read("probe_p1%s_run-%s.log" % (suffix, DATE)).splitlines()[:1]
    g = subprocess.run(["git", "-C", str(A), "status", "--porcelain"], stdout=subprocess.PIPE, timeout=60)
    lines = [x for x in g.stdout.decode("utf-8", "replace").splitlines() if x.strip()]
    h = subprocess.run(["git", "-C", str(A), "rev-parse", "--short", "HEAD"], stdout=subprocess.PIPE, timeout=60)
    summ["git"] = {"head": h.stdout.decode().strip(), "porcelain": len(lines),
                   "modified": sum(1 for x in lines if x[:2].strip() == "M")}
    finish()


if __name__ == "__main__":
    main()
