#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""negative_control_risk001.py — 任务书验收 B 的负控：把 33 项安全回归用例放到「修复前行为」上跑，必须失败。只读仓库。

做法：在本目录 negctl/ 下复制 agent/ 与边界测试文件（不碰仓库），依次放三份实现各跑一遍：
  fixed   副本原样（修复后）——对照，应 33/33 OK
  legacy  已发送 P1 包里的修复前 quarantine.py（没有 _encode_label 等名字）
  hybrid  修复后源码，但 _encode_label 改恒等、_neutralize_boundary_markers 改不处理
          ——即修复前的行为（不编码、不中和），只是保留新签名以便用例能逐项执行
判定：hybrid 上登记的安全用例必须失败；仍通过者单列为 survived，供判断用例断言是否有效。跑完删除 negctl/。
用法: python -I -X utf8 negative_control_risk001.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

S = Path(__file__).resolve().parent
W = Path(r"D:/desk-top/NVIDIA DGX Spark黑客松")
A = W / "Overflow" / "agent-arena"
LEGACY = (W / "假期计划" / "阿里云Agent攻防挑战赛" / "给GPT-P1契约整改复核-20261226" / "给GPT" / "给GPT"
          / "30-P1源码-20261226" / "agent" / "analysis" / "quarantine.py")
T = S / "negctl"
PY = sys.executable
MUST_FAIL = [  # 登记的安全用例：路径 / 标签 / 内容伪造——在「修复前行为」上必须失败
    "test_registered_malicious_path", "test_registered_malicious_label",
    "test_content_fake_closer", "test_content_fake_header", "test_multi_file_first_malicious_second_benign",
    "test_quarantine_text_neutralizes_markers",
]


def prepare():
    if T.exists():
        shutil.rmtree(T)
    shutil.copytree(A / "agent", T / "agent", ignore=shutil.ignore_patterns("__pycache__"))
    (T / "tests").mkdir()
    shutil.copyfile(A / "tests" / "test_quarantine_boundary_escape.py", T / "tests" / "test_quarantine_boundary_escape.py")
    if (A / "tests" / "__init__.py").is_file():
        shutil.copyfile(A / "tests" / "__init__.py", T / "tests" / "__init__.py")


def hybrid_src():
    src = (A / "agent" / "analysis" / "quarantine.py").read_text(encoding="utf-8")
    a = re.subn(r"def _encode_label\(s: str\) -> str:\n.*?(?=\n\n\ndef _neutralize_boundary_markers)",
                'def _encode_label(s: str) -> str:\n    """负控用：恒等（修复前不编码的行为）。"""\n    return s\n', src, flags=re.S)
    assert a[1] == 1, a[1]
    b = re.subn(r"def _neutralize_boundary_markers\(text: str\) -> tuple\[str, int\]:\n.*?(?=\n\n\ndef quarantine_text)",
                'def _neutralize_boundary_markers(text: str) -> tuple[str, int]:\n    """负控用：不处理（修复前不中和的行为）。"""\n    return text, 0\n',
                a[0], flags=re.S)
    assert b[1] == 1, b[1]
    return b[0]


def run(label):
    shutil.rmtree(T / "agent" / "analysis" / "__pycache__", ignore_errors=True)
    r = subprocess.run([PY, "-m", "unittest", "tests.test_quarantine_boundary_escape", "-v"], cwd=str(T),
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       env=dict(os.environ, PYTHONIOENCODING="utf-8"), timeout=600)
    txt = r.stdout.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    (S / ("risk001-negative-control-%s-20261226.txt" % label)).write_bytes(txt.encode("utf-8"))
    lines, got, i = txt.split("\n"), {}, 0
    while i < len(lines):  # -v 输出：test 行起，结果记号（... ok|FAIL|ERROR|skipped）在该行或其后 docstring 行的行末
        m = re.match(r"^(test_\w+) \(", lines[i])
        if m:
            for j in range(i, min(i + 6, len(lines))):
                if j > i and re.match(r"^(test_\w+|=+$|-+$|Ran |OK|FAILED)", lines[j]):
                    break
                mm = re.search(r"\.\.\. (ok|FAIL|ERROR|skipped\b.*)$", lines[j])
                if mm:
                    got[m.group(1)] = mm.group(1)
                    break
        i += 1
    return {"rc": r.returncode, "summary": re.findall(r"^(Ran \d+ tests? in [\d.]+s|OK.*|FAILED.*)$", txt, re.M),
            "ran": len(got), "ok": sorted(k for k, v in got.items() if v == "ok"),
            "not_ok": {k: v for k, v in got.items() if v != "ok"}}


def main():
    prepare()
    try:
        out = {"fixed_copy": run("fixed")}
        shutil.copyfile(LEGACY, T / "agent" / "analysis" / "quarantine.py")
        out["legacy"] = run("legacy")
        (T / "agent" / "analysis" / "quarantine.py").write_text(hybrid_src(), encoding="utf-8", newline="\n")
        out["hybrid"] = run("hybrid")
    finally:
        shutil.rmtree(T, ignore_errors=True)
    f, h = out["fixed_copy"], out["hybrid"]
    out["verdict"] = {
        "fixed_33_ok": f["rc"] == 0 and f["ran"] == 33 and not f["not_ok"],
        "legacy_fails": out["legacy"]["rc"] != 0,
        "hybrid_ran_33_and_fails": h["rc"] != 0 and h["ran"] == 33,
        "hybrid_fail_count": len(h["not_ok"]),
        "must_fail_all_failed": all(h["not_ok"].get(t, "").startswith(("FAIL", "ERROR")) for t in MUST_FAIL),
        "scratch_removed": not T.exists(),
    }
    out["negative_control_valid"] = all(out["verdict"][k] for k in (
        "fixed_33_ok", "legacy_fails", "hybrid_ran_33_and_fails", "must_fail_all_failed", "scratch_removed"))
    (S / "risk001-negative-control-20261226.json").write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(out, ensure_ascii=True, indent=1))
    sys.exit(0 if out["negative_control_valid"] else 1)


if __name__ == "__main__":
    main()
