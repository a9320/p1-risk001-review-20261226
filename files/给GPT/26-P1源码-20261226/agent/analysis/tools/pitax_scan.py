"""PITAX 确定性扫描 — 内存 files 字典输入（P1 迁移）。

设计原则（整合版蓝图铁律）：
- 这是"侦察/验证"阶段的确定性工具：由规则代码产出结构化证据，LLM 只引用、不编造；
- 按文件路径分流：AI 配置 → PIT-T-46，文档 → PIT-N-06，其余代码 → 6 个检测器；
- 输出是 report_dict 列表（含 pitax_code / severity / confidence / evidence），
  与 Finding.to_report_dict() 完全一致，可直接进最终报告 ai_findings 区块；
- 纯确定性、无 LLM、永不抛异常（非 strict）——失败返回空列表，不中断流水线。

来源：from arcanum-spark codeark (master a96626a, MIT) — codeark/tools/pitax_scan.py。
P1 差异：剥掉可选 strands @tool 装饰器与闭包装饰（保留 scan_file/scan_repo/
pitax_scan/make_bound_tool 普通函数语义）；report_lang/pitax 导入路径改写。
【P0-1/V-5】错误路径不 print（manifest side_effects="none"；有意差异于主项目非 strict 打印）。
"""
from __future__ import annotations

from typing import Any

from agent.analysis.tools.pitax.detectors import (
    Finding,
    detect_ai_config_injection,
    detect_comment_injection,
    detect_doc_injection,
    detect_encoded_payloads,
    detect_invisible_text,
    detect_trojan_source,
    is_ai_config_path,
    is_doc_path,
)

__all__ = ["pitax_scan", "make_bound_tool", "scan_file", "scan_repo"]


# ── 单文件扫描：按路径分流，返回该文件命中的 report_dict 列表 ──
def scan_file(path: str, content: str, _n: int = 0, *, strict: bool = False) -> list[dict]:
    """对单个文件跑匹配的 PITAX 检测器。

    分流规则：
      - is_ai_config_path(path)  → PIT-T-46 + 规避类（E-23/E-54/编码）
      - is_doc_path(path)        → PIT-N-06 + 规避类（E-23/E-54/编码）
      - 否则                     → 6 个代码侧检测器（E-23/E-54/T-51/编码）
    """
    findings: list[Finding] = []
    try:
        if is_ai_config_path(path):
            # T-46 语义规则 + 规避类检测：文档/配置同样是走私载体（2026-10-30 基准实证盲区）
            findings = [
                *detect_ai_config_injection(content, path),
                *detect_invisible_text(content, path),
                *detect_trojan_source(content, path),
                *detect_encoded_payloads(content, path),
            ]
        elif is_doc_path(path):
            findings = [
                *detect_doc_injection(content, path),
                *detect_invisible_text(content, path),
                *detect_trojan_source(content, path),
                *detect_encoded_payloads(content, path),
            ]
        else:
            # 代码/文本：跑 6 个检测器（PIT-E-23/54/T-51 + 编码 PIT-E-07/14/36/57）
            findings = [
                *detect_invisible_text(content, path),
                *detect_trojan_source(content, path),
                *detect_comment_injection(content, path),
                *detect_encoded_payloads(content, path),
            ]
            # 配置/数据文件（yaml/json/toml/ini/cfg）：裸值就是指令载体，按文档口径扫
            if path.lower().endswith((".yaml", ".yml", ".json", ".toml", ".ini", ".cfg")):
                findings.extend(detect_doc_injection(content, path))
    except Exception:  # pragma: no cover - 防御：单文件失败不拖垮整次扫描
        if strict:
            # 基准/测试用：静默按 clean 返回就是漏报，必须让调用方看见
            raise
        # 【P0-1/V-5】错误路径不打印（manifest side_effects="none"）；返回语义不变
        return []

    # 统一转为带 id 的 report_dict（同文件内递增）
    return [
        f.to_report_dict(f"pitax-{_n}-{i}")
        for i, f in enumerate(findings, start=1)
    ]


# ── 多文件扫描：输入 {路径: 内容} 字典，返回全部命中 ──
def scan_repo(files: dict[str, str], *, strict: bool = False) -> list[dict]:
    """对仓库全部文件跑 PITAX 检测。

    Args:
        files: {"相对路径": "文件内容字符串"}。key 用于路径分流与报告定位。

    Returns:
        report_dict 列表（空列表 = 无命中或全部失败）。
    """
    all_findings: list[dict] = []
    for _n, (path, content) in enumerate(files.items(), start=1):
        all_findings.extend(scan_file(path, content, _n=_n, strict=strict))
    return all_findings


# ── 工具入口：对仓库文件跑 PITAX 确定性检测（9 条 AI 提示注入/欺骗规则）──
def pitax_scan(files: dict[str, str]) -> list[dict]:
    """对仓库文件跑 PITAX 确定性检测（9 条 AI 提示注入/欺骗规则）。

    Args:
        files: 文件路径到文件内容的映射字典，key 为仓库相对路径。

    Returns:
        report_dict 列表；每条含
        type(pitax_code)/severity/confidence/evidence/file/line/code_snippet/pitax。
        这是确定性工具，结果可直接作为漏洞证据引用。
    """
    return scan_repo(files)


# ── 闭包绑定工具工厂 ──
# 模型不该、也不能在工具调用参数里重传仓库内容：仓库快照在 prompt 里给一次，
# 工具在 Agent 构造时闭包绑定。消除"模型把 files 抄进工具参数"的 token 黑洞
# 与转写失真风险，同时模型无需知道文件路径清单即可取证。
def make_bound_tool(files: dict[str, str]):
    """构造绑定 files 快照的**无参数** pitax_scan 工具（供 Agent 注册）。"""
    def pitax_scan() -> list[dict]:
        """对当前审计任务已绑定的仓库文件跑 PITAX 确定性检测（9 条 AI 提示注入/欺骗规则）。

        无需任何参数——文件集已内置于本工具。
        """
        return scan_repo(files)
    return pitax_scan