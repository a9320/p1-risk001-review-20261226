"""分析层报告语言开关（ARCA_REPORT_LANG）— P1 最小化迁移。

来源：arcanum-spark codeark/report_lang.py（master a96626a, MIT）。
P1 差异：只保留 is_en()（确定性工具唯一入口）；不搬全量 310 行 i18n 大表 `t()`/`_STRINGS`
（仅报告模板/pipeline 文案使用，P1 工具层不需要）。语义与主项目一致：
- 默认（env 未设/非 en）→ False（中文分支）
- ``ARCA_REPORT_LANG=en`` → True
"""
from __future__ import annotations

import os

__all__ = ["is_en"]


def is_en() -> bool:
    return (os.environ.get("ARCA_REPORT_LANG") or "").strip().lower() == "en"
