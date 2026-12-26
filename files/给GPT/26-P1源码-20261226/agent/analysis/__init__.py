"""P1 确定性分析工具层（agent.analysis）— 自包含迁移自 arcanum-spark codeark。

边界（R3 §4.5）：零第三方依赖、零模型、零外网、零子进程、零文件 IO、零目录扫描。
不 import 任何运行层（agent.task_runner 等）模块。
"""
__version__ = "0.3.0"
