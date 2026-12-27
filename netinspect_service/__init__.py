"""netinspect_service —— Linux 服务化形态（v6.5.0）。

架构决策（详见 docs/LINUX_SERVICE.md）：
- **Linux**：常驻服务 ``netinspectd``（引擎 + 任务管理 + HTTP API + 占位 Web 控制台），
  客户端三种：CLI（``netinspect-cli``）、Web 控制台（浏览器）、GUI（现有 Tkinter V6，
  独立运行，暂不连服务）；
- **Windows**：保持单 exe（V6 Tkinter 内嵌引擎），不加载本包。

本包刻意保持轻依赖：核心（tasks/engine）只用标准库；HTTP 层（api）才需要
fastapi/uvicorn（``pip install -e ".[service]"``，仅 Linux 部署需要）。
"""

__version__ = "6.5.0"
