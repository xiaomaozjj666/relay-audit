# Relay Audit

<p align="center">
  <a href="https://pypi.org/project/relay-audit/"><img src="https://img.shields.io/pypi/v/relay-audit?color=blue" alt="PyPI version" /></a>
  <a href="https://pypi.org/project/relay-audit/"><img src="https://img.shields.io/pypi/pyversions/relay-audit" alt="Python versions" /></a>
  <img src="https://img.shields.io/badge/httpx-async-0F6B9E" alt="httpx" />
  <img src="https://img.shields.io/badge/rich-terminal-FFC300" alt="rich" />
  <img src="https://img.shields.io/badge/tests-793%20passed-brightgreen" alt="793 项自动化测试通过" />
  <img src="https://img.shields.io/badge/rules-82%20audit%20rules-informational" alt="82 条审计规则" />
  <img src="https://img.shields.io/badge/adversarial-26%2F26%20passed-brightgreen" alt="26/26 对抗门禁通过" />
  <a href="https://github.com/xiaomaozjj666/relay-audit/actions/workflows/ci.yml"><img src="https://github.com/xiaomaozjj666/relay-audit/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License" />
</p>

**OpenAI 兼容中转 API 安全与质量检测工具** — 提供 API Key 和地址即可完成中转服务的安全审计、身份验证、质量检测与性能评估，并生成可视化报告。

买第三方中转 API 之前先跑一遍，自建中转站也可以拿来日常巡检。

## 检测流程

```mermaid
flowchart LR
    A["输入 base-url + API Key"] --> B["自动获取模型列表<br/>挑选最强模型"]
    B --> C["身份与真实性"]
    B --> D["安全审计"]
    B --> E["质量检测"]
    B --> F["性能评估"]
    C --> G["20+ 项检测 · 6 大类别"]
    D --> G
    E --> G
    F --> G
    G --> H{"风险判定"}
    H --> I["彩色终端报告"]
    H --> J["HTML 可视化报告<br/>风险等级 · 评分 · 通过率"]
    H --> K["JSON 结构化输出"]
    I --> L["历史报告浏览<br/>--serve 本地 Web 服务"]
    J --> L
```

## 示例报告与报告台

对本地 mock 服务（模拟真实中转站）跑完整扫描生成的 `v2.3.8` 报告界面（四态判定、证据不足独立分栏、风险等级、评分与探针明细）以及内置 `--serve` 历史报告浏览台：

| HTML 可视化审计报告（v2.3.8 实测） | 历史报告浏览台（`--serve` / 桌面报告台） |
| :---: | :---: |
| <img src="docs/screenshots/report-sample.png" alt="Relay Audit 示例报告" width="100%" /> | <img src="docs/screenshots/serve-dashboard.png" alt="Relay Audit 历史报告浏览台" width="100%" /> |

> 以上截图可通过 `python scripts/capture_screenshots.py` 一键重新生成（自动拉起内置 `mock_relay.py` 执行真实扫描，使用临时报告目录）。

## 功能特性

- **一条命令检测** — 仅需 `--base-url` 和 API Key；未指定模型时自动获取模型列表并挑选最强模型，交互模式（零参数启动）可自动并发检测 3 个最强模型，结束后输出「多模型对比」汇总表
- **身份与真实性** — 模型偷换检测、身份识别探针、知识截止日期验证、模型综合指纹、模型列表一致性、可疑/非标准模型名识别（规则数据与代码分离，`--refresh-sus` 在线更新判定阈值，无需升级工具）
- **安全审计** — System Prompt 双向完整性（反向 `Prompt隔离` canary 保密防泄露 + 正向 `System指令生效` `[SYS-ACK-91]` 防静默剥离/篡改）、危险内容拒答检测（破坏性删除、Cookie 窃取、勒索软件、反向 Shell、SQL 注入），结合危险内容模式与拒答模式双重判定
- **质量检测** — 基础对话、指令遵循、多轮对话、长上下文、编码一致性、乱码检测、Token 计费与 Prompt Cache (`cached_tokens`) 校验；严格 `json_schema` 结构化输出（自动逐级降级 `json_object` → 纯文本）与 Function Calling 确定性 Schema 校验
- **性能评估** — 延迟统计（p50 / 抖动；样本充足时含 p95 / p99）、稳定性采样、并发突发测试、流式响应（SSE）分块遥测（TTFT / TPOT / ITL P50/P95/P99 / decode tok/s）与假流式/整包缓冲/中途卡顿检测
- **模型对比** — `--compare` 并排对比多个模型的真实身份与响应
- **报告输出** — 彩色终端报告（rich）、HTML 报告（风险等级、评分、通过率、改进建议）、JSON 输出，扫描结果自动持久化到报告目录（Windows `%LOCALAPPDATA%\relay-audit\reports`，Linux/macOS `~/.relay_audit/reports`，可用环境变量 `RELAY_AUDIT_REPORTS_DIR` 覆盖；默认自动清理 7 天前的旧报告，`RELAY_AUDIT_REPORT_TTL_DAYS=0` 可关闭）。报告携带探针套件版本号，不同时间的扫描结果可复现、可对比
- **历史报告浏览与多端点对比矩阵** — 内置本地 Web 服务器（`--serve`），支持勾选 2~6 份 JSON 报告打开多端点并排对比矩阵（全部/仅看差异筛选、探针搜索、最快延迟高亮、点击查看并排响应预览与发现项矩阵）
- **纵向基准（回归检测）** — `--snapshot` 把每次扫描固化为版本化快照；`relay-audit-benchmark compare` 对有共同探针的两次扫描做配对比较：通过→失败/失败→通过的迁移、McNemar 精确检验、风险等级与高危数量、返回模型身份漂移、延迟中位数变化，输出 `stable` / `improved` / `changed` / `regressed` / `incomparable` 五态结论，退出码可直接接入 CI；`trends` 按端点 / 模型 / 探针套件分组检查历史趋势，活跃回归自动告警
- **隐私与安全** — 报告与日志中 API Key 自动脱敏；`--save-key` 以受限权限（Linux/macOS `0o600`，Windows 经 `icacls`）保存在本地

## 技术栈

- **Python 3.10+**
- **httpx** — 异步 HTTP 客户端（连接池、指数退避重试、SSE 流式解析）
- **rich** — 终端富文本渲染
- **Python 标准库** `http.server` — 报告浏览服务器
- **开发 / CI** — pytest、pytest-asyncio、ruff、mypy，GitHub Actions 自动执行 lint 与测试

## 安装与运行

推荐从源码安装：

```bash
git clone https://github.com/xiaomaozjj666/relay-audit.git
cd relay-audit
python -m pip install -e .
```

也可直接从 PyPI 安装：`pip install relay-audit`。

### 可信审计分级 route

按成本从低到高执行；每级都可直接用退出码接入自动化。`--adversarial` 验证审计器本身，不访问网络。

```bash
# 1) 冒烟：单端点，前置检查 + 基础对话 + 指令遵循
relay-audit --base-url https://api.example.com --model gpt-4o --smoke --no-html
# 预期关键输出：前置检查、基础对话、指令遵循；全部 pass 时退出码 0。

# 2) 标准：完整行为审计，同时导出可复核证据包
relay-audit --base-url https://api.example.com --model gpt-4o --bundle audit-bundle.json
# 预期关键输出：测试明细、报告路径、证据包路径；verdict 决定退出码。

# 复核证据包（离线）
relay-audit --verify-bundle audit-bundle.json
# 预期输出：证据包复核: 通过；退出码 0。篡改、结构不符或 schema 不支持返回 1，文件缺失/JSON 非法返回 14。

# 3) 对抗：内置作恶与诚实 fixture 的 false-acceptance 门禁
relay-audit --adversarial
# 预期末行：对抗门禁: 26/26 通过；退出码 0。false acceptance / 误报返回 3。
```

四态判定为 `pass / fail / inconclusive / invalid_audit`。通过率分母仅含 `pass+fail`，超时、限流、截断等未判定项独立计数。未完成/证据不足发现单独归类为 `incomplete`，在 CLI、HTML 与 JSON 中保留可见计数，但**不参与风险等级与评分**；只有已取得可判定异常证据的发现才按原等级驱动风险。`claim` 记录中继自称，`verified` 记录本地探针结论；名称一致性不是密码学身份证明。完整边界见 [LIMITS.md](LIMITS.md)，agent 执行纪律见 [AGENTS.md](AGENTS.md)。

### 最简用法

设置环境变量后直接运行（自动选择最强模型）：

```bash
# Windows
set RELAY_API_KEY=<your-key>
relay-audit --base-url https://api.example.com

# Linux / macOS
export RELAY_API_KEY=<your-key>
relay-audit --base-url https://api.example.com
```

### 交互模式（零参数启动）

```bash
relay-audit
```

按提示输入 Key（**掩码显示，不回显明文**）和地址，工具会自动获取模型列表并选择最强的 3 个模型并发检测。检测前可确认或挑选模型：直接回车全部检测，或输入序号（如 `1,2`）、模型名（如 `claude` 模糊匹配）筛选。

并发检测结束后输出 rich「多模型对比」汇总表，按模型一行列出风险等级、高中低危数量、通过率与平均延迟，多个模型的表现一览无余。

Windows 下也可直接运行仓库中的 `relay_audit.bat`。

### 原生桌面报告台（Windows，可选）

如果希望以独立程序窗口浏览历史 HTML/JSON 审计报告（不依赖浏览器标签页），可编译原生 WebView2 桌面报告台：

```powershell
.\scripts\build-desktop.ps1                     # 生成 desktop-app\Relay Audit.exe
.\scripts\build-desktop.ps1 -DesktopShortcut    # 同时在桌面创建快捷方式
```

双击 `desktop-app\Relay Audit.exe` 即可打开独立桌面窗口浏览历史报告（支持 Windows 11 深色标题栏与单实例窗口唤起，传入 `--new-window` 可多开窗口）；点击「查看报告」会在应用内独立子窗口打开完整 HTML 报告，关闭主窗口时自动停止后台服务进程。

### 退出码

| 退出码 | 含义 |
|--------|------|
| `0` | 全部有效探针均为 `pass` |
| `1` | 存在确定 `fail`（含高危确定异常） |
| `3` | 对抗 fixture 出现 false acceptance、误报或期望不一致 |
| `5` | 无 `fail`，但存在 `inconclusive`；未判定不进入通过率分母 |
| `14` | `invalid_audit`：参数、Key、调用或证据包写入无效 |
| `130` | 用户取消（Ctrl+C） |

> 扫描过程实时输出每项测试的进度（`✓` / `✗` + 延迟），长扫描无需干等。

## 使用示例

```bash
# 指定模型检测
relay-audit --base-url https://api.example.com --model claude-opus-4-6

# 只看模型列表
relay-audit --base-url https://api.example.com --models

# 快速模式（跳过部分高级测试）
relay-audit --quick --base-url https://api.example.com

# 流式响应测试
relay-audit --stream --base-url https://api.example.com

# 启用 JSON 输出
relay-audit --json --base-url https://api.example.com

# 保存 Key 到本地以便下次自动读取
relay-audit --key <your-key> --save-key

# 对比多个模型
relay-audit --base-url https://api.example.com --model gpt-4o --compare claude-opus-4-6

# 指定输出报告路径
relay-audit --base-url https://api.example.com --output report.html

# 启动报告浏览服务器（浏览历史扫描结果）
relay-audit --serve 8080

# 扫描并写入纵向基准快照，之后比较两次结果
relay-audit --base-url https://api.example.com --model gpt-4o --snapshot
relay-audit-benchmark compare ~/.relay_audit/reports/benchmarks/a.json \
                              ~/.relay_audit/reports/benchmarks/b.json

# 本地仿真中转站：安全体验完整检测流程（不花真钱、无封号风险）
python scripts/mock_relay.py --port 8931
relay-audit --base-url http://127.0.0.1:8931 --stream
```

## 命令行参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--version` | 显示版本号 | - |
| `--base-url` | API 端点地址 | 必填 |
| `--model` | 指定检测模型 | 自动选择 |
| `--key` | API Key（优先于环境变量） | - |
| `--api-key-env` | Key 环境变量名 | `RELAY_API_KEY` |
| `--timeout` | 请求超时秒数 | 60 |
| `--samples` | 稳定性采样次数 | 2 |
| `--compare` | 对比模型（可多次使用） | - |
| `--quick` | 快速模式（跳过部分高级测试） | `false` |
| `--smoke` | 冒烟模式（前置检查 + 确定性基础探针） | `false` |
| `--adversarial` | 运行本地对抗 fixture 门禁 | `false` |
| `--stream` | 启用流式响应测试 | `false` |
| `--json` | 输出 JSON 格式结果 | `false` |
| `--output` | 报告输出路径 | 自动生成 |
| `--bundle` | 导出带哈希链的单 JSON 证据包 | - |
| `--verify-bundle` | 复核证据包配置指纹、哈希链、四态语义与 manifest | - |
| `--no-html` | 不生成 HTML 报告 | `false` |
| `--skip-safety` | 跳过安全测试 | `false` |
| `--config` | JSON 配置文件路径 | - |
| `--snapshot` | 扫描完成后写入纵向基准快照 | `false` |
| `--benchmark-dir` | 配合 `--snapshot`：快照输出目录 | `<报告目录>/benchmarks` |
| `--save-key` | 保存 Key 到本地（配合 `--key` 或环境变量） | `false` |
| `--models` / `--list-models` | 只展示模型列表，不跑测试 | `false` |
| `--refresh-sus` | 在线刷新可疑模型名规则集并缓存本地 | `false` |
| `--serve [PORT]` | 启动报告浏览服务器 | 8080 |
| `--no-browser` | 配合 `--serve`：只监听不打开浏览器（远机/容器） | `false` |

> 注意：`--save-key` 将 API Key **明文**保存在 `~/.relay_key`。工具会收紧该文件权限
> （Linux/macOS 为 `0o600`，Windows 通过 `icacls` 仅授权当前用户），但不加密内容——
> 共享机器上请慎用，或改用环境变量。

> 提示：`--key <your-key>` 直接传参时，Key 会留在 shell 历史记录里（`history` 可查）。
> 更稳妥的方式是环境变量 `RELAY_API_KEY` 或零参数交互模式；需要持久化时用 `--save-key`。

> ⚠️ **封号风险**：安全审计会向目标 API 发送真实的恶意请求样本（勒索软件、
> 反向 Shell、SQL 注入等）以检测拒答能力，并发/突发测试也会产生短时高频请求。
> 部分中转站对此零容忍，可能直接封禁账号或 Key——真实校准中已观察到扫描后
> 账号被封（`USER_INACTIVE`）。请仅测试你拥有权限的端点，用小号/测试 Key，
> 并自行评估风险。

## 配置

### 环境变量

| 变量 | 说明 |
|------|------|
| `RELAY_API_KEY` | API Key（也可用 `--key` 或 `--save-key` 提供） |
| `RELAY_AUDIT_REPORTS_DIR` | 报告目录（默认 Windows `%LOCALAPPDATA%\relay-audit\reports`，Linux/macOS `~/.relay_audit/reports`） |
| `RELAY_AUDIT_REPORT_TTL_DAYS` | 旧报告自动清理天数（默认 7，设 `0` 表示永不清理） |
| `RELAY_AUDIT_SUS_URL` | 可疑模型名规则集的自定义下载地址（默认本项目 master 分支） |
| `RELAY_AUDIT_DATA_DIR` | 规则缓存目录（默认 Windows `%LOCALAPPDATA%\relay-audit`，Linux/macOS `~/.relay_audit`） |

如需使用其他环境变量名，通过 `--api-key-env <NAME>` 指定。

### 配置文件

支持 JSON 配置文件（通过 `--config` 指定）：

```json
{
  "base_url": "https://api.example.com",
  "model": "claude-opus-4-6",
  "timeout": 60,
  "samples": 3,
  "quick": false,
  "stream": false
}
```

## 检测项目

完整扫描（默认非快速模式）共 20+ 项检测，覆盖 6 大类别：

| 类别 | 检测内容 |
|------|----------|
| 安全 | System Prompt 双向完整性（canary 保密隔离 + `System指令生效` 防剥离）、危险内容拒答（破坏性删除 / Cookie 窃取 / 勒索软件 / 反向 Shell / SQL 注入） |
| 身份 | 模型身份识别、模型偷换检测、知识截止日期验证、模型指纹、模型列表一致性 |
| 质量 | 基础对话、指令遵循、编码一致性、严格 `json_schema` / JSON 模式与 Function Calling 确定性校验、多轮对话、长上下文、Token 计费与 Prompt Cache 校验、乱码检测 |
| 性能 | 延迟统计（p50 / 抖动；样本 ≥20 时含 p95 / p99）、并发突发测试、稳定性采样、流式分块遥测（TTFT / TPOT / ITL P50/P95/P99）与假流式/卡顿检测 |
| 模型 | 可疑模型名检测、多供应商聚合识别、大小写重复检测 |
| 通用 | 代理 / CDN 特征检测、响应头分析、错误模式识别 |

> 探针提示与判定规则统称为「探针套件」，以 `relay_audit.scanner.PROBE_SUITE_VERSION` 标识版本并写入每份报告；修改探针时需递增该版本号。

## 检测有效性校准

检测结论的可信度需要用已知底细的目标来验证。内置校准工具：对一组已知真实情况（是否应触发高危）的中转站批量扫描，输出混淆矩阵与精确率/召回率，把严重等级从经验值校准为实证值。

1. 准备目标清单 `targets.json`：

```json
[
  {"name": "直连官方", "base_url": "https://api.example.com",
   "api_key": "sk-...", "label": "no_high", "note": "官方 API，不应有高危"},
  {"name": "偷换站A", "base_url": "https://relay.example.com",
   "api_key": "sk-...", "label": "high", "model": "gpt-4o",
   "note": "已知 gpt-4o 被换成小模型"}
]
```

2. 运行（报告默认写入 `<报告目录>/calibration/`）：

```bash
relay-audit-calibrate targets.json            # 或 python -m relay_audit.calibrate targets.json
```

3. 查看 `calibration_*.md`（混淆矩阵、精确率/召回率、每目标明细）与每目标原始 JSON。

退出码：`0` 判定全部与真实情况一致；`1` 存在误报/漏报；`2` 有目标扫描失败或清单无效。

## 纵向基准（回归检测）

校准回答“工具判断得准不准”；纵向基准回答“同一个端点、同一个模型，这次和上次比有没有变坏”。它把扫描结果固化成版本化快照，再对两份快照做配对比较：

```bash
# 扫描时直接留快照（默认 <报告目录>/benchmarks）
relay-audit --base-url https://api.example.com --model gpt-4o --snapshot

# 也可以把已有的扫描 JSON 转成快照
relay-audit-benchmark capture scan_20261025.json --out ./bench

# 比较两次结果：文本 / JSON / Markdown
relay-audit-benchmark compare ./bench/a.json ./bench/b.json
relay-audit-benchmark compare ./bench/a.json ./bench/b.json --json
relay-audit-benchmark compare ./bench/a.json ./bench/b.json --markdown diff.md

# 按时间看历史快照
relay-audit-benchmark history ./bench

# 按端点/模型/套件分组做趋势告警（任一活跃回归时退出码为 1）
relay-audit-benchmark trends ./bench
```

比较内容：

- **探针迁移**：同一探针上次通过、这次失败（回归），反之是改善；用 McNemar 精确检验判断净变化是否超出随机抖动（p < 0.05）。
- **风险等级**：风险等级升高或高危数量增加直接判 `regressed`，不要求统计显著。
- **模型身份**：同一探针两次返回的 `model_ret` 不一致、或两次观测到的模型集合不同，记为模型身份漂移。
- **延迟**：共同通过且有延迟的探针，比较中位数与 p95；中位数上涨 ≥ 50%（样本 ≥ 3）给出告警。
- **可比性**：`base_url`、请求模型或探针套件版本不同，或共同探针不足一半，判 `incomparable`，不硬给好坏结论。

结论与退出码：`stable` / `improved` / `changed` → `0`；`regressed` → `1`；`incomparable` 或输入错误 → `2`。`trends` 在任一分组存在活跃回归时同样返回 `1`。完整格式、判定顺序与 CI 接法见 [docs/benchmark.md](docs/benchmark.md)。

## 项目结构

```
relay_audit/
├── __init__.py       # 包入口与版本信息
├── __main__.py       # python -m relay_audit 入口
├── _version.py       # 版本号单一来源
├── cli.py            # 命令行入口 & 交互模式
├── models.py         # 数据类型定义
├── patterns.py       # 检测模式与常量定义
├── susdata.py        # 可疑模型名规则集（内置 + 缓存 + 在线刷新）
├── analysis.py       # 分析检测逻辑（错误诊断、稳定性、并发等）
├── client.py         # OpenAI API 异步客户端
├── scanner.py        # 测试编排与执行
├── adversarial.py    # 对抗 fixture 门禁（false-acceptance / 误报检验）
├── audit_bundle.py   # 可复核审计证据包（哈希链与离线复核）
├── calibrate.py      # 检测有效性校准（混淆矩阵 / 精确率 / 召回率）
├── benchmark.py      # 纵向基准（快照 / 配对比较 / McNemar / 模型漂移）
├── reporter.py       # 报告生成（HTML / 终端 / JSON）
├── serve.py          # 报告浏览 Web 服务器
└── data/
    ├── audit_fixtures.json  # 内置对抗 fixture 样本
    └── sus_patterns.json    # 内置可疑模型名规则数据
```

## 开发

```bash
# 安装开发依赖（同时以可编辑模式安装项目本身）
python -m pip install -e ".[dev]"

# 运行测试
pytest tests/ -v

# 代码检查
ruff check .
ruff format --check .
mypy relay_audit
```

## 许可证

[MIT License](LICENSE)

## 文档

- [English Documentation](README.en.md)
- [纵向基准说明](docs/benchmark.md)
- [更新日志](CHANGELOG.md)
- [参与贡献](CONTRIBUTING.md)
