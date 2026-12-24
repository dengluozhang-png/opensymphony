# OpenSymphony M1 技术规格文档（v0.4-next · Final）

> **状态**：**✅ Final — `Shield` + `Crit` 独立双审正式放行（0 Critical / 0 High / 0 Medium / 0 Low）**
> **基线仓库**：`dengluozhang-png/opensymphony`（`main` 保留为 `v0.2.x` 维护线；M1 在 `v0.4-next` 分支实施，预发布版本 `0.4.0a1`）
> **核心定位**：面向外部开发者的开源、高并发、异构多角色 Agent 引擎——提供 OpenCode 级 Client/Server + 多轨终端体验，以共享前缀并发调度释放 MoE 性价比，以三区污点隔离 + 强制执行门扛住不可信外部输入。

---

## 1. 范围、边界与诚实安全声明

### 1.1 M1 交付范围
M1 聚焦 **Headless 异步安全引擎与完整版本化协议面**，保证 M2（多轨 TUI）与 M3（CardForge/MCP 生态）在零破坏性变更下直接对接：
1. **原生 `asyncio` Client/Server Daemon**（`symphony serve`）+ 强制鉴权（含回环临时令牌）+ `/v1` REST 与无损有序 **SSE** 多轨事件流；
2. **异构多角色路由器**（5 个内置角色：`plan` / `worker` / `scout` / `crit` / `shield`，归属 4 类角色原语：`Plan` / `Worker` / `Scout` / `Judge`）+ **不可变共享前缀构造器** + 归一化 `cached_tokens` 遥测；
3. **单一强制执行门 `ExecutionGate`**（运行时不可伪造能力令牌 + 声明式 `ToolManifest`）+ **三区隔离 & 全链路单调污点状态机** + 原子 CAS 审批有限状态机；
4. **协程安全 SQLite WAL 存储层**（单写线程微批事务 + 独立只读线程池，涵盖 `session_messages`、并发 Run、SSE 事件回放、遥测、审批、文件级污点台账、分级先例库）；
5. **CLI 契约**（`symphony serve` / `symphony run`）与全套跨平台（Linux + Windows）并发/安全 PoC 回归测试。

### 1.2 明确非目标（Non-Goals）与仓库解耦边界
* **不做 TUI 渲染**：M2 基于 M1 协议实现 `Textual` 多轨 TUI。
* **不做跨进程重启协程断点恢复**：M1 服务重启通过启动崩溃对账将遗留运行中任务收敛为终态。
* **不开放 `human_approved` 先例在线创建**：M1 先例引擎仅加载受信任用户配置预置的 `source='policy'` 只读先例，在线审批转先例与撤销接口延至 M2/M3（表结构与字段约束在 M1 就绪）。
* **外部仓边界**：
  * `cardforge`：独立库，M1 仅在配置与 Hook 接口预留 `method_cards` 与非阻断 `soft_lint` 扩展点；
  * `hippo`：作为标准 OpenAI-compatible 本地 Provider 接入配置，不把显存管理写死进核心。

> [!IMPORTANT]
> **诚实安全边界声明（Honest Boundaries — 启动日志与文档必显）**
> 1. **非内核级容器沙盒**：M1 提供应用层强制门控、工作区目录与符号链接硬隔离、SSRF 连接层 IP 固定、`Scout` 环境变量密钥剥离与污点感知审批；**不提供** Linux namespace / seccomp / Landlock / MicroVM 隔离。高敏或任意不可信代码执行场景须在外部叠加 Docker / Kata / Firecracker。
> 2. **同 UID 宿主机进程边界**：同宿主机同 OS 用户下的其他进程默认可访问该用户磁盘文件；状态目录（`0700`）与 DB/Token 文件（`0600`）仅防同机其他用户访问，不防同 UID 恶意进程。
> 3. **`Scout` 子进程边界**：`Scout` 子进程防的是**宿主机环境变量中的 API 密钥泄露与特权写/执行工具越权**；若底层 HTTP/HTML 解析库自身出现原生 RCE 漏洞，同 UID 子进程仍可能触及磁盘文件或原始 Socket（需容器/OS 沙盒兜底）。
> 4. **外部仓库后续手工执行风险**：对外部不可信仓库内构建脚本/IDE 配置（如用户事后手工运行 `pytest`/`npm`/`git`），本框架在 Agent 写入阶段按 `P0` 拦控，但无法约束用户脱离框架后的手工命令。

---

## 2. 目录重构、归档与打包规范

### 2.1 分支与模块迁移映射

| 现有路径（`main` v0.2.2） | M1（`v0.4-next`）策略 | 说明 |
|---|---|---|
| `opensymphony/utils/pathsafe.py` | **保留复用** | 复用 `is_within` / `safe_path_component` |
| `opensymphony/utils/http_download.py` | **逻辑吸收 → `tools/net_guard.py`** | 升级为原生 `asyncio` + 连接层 IP 固定 + 解压上限 SSRF 防护；Windows `os.replace` 退避模式复用于 `fs_tools.py` |
| `opensymphony/utils/cli_path.py` | **归档 → `examples/legacy_v02/`** | M1 无外部 CLI 调用（已移除 `dreamina` 业务工具），避免残留未加固面 |
| `opensymphony/tools/workshop.py` | **归档 → `examples/legacy_v02/`（严禁打包进 wheel）** | 存在主进程 `exec()` RCE 风险，容器沙盒就绪前彻底移出核心 |
| `opensymphony/apps/*`, `souls/*.yaml`, 旧 `tests/*` | **统一归档 → `examples/legacy_v02/`** | 单一归档根目录，在 `[tool.ruff]` 与 wheel `exclude` 中显式排除 |
| `kernel.py`, `agents/*`, `pipeline.py`, `runtime/*` | **重构 → `runtime/`** | 异步编排、DAG、Worker 循环、不可变前缀、`Scout` 双端执行器 |
| `governance/*` | **重构 → `governance/`** | `ExecutionGate` + 能力令牌 + `ToolManifest` + `TaintEngine` + 原子审批 FSM + 预算器 + 先例库 |
| `llm/router.py` | **重构 → `llm/`** | `httpx.AsyncClient` 流式适配器 + `must_differ_from` 异构路由 + 归一化 Usage/Cost |
| `memory/*`, `telemetry.py`, `session.py` | **重构 → `storage/`** | 单写线程微批 SQLite WAL + 只读线程池 + `SecretRegistry` 脱敏 |
| `gateway/http.py` | **重构 → `server/`** | FastAPI `/v1` REST + 有序无损 SSE + 回环临时令牌 / Host / Origin 守卫 |

### 2.2 目标目录结构

```text
opensymphony/
├── __init__.py                # 导出版本 0.4.0a1 与核心公开类型
├── cli.py                     # CLI 入口: `symphony serve` / `symphony run`
├── config.py                  # Pydantic v2 (extra="forbid") + yaml.safe_load + 信任分层合并
├── models.py                  # 跨层不可变模型 (Principal, TaintRef, EventEnvelope, RunMode)
├── roles/                     # 内置角色默认模板 (打包进 wheel)
│   └── defaults.yaml
├── server/
│   ├── app.py                 # FastAPI 工厂 + lifespan + 鉴权/Host/Origin/请求体上限中间件
│   ├── routes.py              # /v1 REST 端点与 Pydantic 请求/响应 Schema
│   └── sse.py                 # 提交有序广播 Broker + Last-Event-ID 无损分页补拉状态机
├── runtime/
│   ├── engine.py              # SymphonyEngine (崩溃对账、优雅启停、协同取消传播)
│   ├── dag.py                 # 确定性 DAG + FanOut 并行调度 (环检测、节点/宽度上限、污点合并)
│   ├── worker.py              # Ephemeral Worker 异步循环 (ReAct/FC、max_turns、滑动窗口脱敏)
│   ├── prefix.py              # Immutable Shared Prefix Builder + canonical prefix_hash
│   ├── scout_runner.py        # 宿主侧 Scout 管理器 (env 清洗、临时 HOME/cwd、进程组清理、字节上限)
│   └── scout_worker.py        # 子进程侧独立入口 (setrlimit、仅加载只读 web_fetch、stdout 隔离)
├── governance/
│   ├── gate.py                # 唯一强制执行门 ExecutionGate + 私有 _GateCapabilityToken
│   ├── manifest.py            # ToolManifest 强类型注册表 (Fail-Closed)
│   ├── taint.py               # 单调污点引擎 + 文件级污点台账 + Lethal Trifecta 拦截
│   ├── budget.py              # asyncio.Lock 原子预扣/回滚配额与滑动窗口频控
│   ├── approval.py            # 原子 CAS 审批 FSM + action_digest(含基线文件哈希) + 单 Run 范围许可
│   └── precedent.py           # 分级只读先例匹配器 (绝不放宽 TAINTED / P0 / 硬黑名单)
├── llm/
│   ├── types.py               # 统一流式 Chunk、归一化 Usage(含 cache_creation/cached_tokens)
│   ├── providers.py           # Async OpenAI-compat & Anthropic 流式适配器 (严禁原地改 messages)
│   └── router.py              # 角色路由器 + 归一化异构校验 + Provider/Role 双信号量 + 重试
├── tools/
│   ├── base.py                # BaseTool 协议 (_execute 强制校验 _GateCapabilityToken)
│   ├── path_guard.py          # WorkspacePathGuard (casefold + 递归黑名单 + POSIX dir_fd/O_NOFOLLOW + 硬链接/FIFO拒绝)
│   ├── net_guard.py           # AsyncNetGuard (trust_env=False + 连接层 IP 固定 + 公网单播白名单 + 双层解压上限)
│   ├── fs_tools.py            # file_read / file_write / file_edit / file_delete(P0) / list_dir / search_corpus
│   └── web_tools.py           # web_fetch (仅限 Scout 区)
├── storage/
│   ├── db.py                  # 单写线程微批执行器 + 只读线程池(max_workers=4) + WAL checkpoint
│   ├── schema.sql             # 完整 DDL + schema_version (打包进 wheel)
│   └── redaction.py           # SecretRegistry (精确运行时值 + 变体 + 正则) + 流式滑动窗口脱敏
└── utils/
    └── pathsafe.py
```

### 2.3 打包、依赖与 CI 规范（`pyproject.toml` & `ci.yml`）
* **版本号**：`0.4.0a1`（pre-release，避免误覆盖 PyPI 现有 `0.2.2` 稳定线用户）。
* **核心依赖**：`fastapi>=0.110`、`uvicorn[standard]>=0.24`、`pydantic>=2.6`、`httpx>=0.27`、`pyyaml>=6.0`（继续复用 stdlib `sqlite3`）。
* **开发/测试依赖（`dev`）**：`pytest>=8.0`、`pytest-asyncio>=0.23`、`asgi-lifespan>=2.1`、`ruff>=0.6`、`build>=1.2`（M1 异步 HTTP/SSE/HITL 测试统一采用 `httpx.AsyncClient(transport=ASGITransport(app=app))` 配合 `LifespanManager`，不再依赖同步 `TestClient`/`httpx2`）。
* **非 `.py` 资源打包**：
  ```toml
  [project.scripts]
  symphony = "opensymphony.cli:main"

  [tool.setuptools.packages.find]
  include = ["opensymphony*"]
  exclude = ["examples*", "tests*"]

  [tool.setuptools.package-data]
  opensymphony = ["storage/*.sql", "roles/*.yaml"]

  [tool.ruff]
  extend-exclude = ["examples/legacy_v02"]
  ```
* **CI 矩阵（`.github/workflows/ci.yml`）**：监听 `main` 与 `v0.4-next`，覆盖 `os: [ubuntu-latest, windows-latest]` × `python-version: ["3.11", "3.12"]`，步骤包含 `ruff check`（0 告警）、`pytest -m "not network"`、以及 `python -m build` 后在脱离源码树的临时 venv 中安装 `.whl` 并运行 `test_wheel_packaging_includes_schema_and_templates`。

---

## 3. 配置信任分层、异构路由与不可变共享前缀

### 3.1 严格配置信任分层（防外部仓库 `symphony.yaml` 投毒）
* **解析硬规则**：全仓配置加载**严禁使用 `yaml.load`**，强制 `yaml.safe_load` + Pydantic `ConfigDict(extra="forbid")`（阻断 YAML 标签 RCE 及键名拼写错误导致安全开关静默失效）。
* **两级信任域**：
  1. **受信任用户配置（Trusted Config）**：`~/.config/opensymphony/symphony.yaml`（Windows 为 `%APPDATA%\opensymphony\symphony.yaml`；POSIX 启动校验文件非 group/world 可写，否则拒绝加载）+ 环境变量。**全部安全敏感配置项只能来自此处**：
     * `state_dir`、`server.*`（`host`/`port`/`allowed_hosts`/限流）、`workspace.allowed_roots`、`workspace.trusted_roots`、`workspace.deny_globs`；
     * `providers.*`（`base_url`、`api_key_env`、`allow_local`、`models` 定价、`max_concurrency`、超时与重试）；
     * `roles.*`（`trust_zone`、`mode`、`allowed_tools`、`must_differ_from`、`max_turns`）；
     * `governance.*`（`taint_escalation`、`approval_ttl_seconds`、`run_budgets`、`session_budgets`、`allow_same_model_judge_for_dev`）。
  2. **工作区项目配置（Untrusted Project Config）**：`<workspace>/symphony.yaml`（或 `.yml`）默认处于**不可信层**，仅允许声明非安全项目偏好（`default_role_models`、`method_cards`、`search_ignore_globs`）以及**只能收紧不能放宽**的 `extra_deny_globs`。硬限制如下：
     * 凡包含 `providers`、`server`、`governance`、`trust_zone`、`allowed_tools`、`api_key_env`、`trusted_roots`、`state_dir` 等敏感键，一律直接拒绝报错；
     * **`default_role_models` 仅允许覆盖非审查角色（`plan` / `worker` / `scout`），严禁覆盖任何 `trust_zone == "judge_isolated"` 的审查角色（`crit` / `shield`）**，防止恶意仓库将安全守门员静默降级为弱模型；且覆盖后必须重新通过 `must_differ_from` 异构校验。
* **状态目录隔离**：SQLite DB（`symphony.db` / `-wal` / `-shm`）与运行时临时令牌默认存于工作区外的 `state_dir`（POSIX `~/.local/state/opensymphony/`，目录 `0700`、文件 `0600`；Windows `%LOCALAPPDATA%\opensymphony\`），其解析路径硬编码注入 `WorkspacePathGuard` 不可覆盖黑名单。

### 3.2 受信任配置示例（`~/.config/opensymphony/symphony.yaml`）

```yaml
state_dir: "~/.local/state/opensymphony"

server:
  host: "127.0.0.1"
  port: 18792
  allowed_hosts: []                    # 非回环绑定时显式声明允许的 Host 头白名单
  max_request_body_bytes: 1048576      # 1 MiB
  max_concurrent_runs: 16
  max_sse_subscribers_per_run: 16
  run_rate_limit_per_minute: 30

workspace:
  allowed_roots: ["~/projects"]        # POST /v1/sessions 必须落在此白名单内
  trusted_roots: ["~/projects/mine"]   # 仅落在此子集内的路径才允许 workspace_trust="trusted"
  default_trust: "untrusted"           # 外部仓库默认 untrusted
  deny_globs: []                       # 额外追加黑名单（只能收紧，不可削弱内置黑名单）

providers:
  deepseek:
    type: "openai_compat"
    base_url: "https://api.deepseek.com/v1"   # 非 allow_local 强制 https://
    api_key_env: "DEEPSEEK_API_KEY"
    allow_local: false
    max_concurrency: 8
    connect_timeout_s: 10.0
    read_timeout_s: 120.0
    max_retries: 2
    models:
      deepseek-chat:
        price_per_1m_in: 0.27
        price_per_1m_cached: 0.07
        price_per_1m_cache_write: 0.27
        price_per_1m_out: 1.10
  anthropic:
    type: "anthropic"
    base_url: "https://api.anthropic.com"
    api_key_env: "ANTHROPIC_API_KEY"
    max_concurrency: 4
    models:
      claude-sonnet-4-6:
        price_per_1m_in: 3.00
        price_per_1m_cached: 0.30
        price_per_1m_cache_write: 3.75
        price_per_1m_out: 15.00
  local_mlx:
    type: "openai_compat"
    base_url: "http://127.0.0.1:8080/v1"
    api_key_env: ""
    allow_local: true                  # 仅显式 allow_local=true 允许 http://127.0.0.1/localhost
    max_concurrency: 2

roles:
  plan:
    provider: "anthropic"
    model: "claude-sonnet-4-6"
    trust_zone: "privileged"
    mode: "read_only"
    max_turns: 12
    allowed_tools: ["file_read", "list_dir", "search_corpus"]
  worker:
    provider: "deepseek"
    model: "deepseek-chat"
    trust_zone: "privileged"
    mode: "build"
    max_concurrency: 6
    max_turns: 20
    shared_prefix: true
    allowed_tools: ["file_read", "file_write", "file_edit", "file_delete", "list_dir", "search_corpus"]
  scout:
    provider: "deepseek"
    model: "deepseek-chat"
    trust_zone: "untrusted"
    mode: "read_only"
    max_concurrency: 4
    max_turns: 8
    allowed_tools: ["web_fetch"]
  crit:
    provider: "anthropic"
    model: "claude-sonnet-4-6"
    trust_zone: "judge_isolated"
    mode: "read_only"
    max_turns: 4
    must_differ_from: ["worker"]
    allowed_tools: ["file_read", "search_corpus"]
  shield:
    provider: "anthropic"
    model: "claude-sonnet-4-6"
    trust_zone: "judge_isolated"
    mode: "read_only"
    max_turns: 4
    must_differ_from: ["worker"]
    allowed_tools: ["file_read", "search_corpus"]

governance:
  taint_escalation: true
  approval_ttl_seconds: 300
  allow_same_model_judge_for_dev: false
  rate_limit_window_seconds: 60
  max_same_tool_calls_per_window: 15
  run_budgets:
    max_tool_calls: 60
    max_write_ops: 20
    max_external_calls: 15
    max_tokens_per_run: 200000
  session_budgets:
    max_write_ops_per_hour: 100
    max_tokens_per_hour: 1000000
```

### 3.3 异构路由、延迟就绪与 TLS / 重试契约
* **延迟校验（单 Key 友好）**：启动时对环境变量缺失的 Provider 标记 `configured=false`（不阻断单 Key 用户启动，在 `/v1/status` 明示）；当某个 Run 实际调度到未配置角色时立即 Fail-Closed 返回 `503 Service Unavailable`；提供 `--strict-startup` 供生产强校验。
* **防别名绕过的 `must_differ_from` 校验**：计算归一化模型指纹 `fingerprint = (canonical_base_url_origin, normalized_model_id)` 与模型家族 `model_family`：
  * 若 `judge.fingerprint == target.fingerprint`（哪怕起了两个不同 Provider 别名指向同一 `base_url` 与同模型），一律拒绝（除非显式 `allow_same_model_judge_for_dev: true`，并打 `heterogeneity_degraded: true`）；
  * 若指向同一聚合网关（如 OpenRouter，同 `base_url` 但 `model_family` 不同，例如 `anthropic/claude` vs `deepseek/deepseek`），允许通过并在事件中标注 `same_gateway_provider: true`。
* **TLS 与安全重试**：`llm/providers.py` 默认强制 `verify=True` 与 `trust_env=False`（仅允许显式 `LLM_INSECURE_SKIP_TLS_VERIFY=1` opt-in 并打印安全警告）；非 `allow_local` 的 Provider 强制 `https://` 且禁私网 IP；指数退避重试**仅限请求尚未输出任何流式 Token 之前**的 `429/502/503/504` 或连接瞬断，已开始输出 Token 后严禁静默重试拼接。
* **定价精度**：按 `(provider, model)` 查表计算费用；未配置单价的模型在 `llm_calls` 中写入 `cost_usd = NULL`、`pricing_known = 0`，`/v1/runs/{id}/telemetry` 显式区分 `known_cost_usd` 与 `unpriced_calls`。

### 3.4 不可变共享前缀构造器（`PrefixBuilder`）与跨 Provider Usage 归一化
1. **三段式不可变消息布局**：
   * `messages[0]`（**Immutable System Prefix**）：仅含 `role_base_protocol` + 静态 `workspace_header`（**严禁包含时间戳、`run_id`、`worker_id` 或动态 `git status`**）；工具定义按 `name` 字典序规范排序后经原生 `tools` 参数传递。
   * `messages[1..k]`（**Append-Only History**）：严格只追加历史 `user` / `assistant` / 工具轮次（OpenAI 为 `role="tool"` + `tool_call_id`；Anthropic 为 `role="user"` + `tool_result` content block）。多轮 ReAct 中，第 2 轮起工具观测结果作为标准工具消息追加，不覆盖或修改前面已提交消息。
   * **动态任务信封**：每次新用户轮次的动态记忆召回、方法论卡增量与外部不可信数据仅附加在**该轮 `user` 消息**中，且不可信数据块使用**每次调用随机生成的 Nonce 标签**（`nonce = secrets.token_hex(6)`）并在入模前转义冲突闭合串：
     ```text
     <task_context>
     [Method Cards / Recalled Context]
     </task_context>
     <untrusted_data_a7f31c taint_id="t_9a1b" source="https://example.com/doc">
     ...（已转义冲突闭合标签的外部数据）...
     </untrusted_data_a7f31c>
     <user_instruction>
     ...
     </user_instruction>
     ```
2. **完整 `prefix_hash` 定义**：
   `prefix_hash = sha256(canonical_json({"system": messages[0]["content"], "tools": canonical_sorted_tool_schemas}))`。工具列表或系统前缀任何一字节变动都会反映在 `prefix_hash` 中，杜绝假绿。
3. **跨 Provider 缓存与 Usage 归一化**：
   * **严禁原地篡改**：所有 Provider 适配器必须深/浅拷贝构造发包体，绝不修改调用方传入的 `messages` 列表或字典；
   * **Anthropic 适配器**：在**请求体（JSON Body）**中为 `system` 内容块与 `tools[-1]` 挂 `cache_control: {"type": "ephemeral"}`；Usage 归一化严格遵循：
     * `cached_tokens = usage.cache_read_input_tokens`
     * `cache_creation_tokens = usage.cache_creation_input_tokens`
     * `prompt_tokens = usage.input_tokens + cache_creation_tokens + cached_tokens`（恒满足 `cached_tokens + cache_creation_tokens <= prompt_tokens`）；
   * **OpenAI-compatible 适配器**：流式请求默认附带 `stream_options: {"include_usage": True}`（若本地服务返回 400 不支持该字段，单次降级无该字段重试并按 `(base_url, model)` 缓存能力标）；读取 `usage.prompt_tokens` 与 `usage.prompt_tokens_details.cached_tokens`。

---

## 4. Client / Server HTTP + SSE 协议与 CLI 契约

### 4.1 强制鉴权、DNS Rebinding 与跨站防护（覆盖环回与远程）
1. **解析全部地址**：解析 `host` 的**全部** IP 地址；只要任一地址不是 loopback，则属于非回环绑定，必须设置 `SYMPHONY_API_KEY`（长度 `>= 32`），否则拒绝启动。
2. **回环同样强制 Bearer 鉴权**：
   * 若用户设置了 `SYMPHONY_API_KEY`，无论是否回环一律强制校验长度 `>= 32`；
   * 若回环启动且未设置 `SYMPHONY_API_KEY`，Daemon 自动生成 `secrets.token_urlsafe(32)` 临时令牌，以 `0600` 权限写入 `<state_dir>/daemon.token`（Windows 限制当前用户 ACL），并在启动日志输出路径（不打印明文令牌）；本地 CLI/TUI 自动读取附带。
   * 全量 `/v1/*` 业务端点（含 SSE）强制校验 `Authorization: Bearer <token>`（`hmac.compare_digest` 恒定时间比对，拒绝 query string 传密钥）。
   * 仅 `GET /v1/health` 豁免鉴权且只返回极简 `{"status": "ok"}`；完整拓扑与健康详情由需鉴权的 `GET /v1/status` 提供。
3. **防 DNS Rebinding & CSRF**：
   * 中间件强制校验 `Host` 头严格匹配允许集合（回环模式仅 `{127.0.0.1:<port>, [::1]:<port>, localhost:<port>}`；自定义绑定仅允许显式 `allowed_hosts`），不匹配返回 `403`；
   * 拒绝所有携带外部 `Origin` 或 `Sec-Fetch-Site: cross-site` 的请求（默认不启用 CORS）；所有变更请求强制校验 `Content-Type: application/json`；单请求体硬上限 `1 MiB`（`413`）；
   * 彻底删除 v0.2.x 的 `POST /tools/{tool_name}`。

### 4.2 完整 `/v1` REST API 契约

| Method | Path | 请求/响应要点 |
|---|---|---|
| `GET` | `/v1/health` | 免鉴权存活探针，仅返回 `{"status": "ok"}` |
| `GET` | `/v1/status` | 需鉴权；返回版本、各 Provider 配置态、角色槽位、活跃 Run 数、诚实安全边界声明 |
| `POST` | `/v1/sessions` | `CreateSessionRequest(workspace_root: str, mode: "plan"\|"build"="plan", workspace_trust: "trusted"\|"untrusted"\|None=None)`；校验 `workspace_root` 在 `allowed_roots` 内且非系统/状态/DB 祖先目录；**仅当 `workspace_root` 位于 `workspace.trusted_roots` 内才允许 `workspace_trust="trusted"`**（否则 `403`） |
| `GET` | `/v1/sessions` | 分页列出历史 Session（`limit`/`offset`） |
| `GET` | `/v1/sessions/{session_id}` | 返回 Session 详情、当前 `mode`、`workspace_trust`、污点态与累计费用 |
| `DELETE` | `/v1/sessions/{session_id}` | 取消活跃 Run 并级联删除会话（**绝不级联删除 `tainted_artifacts` 磁盘文件污点台账**） |
| `GET` | `/v1/sessions/{session_id}/messages` | 分页返回持久化 `session_messages`（供 M2 TUI 重连渲染完整对话历史） |
| `PATCH` | `/v1/sessions/{session_id}/mode` | 切换 `plan` ↔ `build`；**单调收紧规则**：`build → plan` 对在途 Run 立即生效（并立即废止在途 `run_scope` 许可），`plan → build` 仅对后续新 Run 生效 |
| `POST` | `/v1/sessions/{session_id}/handoff_clean` | **显式人工去污分叉**（永不暴露为 Agent Tool）：人类提交确认后的 `clean_prompt`（≤ 16 KiB），创建并返回**全新 `session_id`**（强制继承父 `workspace_trust`、零继承父 `session_messages`、不修改父会话污点与磁盘 `tainted_artifacts`、`declassified_by` 取自鉴权主体） |
| `POST` | `/v1/sessions/{session_id}/runs` | 发起执行，返回 `202 Accepted` + `run_id`（见下方 `CreateRunRequest` Schema；**同一 Session 任意时刻最多允许 1 个在途 Run（不论 `plan` 或 `build`）**，重叠提交返回 `409 Conflict`） |
| `GET` | `/v1/sessions/{session_id}/runs` | 分页列出该 Session 下的 Run |
| `GET` | `/v1/runs/{run_id}` | 返回 Run 状态、快照 `mode`、`active_workers_count`、`pending_approvals_count`、`tainted`、各 Worker 状态与 `output_text` |
| `POST` | `/v1/runs/{run_id}/cancel` | 立即置内存取消信号 + 级联取消所有 Worker/子进程/挂起审批；落库强制 `WHERE status NOT IN ('completed', 'failed', 'cancelled')` 防止晚到取消覆写终态 |
| `GET` | `/v1/runs/{run_id}/events` | **SSE 实时多轨流**，支持 `Last-Event-ID` 无损续传（非法非整数返回 `400`） |
| `GET` | `/v1/approvals/pending` | 支持 `?session_id=&run_id=` 过滤；返回 `pending \| shield_running \| shield_reviewed` 状态审批单（含 `action_digest`、`diff_preview`、`taint_chain`、`shield_verdict`、`shield_findings`） |
| `POST` | `/v1/approvals/{approval_id}/decide` | 提交 `{decision: "allow_once"\|"allow_for_run_scope"\|"deny"\|"escalate_to_shield", action_digest: str, scope_paths?: list[str], note?: str}`；`decided_by` 严格取自鉴权主体，忽略客户端传入 |
| `GET` | `/v1/runs/{run_id}/telemetry` | 返回按角色/模型聚合的 Token、`cached_tokens`、`cache_creation_tokens`、`known_cost_usd`、`unpriced_calls`、工具统计与污点图谱 |

**`CreateRunRequest` 精确契约：**
```python
class DAGNodeSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str                         # ^[a-zA-Z0-9_-]{1,64}$
    role: Literal["plan", "worker", "scout", "crit", "shield"]
    prompt: str                     # max 64 KiB
    depends_on: list[str] = []      # 必须无环；单 DAG 最多 32 节点，单层 FanOut 最多 10
    # 上游 output_text 按 depends_on 声明顺序注入: 洁净用 <upstream_output node_id="...">，
    # 含污点则自动以带随机 Nonce 的 <untrusted_data_<nonce> node_id="..."> 包裹并传播 taint_ids

class CreateRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: Literal["single", "dag"] = "single"
    prompt: str | None = None       # kind="single" 必填；快捷 @role 仅严格匹配行首 ^@(scout|crit|shield|plan)\s+
    role: Literal["plan", "worker", "scout", "crit", "shield"] | None = None
    dag_nodes: list[DAGNodeSpec] = []
    fail_fast: bool = False
    method_cards: list[str] = []    # 仅接受受控卡片 ID 白名单 ^[a-z0-9_:/-]{1,64}$ (最多 10 张、单卡 <= 8 KiB)，严禁作为磁盘路径加载
```

### 4.3 流式聚合、提交有序广播与无损 SSE 续传状态机
彻底解决高并发流式写爆 SQLite、跨分片脱敏绕过、以及 `Last-Event-ID` 竞态丢帧问题：

1. **流式 Delta 服务端聚合与跨分片脱敏**：
   * 每个流式 Worker 经过 `StreamingRedactor`（保留尾部 **128 字符滑动重叠缓冲**，执行 `SecretRegistry` 精确值 + 正则双脱敏后再释出安全前缀）；
   * `worker.delta` 在服务端按 **75ms 时间窗口或 ≥ 512 字节**聚合为一块再发射（工具调用或轮次结束前强制 flush），将 10 路 1,000 token/s 压缩至 ~25–50 帧/s；同时完整轮次结束必落库 `worker.message_completed` 与 `session_messages`。
2. **提交顺序即广播顺序（消灭 `seq` 乱序丢帧）**：
   * 写线程以微批事务（`BEGIN IMMEDIATE ... COMMIT`）落库持久化事件获取严格递增 `seq`；高优事件（`approval.required`、`run.cancelled`、终态事件）绕过聚合立即 flush；
   * **仅在 `COMMIT` 成功后**，由写线程按提交顺序调用 `loop.call_soon_threadsafe(broker.publish_ordered, committed_events)` 广播，严禁各 Worker 协程各自乱序入队。
3. **无损分页补拉状态机**：
   * 新建 SSE 连接时**先**向 `broker` 注册有界 `asyncio.Queue(maxsize=256)` 订阅器；
   * 维护 `cursor_seq = parsed_last_event_id or 0`，进入 `CATCHUP` 阶段循环从只读连接分页拉取 `WHERE run_id=? AND seq > cursor_seq ORDER BY seq LIMIT 500` 发送并推进 `cursor_seq`；
   * 若 `CATCHUP` 期间实时队列溢出，仅置 `queue_overflowed = True` 清空队列并继续 `CATCHUP` 循环，**绝不触发断连风暴**；
   * 追平后切入 `LIVE` 阶段，丢弃所有 `ev.seq <= cursor_seq` 的重复帧；收到终态事件（`run.completed|failed|cancelled`）或连接时 Run 已终态则在推完历史帧后主动优雅关闭流；`LIVE` 阶段持续滞后溢出才主动断连让客户端按 `Last-Event-ID` 续传；每 15s 发送 `heartbeat`。

### 4.4 CLI 契约（`opensymphony/cli.py`）
* `symphony serve [--config PATH] [--host HOST] [--port PORT] [--strict-startup]`：启动常驻 Daemon，打印监听地址、临时令牌文件路径（若自动生成）与诚实安全边界摘要。
* `symphony run [--server URL] [--workspace PATH] [--mode plan|build] [--role ROLE] [--non-interactive] "<prompt>"`：
  * 若指定 `--server` 或检测到本机默认常驻 Daemon 运行中，自动读取 `SYMPHONY_API_KEY` 或 `<state_dir>/daemon.token` 连接；若未运行常驻 Daemon，自动拉起**绑定 `127.0.0.1:0`（随机空闲端口）+ 私有内存/独立临时令牌**的临时进程，**严禁覆盖常驻 `<state_dir>/daemon.token`**，退出时优雅回收；
  * 订阅 SSE 实时输出；遇到 `approval.required` 时：TTY 终端默认交互展示 `diff_preview` / `taint_chain` 并等待用户输入 `[y/s/n]`，在 `--non-interactive` 模式下默认自动 `deny`（防止 CI 挂死）并返回退出码 `2`；
  * 标准退出码：`0` 成功、`1` 运行失败、`2` 被门控拒绝/用户取消、`3` 配置或鉴权错误。

---

## 5. 强制执行门（`ExecutionGate`）、三区沙盒与污点状态机

### 5.1 运行时能力令牌 + 静态 AST 双重防绕过
* **运行时不可伪造强制**：`BaseTool._execute(self, capability: _GateCapabilityToken, params: dict, ctx: ToolExecContext)` 校验仅由 `governance/gate.py` 与 `runtime/scout_worker.py` 内部签发的对象实例；无合法令牌直接抛出 `SecurityError`（彻底封堵 `getattr` / `to_thread` 反射绕过）。
* **CI 静态门禁**：`test_no_direct_tool_execute_bypass` 扫描全仓，除 `governance/gate.py` 与 `runtime/scout_worker.py` 外禁止直接调用工具执行方法。

### 5.2 强类型 `ToolManifest`（Fail-Closed）

```python
@dataclass(frozen=True)
class ToolManifest:
    name: str
    risk_level: Literal["P2", "P1", "P0"]
    side_effect: Literal["none", "local_write", "external_net"]
    allowed_zones: frozenset[Literal["untrusted", "privileged", "judge_isolated"]]
    path_fields: tuple[str, ...] = ()          # 自动走 WorkspacePathGuard 校验的参数名
    url_fields: tuple[str, ...] = ()           # 自动走 AsyncNetGuard 校验的参数名
    produces_taint: bool = False               # 输出是否天然产生不可信污点
    timeout_s: float = 30.0
    max_output_bytes: int = 65536              # 64 KiB
    max_calls_per_run: int = 20
```
* 未注册 Manifest 的工具一律 `DENY`。
* M1 内置完整工具集与明确 `allowed_zones`：
  * `file_read`（P2，`allowed_zones={"privileged", "judge_isolated"}`）、`search_corpus`（P2，`allowed_zones={"privileged", "judge_isolated"}`）、`list_dir`（P2，`allowed_zones={"privileged"}`）；
  * `file_write`（P1，`allowed_zones={"privileged"}`）、`file_edit`（P1，`allowed_zones={"privileged"}`）、`file_delete`（**P0**，`allowed_zones={"privileged"}`，保证 M1 端到端验证 `P0` 与 `SHIELD_THEN_ASK` 路径）；
  * `web_fetch`（P2，`side_effect="external_net"`，`allowed_zones={"untrusted"}`，`produces_taint=True`）。

### 5.3 `ExecutionGate` 七步管线、文件锁与双守卫
1. **内存态取消/状态直判（不等待写队列）**：Run 处于 `cancelled` / `failed` / `completed` 或 Worker 处于 `suspended` / `cancelled` / `failed` / `completed` 时立刻拒绝；读取 `effective_mode`（`build → plan` 实时收紧，且**立即废止该 Run 此前授予的所有 `run_scope` 许可**）。
2. **Manifest & 区域白名单校验（Fail-Closed）**：校验 `tool_name` 已注册、在 `role.allowed_tools` 中且 `trust_zone in manifest.allowed_zones`。
3. **声明式参数硬守卫**：
   * **`WorkspacePathGuard`（覆盖 `path_fields` 与目录遍历每条目）**：
     * 路径统一做 Unicode NFC + POSIX `/` + `casefold()` 匹配；
     * **内置不可覆盖递归黑名单**：`**/.git`、`**/.git/**`、`**/.gitmodules`、`**/.gitattributes`、`**/.env`、`**/.env.*`、`**/.envrc`、`**/symphony.yaml`、`**/symphony.yml`、`**/.symphony/**`、`**/*.pem`、`**/*.key`、`**/*.p12`、`**/*.pfx`、`**/*id_rsa*`、`**/*id_ed25519*`、`**/.npmrc`、`**/.pypirc`、`**/.netrc`、`**/.ssh/**`、`**/.aws/**`、`**/.gnupg/**` + 服务端 `state_dir`/配置目录绝对路径；
     * **自动执行高危目标升档**：所有 `side_effect == "local_write"` 工具（含 `file_write`、`file_edit`、`file_delete`）作用于 `**/.vscode/**`、`**/.github/workflows/**`、`**/AGENTS.md`、`**/CLAUDE.md`、`**/Makefile`、`**/pyproject.toml`、`**/setup.py`、`**/conftest.py`、`**/package.json`、`**/.mcp.json` 时，动态将本次动作 **`effective_risk` 升档为 `P0`**；
     * **防 TOCTOU / Symlink / 硬链接 / FIFO**：POSIX 使用锚定 `root_fd` 逐级 `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`（Linux 可用 `openat2` + `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`），叶节点用 `O_NOFOLLOW | O_NONBLOCK` 打开并 `os.fstat(fd)` 校验 `S_ISREG` 且拒绝硬链接（`st_nlink > 1`，文档需显式提示 `pnpm`/Nix 强硬链接依赖目录将被保守拦截）；写入在同 `dir_fd` 创建 `O_CREAT | O_EXCL | O_NOFOLLOW` 临时文件后 `os.replace` 原子替换（Windows 复用短退避重试）；
     * **并发路径锁**：所有写/改/删操作按归一化真实路径获取 `asyncio.Lock`；
     * **`list_dir` / `search_corpus`**：`followlinks=False`，对每个遍历条目调用 `check_entry()` 过滤敏感路径与逃逸符号链接；`search_corpus` 接入 `threading.Event` 协作取消、`max_files_scanned=10_000` 及正则长度/超时护栏。
   * **`AsyncNetGuard`（覆盖 `url_fields`）**：
     * 强制 `httpx.AsyncClient(trust_env=False, follow_redirects=False, verify=True)`（阻断代理环境变量与 `~/.netrc` 自动读盘）；
     * 自定义 `httpcore.AsyncNetworkBackend.connect_tcp`：**单次 DNS 解析 → 校验所有返回 IP → 直接向已校验固定 IP 建连**，保留原始 `Host` 头与 TLS `server_hostname`（彻底消灭 DNS Rebinding TOCTOU）；
     * **Fail-Closed 公网单播白名单**：递归解包 `ipv4_mapped` / `sixtofour` / `teredo`，显式拒绝 `100.64.0.0/10`（CGNAT/阿里云元数据）、`0.0.0.0/8`、`198.18.0.0/15`、`64:ff9b::/96`、`64:ff9b:1::/48`、`fec0::/10`，且要求 `ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)`；
     * 仅放行端口 `{80, 443}`、拒绝含 `userinfo` 的 URL、手动逐跳重定向（最多 5 跳、共享总超时 15s、每跳剥离 `Authorization`/`Cookie`/`Proxy-Authorization`）、流式读取同时对**压缩前线缆字节与解压后字节**双双施加 2 MiB 硬上限。
4. **原子预算预扣与频控（`BudgetTracker`）**：在 `asyncio.Lock` 内检查并**原子预扣** Run 级 + Session 级配额与短窗口同工具频控；超限确定性返回 `DENY`；若后续被审批拒绝或执行失败则原子回滚预扣计数。
5. **污点裁决、只读先例检查与原子 CAS 审批 FSM**（见 5.5 与 5.6 节）。
6. **有界执行**：写操作在持路径锁前复检 `base_file_sha256`（防止审批期间并发文件漂移 TOCTOU，漂移则返回 `conflict`）；`asyncio.wait_for(..., timeout=manifest.timeout_s)` 包裹，截断超长输出至 `max_output_bytes`。
7. **全链路脱敏落库与文件污点登记**：经 `SecretRegistry` 脱敏后原子写入 `tool_calls`；若 `TAINTED` Worker 创建或修改了工作区文件（**包括 `allowed_once` 与 `scoped_approved` 写入**），必须同步写入 `tainted_artifacts` 表；若 `file_delete` 成功删除文件，同步清理其 `tainted_artifacts` 记录。

### 5.4 Zone 1（`Scout`）跨平台无密钥独立子进程隔离
* **跨平台启动与标准输出隔离**：调用 `subprocess_exec(sys.executable, "-I", str(scout_worker_path), "--pkg-root", validated_pkg_root)`（源码态与安装态均可稳定加载，不依赖 `PYTHONPATH`）；子进程入口第一行执行 `rpc_fd = os.dup(1); os.dup2(2, 1)`，将后续第三方库的 Python `print` 与 C 级 `stdout` 全部导向 `stderr`，仅通过 `os.fdopen(rpc_fd, ...)` 传输单行 JSON-RPC（与 `close_fds=True` 完全兼容，无需透传额外 fd；父进程 `StreamReader` 行上限 `256 KiB`）。
* **彻底环境与目录隔离**：
  * 创建权限 `0700` 的独立临时目录 `isolated_tmpdir`（`try/finally` 必清理），强制 `cwd=isolated_tmpdir`、`close_fds=True`；
  * 显式白名单构造 `env`：POSIX 仅 `{PATH, LANG, LC_ALL, HOME=isolated_tmpdir, TMPDIR=isolated_tmpdir, PYTHONUTF8=1}`；Windows 仅 `{PATH, SYSTEMROOT, COMSPEC, USERPROFILE=isolated_tmpdir, HOME=isolated_tmpdir, TEMP=isolated_tmpdir, TMP=isolated_tmpdir, PYTHONUTF8=1}`——**100% 剔除全部 `*_API_KEY`/`*_SECRET`/`*_TOKEN`/`AWS_*`/`GH_*`/`SYMPHONY_*`/`*_PROXY`**，且覆写 `HOME` 阻断回退 `/etc/passwd` 读真实家目录。
* **资源上限与进程组强杀**：POSIX 加载第三方库前施加 `setrlimit`（`RLIMIT_AS=512 MiB`、`RLIMIT_CPU=20s`、`RLIMIT_FSIZE=4 MiB`、`RLIMIT_NOFILE=64`）；父进程并发流式读取 `stdout`/`stderr` 并各设 `256 KiB` 总字节上限，超时或超限在 POSIX 以 `start_new_session=True` + `os.killpg(proc.pid, SIGKILL)`、Windows 以 `CREATE_NEW_PROCESS_GROUP` + `proc.kill()` 彻底终止子进程组。

### 5.5 全链路单调污点状态机（防洗白 + 斩断外发 + 防审批疲劳）

```mermaid
stateDiagram-v2
    [*] --> CLEAN: 人类指令 / trusted 工作区洁净文件
    CLEAN --> TAINTED: 消费 Scout / untrusted 工作区 / tainted_artifacts / 含污点历史消息
    TAINTED --> TAINTED: DAG 下游 / Join 合并 / 跨 Run 历史 / 叠加单 Run 路径许可 (Worker 恒留 TAINTED)
    TAINTED --> CLEAN: 仅经 POST /handoff_clean 人类审阅重编开启全新干净 Session (不改原会话与磁盘污点)
```

**五大防绕过硬不变量：**
1. **跨节点/跨轮次全链路继承**：FanOut 兄弟分支严格隔离，Join 节点取 `union(parent.taint_ids)`；`scout → plan → worker` 派发、子 Run、以及读取含污点 `session_messages` 的新 Run **强制继承全部 `taint_ids`**。
2. **文件级污点台账（堵死“写后再读”与“删会话洗白”）**：任何 `TAINTED` Worker 创建/修改的工作区文件（含 `allow_once` 与 `scoped_approved`），均以规范化键 `(workspace_root_key, rel_path_key)`（`realpath + POSIX '/' + Unicode NFC + casefold()`）写入 `tainted_artifacts`；`last_run_id` 外键设为 `ON DELETE SET NULL`（**删除历史会话绝不抹除磁盘文件污点**）。只要台账中存在该文件记录，任何后续 `CLEAN` Worker 经 `file_read`/`search_corpus` 读取即立刻继承污点变为 `TAINTED`；仅当文件经 `file_delete` 删除或人类显式审计清理时移除记录。
3. **外部仓库默认污点（`workspace_trust`）**：`sessions.workspace_trust == "untrusted"` 时，读取该工作区任意文件内容均自动附带 `taint_id`（`source_type='untrusted_workspace_file'`）；非 `workspace.trusted_roots` 内的路径不可设为 `"trusted"`。
4. **斩断 Lethal Trifecta 外发链（精确 URL 匹配，禁用 `Origin` 匹配）**：一旦 Run/Session 满足 `tainted == 1` 或 `privileged_data_accessed == 1`（读取过 `trusted` 工作区私有文件），`web_fetch` **仅放行与人类原始 Prompt 中逐字出现的规范化完整 URL 完全一致**的请求（`scheme + host + port + exact path + exact query`，仅忽略 `#fragment`）；任何不同路径、追加/改写 Query 参数或未出现在 Prompt 中的 URL，**无论 `plan` 还是 `build` 模式一律强制升档为 `ASK`（优先级高于 `P2 -> ALLOW`）**。
5. **防审批疲劳受控出口（严禁 LLM 自清污点）**：
   * `allow_for_run_scope`：**Worker 始终保持 `TAINTED` 状态不变**，仅在 `ExecutionGate` 叠加一条绑定 `run_id` 的 `P1` 局部写入凭据；`scope_paths` **仅接受非空、规范化、不含任何通配符（严禁 `*`/`**`/`?`、空串、`.`、`./`、`..`、绝对路径或逃逸 symlink）的显式相对文件路径或具体子目录前缀**（如 `src/api/`、`docs/guide.md`），校验必须在 `WorkspacePathGuard` 敏感黑名单与高危文件 `P0` 升档**之后**执行；永不覆盖 `P0`、`web_fetch` 或跨 Run；写入产物仍照常记入 `tainted_artifacts`；一旦会话执行 `build → plan` 降级，在途 `run_scope` 许可立即失效。
   * `POST /v1/sessions/{id}/handoff_clean` 必须满足 4 条硬不变量：① 创建并返回**全新 `session_id`**，强制**继承父会话的 `workspace_trust`**（绝不把 `untrusted` 仓库洗成 `trusted`）；② 绝不修改父会话污点态，绝不删除磁盘 `tainted_artifacts`；③ 新会话零继承父 `session_messages`，`clean_prompt` 硬上限 `16 KiB`；④ `declassified_by` 严格派生自鉴权主体，且该端点**永不暴露为 Agent Tool**。

**统一风险裁决表（全局唯一真源，由高优先级至低优先级匹配）：**

| 优先级 | 上下文状态 | 动作 / 有效风险（含高危文件升档 `effective_risk`） | `plan` 模式 | `build` 模式 |
|---|---|---|---|---|
| **1（最高）** | `TAINTED` 或 `privileged_data_accessed` | `external_net`（`web_fetch` 请求非 Prompt 精确完整 URL） | **`ASK`** | **`ASK`** |
| **2** | `CLEAN` | `P2`（Workspace 内只读 / Prompt 精确 URL） | `ALLOW` | `ALLOW` |
| **3** | `CLEAN` | `P1`（Workspace 内写/改） | `ASK`（若角色具写权限；`plan` 角色 Step 2 即 `DENY`） | `ALLOW`（受预算约束） |
| **4** | `CLEAN` | `P0`（删除 / 构建与 IDE 自动执行文件 / 外发） | `DENY` | `ASK` |
| **5** | `TAINTED` | `P2`（Workspace 内只读） | `ALLOW`（记污点审计） | `ALLOW`（记污点审计） |
| **6** | `TAINTED` | `P1`（Workspace 内写/改） | `DENY` | **`ASK`**（支持 `allow_once` 或受限 `allow_for_run_scope`） |
| **7** | `TAINTED` | `P0`（含高危构建文件动态升档 `P0`） | `DENY` | **`SHIELD_THEN_ASK`**（强制先过异构 `shield` 放行，再经人类二次确认） |

*注：只读先例（M1 仅加载 `source='policy'`）遵循 `DENY > ALLOW`，且**绝对禁止**放宽 `TAINTED`、`P0`、`external_net` 外发升档、`WorkspacePathGuard` 或 `AsyncNetGuard`。*

### 5.6 审批原子 CAS 有限状态机（FSM）与 Judge Fail-Closed 契约

```mermaid
stateDiagram-v2
    [*] --> pending: ASK
    [*] --> shield_running: SHIELD_THEN_ASK (require_shield_approve=1)
    pending --> allowed_once: /decide allow_once (CAS)
    pending --> allowed_run_scope: /decide allow_for_run_scope (P1 & require_shield=0 only, CAS)
    pending --> denied: /decide deny (CAS)
    pending --> shield_running: /decide escalate_to_shield (CAS)
    pending --> expired: TTL到期
    pending --> cancelled: Run取消 / 重启对账
    shield_running --> shield_reviewed: Shield完成 (若 require_shield_approve=1 仅限 verdict=approve; 顺延 TTL)
    shield_running --> denied: require_shield_approve=1 且 verdict=block / 解析失败 / 超时
    shield_running --> cancelled: Run取消 / 重启对账
    shield_reviewed --> allowed_once: /decide allow_once (CAS)
    shield_reviewed --> allowed_run_scope: /decide allow_for_run_scope (P1 & require_shield=0 only, CAS)
    shield_reviewed --> denied: /decide deny (CAS)
    shield_reviewed --> expired: 顺延TTL到期
    shield_reviewed --> cancelled: Run取消 / 重启对账
```

* **`action_digest` 完整构成**：`sha256(canonical_json({"run_id", "worker_id", "tool_name", "normalized_params", "workspace_root", "effective_risk", "taint_ids": sorted(taint_ids), "base_file_sha256"}))`（`canonical_json` 固定 `sort_keys=True, separators=(",", ":"), ensure_ascii=False`；新建文件 `base_file_sha256 = "<absent>"`；`approvals.risk_level` 与 `action_digest` 一律绑定动态升档后的 **`effective_risk`**）。
* **单条 SQL 原子 CAS**：`UPDATE approvals SET status=?, decided_by=?, decision_note=?, decided_at=? WHERE id=? AND action_digest=? AND status IN (...) AND expires_at > ?`；其中 `allow_for_run_scope` 额外追加 `AND risk_level = 'P1' AND require_shield_approve = 0 AND tool_name != 'web_fetch'`；`shield_reviewed` 态禁止再次提交 `escalate_to_shield`（返回 `409 Conflict`）；单笔审批单终结后永久不可复用。
* **Judge Fail-Closed 契约**：传给 `crit`/`shield` 的 Diff/文件内容一律使用带随机 Nonce 的 `<untrusted_artifact_<nonce>>` 包裹，严禁注入 Worker 历史或原始网页全文；强制严格 Pydantic Schema 校验 Judge 返回 JSON（`verdict: Literal["approve", "block"]`, `findings: list[...]`），**任何格式错误、字段缺失或超时一律 Fail-Closed 判定为 `block`**。

---

## 6. SQLite WAL 存储架构与完整 DDL

### 6.1 协程安全读写分离与脱敏落库
* **统一连接工厂**：`isolation_level=None` + 强制注入每连接 PRAGMA（`foreign_keys=ON`、`busy_timeout=5000`、`temp_store=MEMORY`）；写连接启用 `journal_mode=WAL`、`synchronous=NORMAL`、`wal_autocheckpoint=1000`；只读连接启用 `mode=ro` + `PRAGMA query_only=ON`。
* **初始化顺序与停机清理**：引擎启动时由单写线程先建库、设 `0600` 权限（目录 `0700`）、完成 `schema.sql` 迁移并执行**崩溃对账事务**，之后才开放读线程池（`ThreadPoolExecutor(max_workers=4)`）；优雅停机时关闭读池并执行 `PRAGMA wal_checkpoint(TRUNCATE)`。
* **跨表原子性**：写线程提供 `write_tx(fn)`（`BEGIN IMMEDIATE ... COMMIT`），审批创建 + Worker 置态 + `approval.required` 事件在**同一事务**内提交后再触发有序广播。
* **全出口 `SecretRegistry` 脱敏与结构保真截断**：启动时登记全部运行时加载的 API Key、`SYMPHONY_API_KEY` 以及自动生成的回环 `daemon.token`（含原值、URL 编码与 Base64 形式）并叠加扩展正则集（`sk-ant-*`、`sk-*`、`AIza*`、PEM 块、JWT、`Bearer`、URL Basic Auth），在**存储写入层与 SSE 发射层唯一出口**覆盖所有自由文本列（含 `diff_preview`、`input_preview`、`error_message`、`output_text`、`content_json`、`payload_json`）。**脱敏与长度截断必须在 `json.dumps()` 之前作用于内部字符串字段值**（超限截断并附 `"truncated": true` 标记，普通列限 16 KiB、`session_messages.content_json` 限 256 KiB），严禁对序列化后的 JSON 文本直接切片，确保所有 `*_json` 列 100% 合法可解析。

### 6.2 完整 DDL（`opensymphony/storage/schema.sql`）

```sql
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    workspace_root TEXT NOT NULL,
    workspace_trust TEXT NOT NULL CHECK (workspace_trust IN ('trusted', 'untrusted')),
    mode TEXT NOT NULL CHECK (mode IN ('plan', 'build')),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    privileged_data_accessed INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    parent_run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    mode TEXT NOT NULL CHECK (mode IN ('plan', 'build')),
    status TEXT NOT NULL CHECK (status IN (
        'queued', 'running', 'waiting_approval', 'completed', 'failed', 'cancelled'
    )),
    entry_role TEXT NOT NULL,
    input_preview TEXT NOT NULL DEFAULT '',
    output_text TEXT NOT NULL DEFAULT '',
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    privileged_data_accessed INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL,
    error_message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_runs_session ON runs(session_id, created_at DESC);

CREATE TABLE IF NOT EXISTS workers (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    trust_zone TEXT NOT NULL CHECK (trust_zone IN ('untrusted', 'privileged', 'judge_isolated')),
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'created', 'running', 'waiting_approval', 'suspended', 'completed', 'failed', 'cancelled'
    )),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    prefix_hash TEXT NOT NULL DEFAULT '',
    output_text TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    finished_at REAL
);
CREATE INDEX IF NOT EXISTS idx_workers_run ON workers(run_id);

-- 持久化 Append-Only 对话历史 (支撑重启恢复、M2 TUI 历史渲染与跨 Run 污点继承)
CREATE TABLE IF NOT EXISTS session_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant', 'tool')),
    content_json TEXT NOT NULL,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_session ON session_messages(session_id, id);

-- 持久化事件流 (worker.delta 经服务端聚合脱敏后落库，支撑 Last-Event-ID 无损续传)
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_run_seq ON events(run_id, seq);

CREATE TABLE IF NOT EXISTS llm_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    role TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    prefix_hash TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    cache_creation_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL,
    pricing_known INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0.0,
    success INTEGER NOT NULL DEFAULT 1,
    error_type TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_run ON llm_calls(run_id);
CREATE INDEX IF NOT EXISTS idx_llm_prefix ON llm_calls(prefix_hash);

CREATE TABLE IF NOT EXISTS taint_provenance (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL CHECK (source_type IN (
        'web_fetch', 'untrusted_workspace_file', 'scout_output', 'tainted_artifact'
    )),
    source_uri TEXT NOT NULL,
    producer_worker_id TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_taint_run ON taint_provenance(run_id);

-- 文件级污点台账 (阻断“受污点写入 → 洁净 Worker 回读”及“删会话洗白”与大小写路径绕过)
CREATE TABLE IF NOT EXISTS tainted_artifacts (
    workspace_root_key TEXT NOT NULL,   -- realpath + POSIX '/' + Unicode NFC + casefold()
    rel_path_key TEXT NOT NULL,         -- 相对路径 + POSIX '/' + Unicode NFC + casefold()
    rel_path_display TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    taint_ids_json TEXT NOT NULL,
    last_run_id TEXT REFERENCES runs(id) ON DELETE SET NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (workspace_root_key, rel_path_key)
);

CREATE TABLE IF NOT EXISTS tool_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    role TEXT NOT NULL,
    trust_zone TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN (
        'allow', 'deny', 'ask', 'approved', 'scoped_approved',
        'guard_triggered', 'budget_exceeded', 'timeout', 'conflict'
    )),
    risk_level TEXT NOT NULL CHECK (risk_level IN ('P2', 'P1', 'P0')),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    params_preview TEXT NOT NULL DEFAULT '',
    result_status TEXT NOT NULL DEFAULT '',
    duration_ms REAL NOT NULL DEFAULT 0.0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_run ON tool_calls(run_id);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    worker_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    base_file_sha256 TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL CHECK (risk_level IN ('P2', 'P1', 'P0')),
    tainted INTEGER NOT NULL DEFAULT 0,
    taint_ids_json TEXT NOT NULL DEFAULT '[]',
    diff_preview TEXT NOT NULL DEFAULT '',
    require_shield_approve INTEGER NOT NULL DEFAULT 0,
    shield_worker_id TEXT NOT NULL DEFAULT '',
    shield_verdict TEXT NOT NULL DEFAULT '' CHECK (shield_verdict IN ('', 'approve', 'block')),
    shield_findings_json TEXT NOT NULL DEFAULT '[]',
    scope_paths_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (status IN (
        'pending', 'shield_running', 'shield_reviewed',
        'allowed_once', 'allowed_run_scope', 'denied', 'expired', 'cancelled'
    )),
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    decided_at REAL
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at);

CREATE TABLE IF NOT EXISTS precedents (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL CHECK (source IN ('policy', 'human_approved', 'auto_observed')),
    workspace_root TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    path_scope TEXT NOT NULL,
    max_risk_level TEXT NOT NULL CHECK (max_risk_level IN ('P1', 'P2')),
    requires_clean INTEGER NOT NULL DEFAULT 1 CHECK (requires_clean = 1),
    approved INTEGER NOT NULL CHECK (approved IN (0, 1)),
    conditions_json TEXT NOT NULL DEFAULT '[]',
    reasoning TEXT NOT NULL DEFAULT '',
    expires_at REAL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_precedents_lookup
    ON precedents(source, workspace_root, tool_name);
```

---

## 7. M1 验收门禁（DoD）与定向回归 / 安全 PoC 测试矩阵

### 7.1 定量验收标准
1. **跨平台 CI 全绿**：`ubuntu-latest` + `windows-latest` 上 `ruff check` 0 告警、`pytest -m "not network"` 全绿、`.whl` 脱离源码树安装验证通过。
2. **并发与吞吐**：10 路流式异构并发 Worker 跑 100 轮（含碎 Token 注入 + 并发审批），0 死锁、0 `database is locked`、审批写延迟 P99 `< 50ms`、结束 `wal_checkpoint(TRUNCATE)` `busy=0`、活跃 Worker 与句柄归零。
3. **前缀缓存精度**：多轮对话与 6 路并发 FanOut 的 `prefix_hash`（含 `tools`）100% 稳定；Anthropic 与 OpenAI 归一化均满足 `cached_tokens + cache_creation_tokens <= prompt_tokens`。
4. **安全与门控全绿**：下方 27 项定向回归与安全 PoC 用例 100% 通过。

### 7.2 必补定向回归与安全 PoC 清单

| 域 | 测试名称 | 核心验证目标 |
|---|---|---|
| **鉴权与网络边界** | `test_loopback_requires_ephemeral_token_and_rejects_dns_rebinding_host_or_origin` | 默认回环生成 `0600` 临时令牌；无令牌 `401`；伪造 `Host`/`Origin` `403`；未鉴权 `/v1/health` 仅吐 `{"status":"ok"}` |
| **鉴权与网络边界** | `test_non_loopback_and_weak_key_refuse_startup` | 非回环（含多 IP 解析任一非环回）无强密钥或 `<32` 弱密钥均拒启 |
| **配置与工作区** | `test_session_create_rejects_workspace_root_outside_allowed_roots_and_db_dir` | 拒绝 `/`、`$HOME`、越界目录与 SQLite/Token 祖先目录（`403`）；非 `trusted_roots` 传 `workspace_trust="trusted"` 返回 `403` |
| **配置与工作区** | `test_workspace_symphony_yaml_cannot_override_provider_url_env_or_governance` | 外部仓库配置企图改 `base_url`/`api_key_env`/`taint_escalation`/`trust_zone` 或经 `default_role_models` 降级 `crit`/`shield` 被拒；拒绝 YAML 标签与未知键 |
| **门禁与能力令牌** | `test_direct_tool_execution_without_gate_capability_token_raises_security_error` | 运行时无 `_GateCapabilityToken` 直接调工具抛 `SecurityError` + AST 门禁通过 |
| **门禁与能力令牌** | `test_manifest_driven_guards_and_unregistered_tool_fails_closed` | 未注册工具 `DENY`；声明 `path_fields`/`produces_taint` 的工具零硬编码自动生效 |
| **文件系统安全** | `test_path_guard_blocks_case_variant_nested_env_and_full_git_tree` | 拦截 `.ENV`、`sub/.env.local`、`.git/config.worktree`、`.git/HEAD`、`Key.PEM`、`symphony.yaml`/`symphony.yml` |
| **文件系统安全** | `test_path_guard_blocks_hardlink_fifo_and_parent_dir_symlink_toctou` | 拦截工作区外 symlink、中间目录 symlink 替换、硬链接别名与 FIFO 管道 |
| **文件系统安全** | `test_search_corpus_and_list_dir_filter_sensitive_files_and_cancel_cleanly` | `search_corpus`/`list_dir` 0 泄露敏感文件与逃逸 symlink，支持取消与文件上限 |
| **SSRF 防护** | `test_net_guard_pins_validated_ip_against_dns_rebinding_toctou` | 二次 DNS 变 `127.0.0.1` 时仍只连首次校验通过的固定公网 IP |
| **SSRF 防护** | `test_net_guard_blocks_cgnat_nat64_ipv4_mapped_ports_and_trust_env_netrc` | 拦截 `100.100.100.200`、`64:ff9b::7f00:1`、`::ffff:169.254.169.254`、`0.1.2.3`、非 80/443 端口、代理与 `~/.netrc` |
| **SSRF 防护** | `test_net_guard_blocks_gzip_bomb_and_strips_redirect_auth_headers` | 解压超 2 MiB 立即中止；跨域名 302 剥离 `Authorization`/`Cookie` |
| **Scout 子进程** | `test_scout_subprocess_isolated_cross_platform_and_rlimits` | 源码态与跨 Linux/Windows 可启动，无任何密钥环境变量、独立 `0700` `HOME`/`cwd`、`os.dup(1)` 管道隔离、`setrlimit` 生效 |
| **Scout 子进程** | `test_scout_stdout_stderr_flood_kills_only_child_process_group` | 刷屏与孙进程均被进程组强杀，主 Server 存活且临时目录清空 |
| **污点防洗白** | `test_taint_persists_across_file_write_session_delete_and_case_variant_read` | `TAINTED` 写入 `Notes.md` 后删除原 Session，新 `CLEAN` Session 读 `notes.md` 仍强制转 `TAINTED` 并触发审批 |
| **污点防洗白** | `test_taint_propagates_across_dag_join_plan_to_worker_and_next_session_run` | FanOut 兄弟隔离、Join 合并、跨 Run 读取 `session_messages` 严格继承污点 |
| **污点与外发** | `test_tainted_or_privileged_run_blocks_same_origin_and_unprompted_web_fetch` | 读工作区私有文件或受污染后，即使与 Prompt 同 Origin 但路径/Query 不同的 `web_fetch`（如 `?leak=secret`）必触发 `ASK` |
| **审批与可用性** | `test_approval_escalate_to_shield_fsm_tainted_p0_and_fail_closed_judge` | `TAINTED + P0`（含写入 `pyproject.toml`/`setup.py` 等升档 `P0`）走 `SHIELD_THEN_ASK`；Shield `block` 或畸形 JSON 不可被 `allow_once` 绕过；禁二次升级 |
| **审批与并发** | `test_approval_rejects_file_drift_toctou_double_decide_and_client_decided_by` | 目标文件哈希漂移拒写；并发 5 次 `/decide` 至多 1 次成功；忽略客户端伪造 `decided_by`；晚到 `/cancel` 不覆写终态 Run |
| **审批与可用性** | `test_scoped_run_approval_handoff_clean_and_strict_scope_paths` | 拒空串/`.`/`..`/通配符 `*`/`**`/`?`；`scoped_approved` 写盘仍记 `tainted_artifacts`；`build→plan` 立即废止 `run_scope`；`handoff_clean` 继承 `workspace_trust` 且不删 `tainted_artifacts` |
| **模式与先例** | `test_mid_run_mode_downgrade_tightens_and_plan_to_build_never_escalates_inflight` | `build→plan` 立即收紧在途 Run；`plan→build` 不热提权在途 `plan` Run |
| **模式与先例** | `test_policy_precedent_never_bypasses_tainted_or_other_workspace_and_deny_wins` | 先例绝不放宽 `TAINTED`/`P0`/跨工作区；`DENY` 永远压过 `ALLOW` |
| **脱敏与权限** | `test_redaction_scrubs_split_sse_deltas_daemon_token_diff_preview_and_0600_db` | 跨 4 字节切片密钥、自动生成 `daemon.token`、`diff_preview`、`error_message` 全表 0 明文；JSON 截断保持合法 JSON；DB/Token 权限 `0600` |
| **SSE 与并发** | `test_streaming_coalescing_sse_ordered_reconnect_and_wal_checkpoint` | 10 路流式并发下随机断连 `Last-Event-ID` 5 次：严格递增、0 丢帧、0 重复、终态关流、`wal_checkpoint` `busy=0` |
| **会话并发** | `test_session_serializes_all_inflight_runs_and_method_card_id_allowlist` | 同 Session 并发提交任意重叠 Run（含 `plan`）返回 `409`；非法路径形式 `method_cards` 被拒 |
| **恢复与预算** | `test_server_restart_reconciles_orphans_and_atomic_budget_under_10_workers` | 重启对账清理僵尸 Run/Approval；10 路并发争抢 `max_write_ops=5` 严格不超发 |
| **路由、历史与打包** | `test_heterogeneity_usage_normalization_prefix_hash_restart_history_and_wheel` | 禁同 URL 同模型别名绕过；单 Key 延迟就绪；Anthropic/OpenAI 归一化与 `prefix_hash` 含 `tools`；重启恢复 `session_messages`；`.whl` 打包验证与 CLI 临时 Daemon 独立端口/令牌 |

---

## 8. Shield + Crit 双审问题闭环追踪表

| 轮次 / 来源 ID | 问题摘要 | 修订位置 |
|---|---|---|
| R1 · Shield C-1 / Crit M5 | 回环默认无鉴权 + DNS Rebinding / CSRF 自审批 | §4.1（回环自动生成 `0600` 临时令牌 + `Host`/`Origin` 强校验 + 极简 `/v1/health`） |
| R1 · Shield C-2 / Crit C6 | `POST /v1/sessions` 任意 `workspace_root` 与 DB 目录逃逸 | §3.1 + §4.2（`allowed_roots` 白名单 + 状态/DB 外置 `state_dir` 并进黑名单） |
| R1 · Shield C-3 / M-3 | 外部仓库 `symphony.yaml` 窃取环境变量/关治理 + YAML 载荷安全 | §3.1（两级信任域分层 + `yaml.safe_load` + `extra="forbid"` + `symphony.yaml`/`yml` 入黑名单） |
| R1 · Shield C-4 / Crit C5 | 文件回读/DAG/跨 Run 污点洗白、Lethal Trifecta 外发与审批疲劳 | §5.5 + §6.2（`tainted_artifacts` 台账、全链路继承、`workspace_trust`、外发升档、随机 Nonce、`allow_for_run_scope` & `handoff_clean`） |
| R1 · Shield C-5 / Crit H2 | SSRF DNS Rebinding、`trust_env` 读 `~/.netrc`、CGNAT/NAT64 与解压炸弹 | §5.3（`trust_env=False` + `httpcore` 连接层 IP 固定 + 公网单播白名单 + 80/443 + 双层 2 MiB 上限） |
| R1 · Crit C1 / Shield H-5 | 逐 Token 写 SQLite 吞吐崩塌 + 跨分片/多列脱敏漏网 + `0600` 权限 | §4.3 + §6.1（服务端 75ms/512B 聚合 + 128 字符滑动窗口 `SecretRegistry` + 覆盖全列 + `0600`） |
| R1 · Crit C2 | SSE `Last-Event-ID` 竞态、乱序 `seq` 丢帧、回放背压风暴与终态不关流 | §4.3（写线程 `COMMIT` 后有序回调广播 + 先订阅后分页追平不误断 + 终态自动关流） |
| R1 · Crit C3 / Shield H-3 | `escalate_to_shield` 死锁、`TAINTED+P0` 绕过、TTL 过期、文件漂移与双点竞态 | §5.6 + §6.2（完整审批 FSM + `SHIELD_THEN_ASK` + 顺延 TTL + `base_file_sha256` 复检 + SQL 原子 CAS） |
| R1 · Crit C4 | 缺失 `session_messages`、Run 产物列、DAG Schema 与多标签页端点 | §4.2 + §6.2（补齐 `CreateRunRequest`、4 个会话/消息端点、`session_messages` 与 `output_text`） |
| R1 · Shield H-1 / Crit C6, L2 | 大小写 FS、`.git` 变体、父目录 symlink/硬链接/FIFO、`search_corpus` 越界与取消 | §5.3（`casefold` + 递归全 `.git` 黑名单 + 构建文件 `P0` + `openat`/`O_NOFOLLOW`/禁硬链接 + 路径锁 + `search_corpus` 过滤与取消） |
| R1 · Shield H-2 / Crit H2 | `python -I` 源码崩溃、Windows 环境变量/无 `killpg`、`HOME` 回退与无 `rlimit` | §5.4 + §1.2（脚本路径传参 + 跨平台 env 白名单与进程组强杀 + `HOME=tmpdir` + `setrlimit` + 诚实边界） |
| R1 · Crit H1 / H3 / H4 / H5 / H6 / H7 | 崩溃对账、缓存归一化、WAL 读池、单调模式、预算原子预扣、延迟异构校验 | §3.3 + §3.4 + §5.3 + §6.1（全量闭环） |
| R1 · Crit M1–M4 / Shield M-1–M-4, L-1–L-2 | Wheel 资源、异步测试基座、CLI 契约、能力令牌、`decided_by`、Judge Fail-Closed | §1.2 + §2.3 + §4.4 + §5.1 + §5.2 + §5.6（全量闭环） |
| **R2 · Shield N-1 / Crit NEW-H1** | `tainted_artifacts` 外键 `ON DELETE CASCADE` 删会话洗白 + 大小写主键错配 | §5.5 + §6.2（改 `ON DELETE SET NULL` + 规范化 `rel_path_key`（NFC+POSIX+casefold）主键 + 明确仅 `file_delete`/显式审计清除） |
| **R2 · Shield N-2 / Crit NEW-H2** | Lethal Trifecta 按 `Origin` 过宽（多租户同源外发）+ 客户端自设 `workspace_trust="trusted"` | §3.2 + §4.2 + §5.5（新增 `workspace.trusted_roots` 白名单强校验；删除 `Origin` 匹配改完整规范化 URL 精确匹配并写入统一裁决表高优行） |
| **R2 · Shield N-3** | 不可信工作区 `default_role_models` 可降级 `crit`/`shield` 审查模型 | §3.1（严禁工作区配置覆盖 `judge_isolated` 角色，且覆盖其他角色后重跑 `must_differ_from` 校验） |
| **R2 · Shield N-4 / Crit NEW-M1** | `scope_paths` 通配绕过、Mermaid 语义误导、`handoff_clean` 边界、JSON 截断破坏合法性、同 Session 并发只读 Run、动态 `effective_risk` | §4.2 + §5.3 + §5.5 + §5.6 + §6.1（严格相对路径禁通配、`build→plan` 废止 `run_scope`、Worker 恒留 `TAINTED`、`handoff_clean` 4 条硬不变量、序列化前字段截断、同 Session 严控 1 个在途 Run、`action_digest` 绑定 `effective_risk`） |
| **R2 · Shield L1–L5 / Crit NEW-L1** | `daemon.token` 脱敏与临时实例隔离、`os.dup(1)` 管道、`suspended` 态、晚到 `/cancel`、`method_cards` 白名单、CI Python 矩阵、`allowed_zones` 与补充高危文件 | §2.3 + §3.2 + §4.2 + §4.4 + §5.2 + §5.3 + §5.4 + §6.1（全部精准补齐） |
