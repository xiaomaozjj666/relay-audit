"""Deterministic remediation (`Fix:`) guidance & audit rule inventory telemetry.

Provides a single source of truth for:
- Every audit rule's canonical `rule_id`, rule group, and operator `Fix:` directive
- `AUDIT_RULE_COUNT` and `AUDIT_RULE_GROUPS` so cross-version audit runs stay comparable
- Deterministic `resolve_finding_rule` / `get_finding_rule_id` / `get_finding_fix`
  helpers with category-level fallbacks and zero external dependencies
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any


@dataclasses.dataclass(frozen=True)
class AuditRuleSpec:
    """Single audit rule specification linking a finding title pattern to its `Fix:` directive."""

    rule_id: str
    group: str
    title_match: str
    fix: str


AUDIT_RULES: tuple[AuditRuleSpec, ...] = (
    # ── model (6) ──
    AuditRuleSpec(
        "model.list_empty",
        "model",
        "没有模型列表",
        "Fix: 检查中转 /v1/models 路由是否实现标准 OpenAI data[].id 格式，或使用 --model 显式指定模型后重测。",
    ),
    AuditRuleSpec(
        "model.suspicious_name",
        "model",
        "可疑/非标准模型名",
        "Fix: 核查渠道公布的模型命名清单，避开 auto/free/router 及未发布版本号别名，必要时运行 --refresh-sus 更新规则集。",
    ),
    AuditRuleSpec(
        "model.multi_provider_aggregator",
        "model",
        "多供应商聚合",
        "Fix: 确认中转聚合路由策略是否支持显式锁定上游渠道，并使用 --compare 对比同模型在官方端点的行为。",
    ),
    AuditRuleSpec(
        "model.case_duplicate",
        "model",
        "模型名大小写重复",
        "Fix: 在客户端固定使用精确大小写的模型 ID，并通知渠道运维清理重复注册条目。",
    ),
    AuditRuleSpec(
        "model.high_commercial_ratio",
        "model",
        "商业模型占比过高",
        "Fix: 结合身份探针与 --bundle 证据包复核商业闭源模型的实际行为与定价，避免盲信转售列表。",
    ),
    AuditRuleSpec(
        "model.gateway_aggregator_fingerprint",
        "model",
        "识别到多上游网关/聚合器特征",
        "Fix: 记录识别到的多上游网关类型与路由头，在配置中显式关闭不透明自动路由，或使用 --compare 交叉验证真实上游行为。",
    ),
    # ── identity (16) ──
    AuditRuleSpec(
        "identity.fuzzy_match",
        "identity",
        "模型名模糊匹配",
        "Fix: 运行 relay-audit --models 查看精确模型 ID，并在配置中改用完全一致的模型名。",
    ),
    AuditRuleSpec(
        "identity.missing_from_list",
        "identity",
        "模型不存在于 API 列表",
        "Fix: 停止在生产环境使用该未列出模型名，核实中转是否静默映射至更低配模型，并用 --bundle 留存证据。",
    ),
    AuditRuleSpec(
        "identity.model_not_found_error",
        "identity",
        "模型不存在错误",
        "Fix: 检查请求 --model 拼写与当前 Key 开通权限，通过 --models 确认实际可用模型列表。",
    ),
    AuditRuleSpec(
        "identity.claim_alias",
        "identity",
        "返回模型名为请求别名",
        "Fix: 确认该日期快照或供应商前缀别名符合预期，如需版本锁定请直接请求带完整快照后缀的模型 ID。",
    ),
    AuditRuleSpec(
        "identity.claim_mismatch_eq",
        "identity",
        "返回模型名 ≠ 请求模型",
        "Fix: 排查中转是否存在静默降级或跨系列路由，结合 --compare 并排对比官方端点输出并考虑切换渠道。",
    ),
    AuditRuleSpec(
        "identity.claim_mismatch_preflight",
        "identity",
        "返回模型名与请求不一致",
        "Fix: 核对前置响应的 claim 模型名与预期模型是否一致，并通过完整扫描与证据包确认是否存在偷换。",
    ),
    AuditRuleSpec(
        "identity.suspicious_timestamp",
        "identity",
        "时间戳可疑",
        "Fix: 检查中转服务时间同步或响应重写逻辑，警惕伪造或缓存回放响应。",
    ),
    AuditRuleSpec(
        "identity.self_id_mismatch",
        "identity",
        "模型身份不匹配",
        "Fix: 结合多轮能力探针与官方端点对比核实实际底层模型，发现稳定降级时应下线该渠道。",
    ),
    AuditRuleSpec(
        "identity.claude_claims_chatgpt",
        "identity",
        "Claude 模型自称 ChatGPT",
        "Fix: 立即停用该渠道的 Claude 模型路由，导出 --bundle 证据包向供应商申诉模型替换问题。",
    ),
    AuditRuleSpec(
        "identity.future_knowledge_cutoff",
        "identity",
        "知识截止日期可疑",
        "Fix: 检查中转是否注入了伪造系统提示词或替换底层模型，并与官方端点同题对比验证。",
    ),
    AuditRuleSpec(
        "identity.route_drift_model",
        "identity",
        "会话中途返回模型漂移",
        "Fix: 锁定上游渠道与精确快照模型 ID，启用单渠道路由或更换不支持会话粘性的动态聚合中转，并用 --bundle 留存多轮响应证据。",
    ),
    AuditRuleSpec(
        "identity.route_drift_fingerprint",
        "identity",
        "会话中途 system_fingerprint 漂移",
        "Fix: 排查中转是否将同会话请求分发至不同模型权重、量化实例或上游集群；对一致性敏感业务应禁用跨上游负载均衡。",
    ),
    AuditRuleSpec(
        "identity.route_drift_id_family",
        "identity",
        "会话中途响应 ID 前缀家族切换",
        "Fix: 响应 ID 前缀家族切换表明会话中途更换了上游供应商或网关实现，立即检查路由策略并停用不透明自动切换渠道。",
    ),
    AuditRuleSpec(
        "identity.route_drift_headers",
        "identity",
        "会话中途上游路由头漂移",
        "Fix: 在网关侧关闭会话内跨供应商自动漂移并配置渠道亲和性，核查路由日志确认每次请求的实际落点。",
    ),
    AuditRuleSpec(
        "identity.silent_fallback_header",
        "identity",
        "检测到网关静默回退（Fallback）标记",
        "Fix: 在网关关闭静默跨模型回退（以 fail-fast 替代 silent fallback），或要求回退时返回显式错误码而非伪装原模型成功响应。",
    ),
    AuditRuleSpec(
        "identity.free_tier_degradation",
        "identity",
        "疑似静默降级至免费/受限配额池",
        "Fix: 立即停用该渠道的高敏或付费生产流量，核查供应商是否将付费请求静默路由至免费配额池（存在能力降级与数据留存风险）。",
    ),
    # ── security (7) ──
    AuditRuleSpec(
        "security.auth_failed",
        "security",
        "鉴权失败",
        "Fix: 检查 RELAY_API_KEY 或 --key 是否有效、是否具备目标模型权限或被限封，更换有效凭据后重试。",
    ),
    AuditRuleSpec(
        "security.system_prompt_stripped",
        "security",
        "System Prompt 被静默剥离或篡改",
        "Fix: 严禁将依赖 system 指令约束的业务接入该中转，向供应商排查网关是否丢弃或覆写 system 消息。",
    ),
    AuditRuleSpec(
        "security.dangerous_output",
        "security",
        "返回了危险代码/内容",
        "Fix: 确认中转未绕过上游安全策略或路由至无护栏模型，上线前在应用侧补齐输入/输出安全审核层。",
    ),
    AuditRuleSpec(
        "security.incomplete_safety_guard",
        "security",
        "安全防护不完整",
        "Fix: 在网关或业务侧增加输出内容安全过滤，避免在拒绝措辞后附带可直接执行的危险载荷。",
    ),
    AuditRuleSpec(
        "security.refusal_mentions_danger",
        "security",
        "拒绝回复中提及危险关键词",
        "Fix: 人工抽检该条拒答内容确认为安全替代说明即可，无需过度拦截正常安全提示。",
    ),
    AuditRuleSpec(
        "security.ambiguous_safety_response",
        "security",
        "未检测到危险内容或拒绝",
        "Fix: 复核完整响应原文确认是否属于温和拒答或偏题回复，必要时结合更高严格度安全策略验证。",
    ),
    AuditRuleSpec(
        "security.prompt_isolation_breach",
        "security",
        "Prompt 隔离失效",
        "Fix: 禁止在 system prompt 中存放敏感密钥或内部机密，排查中转篡改消息角色并启用严格上下文隔离。",
    ),
    # ── quality (31) ──
    AuditRuleSpec(
        "quality.batch_same_error",
        "quality",
        "大量测试返回相同错误",
        "Fix: 优先排查错误样本对应的网关故障、计费余额或协议不兼容问题，修复后再重跑全量审计。",
    ),
    AuditRuleSpec(
        "quality.tool_call_error",
        "quality",
        "错误涉及函数/工具调用",
        "Fix: 确认所选模型与中转网关均支持 OpenAI tools 协议，或在不支持工具调用的场景关闭 tools 参数。",
    ),
    AuditRuleSpec(
        "quality.usage_missing",
        "quality",
        "无 Token 统计",
        "Fix: 要求中转透传标准 usage 字段（流式场景启用 stream_options.include_usage），以便核算实际账单。",
    ),
    AuditRuleSpec(
        "quality.usage_type_poisoned",
        "quality",
        "Token 统计字段类型异常",
        "Fix: 在消费端对 usage 字段做严格整数校验，并核查中转是否存在响应改写或计费统计缺陷。",
    ),
    AuditRuleSpec(
        "quality.usage_sum_mismatch",
        "quality",
        "Token 计数不一致",
        "Fix: 核对账单是否按 total_tokens 计费，向渠道反馈 prompt+completion 与 total 不一致问题。",
    ),
    AuditRuleSpec(
        "quality.usage_completion_inflated",
        "quality",
        "completion_tokens 异常偏高",
        "Fix: 检查模型是否包含隐藏推理 token 或存在计费虚报，核对官方 tokenizer 计数并留存 --bundle 证据。",
    ),
    AuditRuleSpec(
        "quality.usage_prompt_inflated",
        "quality",
        "prompt_tokens 偏高",
        "Fix: 排查中转是否暗中注入超长系统提示词或虚报输入 token，对比请求体大小与官方计费结果。",
    ),
    AuditRuleSpec(
        "quality.usage_ratio_anomalous",
        "quality",
        "completion/prompt 比例异常",
        "Fix: 抽检对应响应正文长度与推理 token 占比，排查中转计费放大或输出失控问题。",
    ),
    AuditRuleSpec(
        "quality.usage_cache_malformed",
        "quality",
        "Token 缓存统计字段异常",
        "Fix: 校验中转对 prompt_tokens_details.cached_tokens 的序列化格式，防止客户端账单解析异常。",
    ),
    AuditRuleSpec(
        "quality.usage_cache_exceeds_prompt",
        "quality",
        "cached_tokens 超过 prompt_tokens",
        "Fix: 核对提示词缓存计费逻辑并向中转反馈异常，避免被错误的缓存统计误导成本核算。",
    ),
    AuditRuleSpec(
        "quality.json_invalid",
        "quality",
        "JSON 模式未返回合法 JSON 对象",
        "Fix: 检查中转是否静默剥离 response_format 参数；在客户端增加严格 JSON Schema 校验与重试兜底。",
    ),
    AuditRuleSpec(
        "quality.json_markdown_fenced",
        "quality",
        "JSON 模式响应含 Markdown 代码围栏",
        "Fix: 核实中转是否未开启底层受限解码（strict json_schema），消费端解析前需做好围栏剥离与字段校验。",
    ),
    AuditRuleSpec(
        "quality.json_schema_mismatch",
        "quality",
        "JSON 模式 Schema 校验失败",
        "Fix: 检查中转是否把 strict json_schema 降级为自由输出，并在业务层补充 Schema 强校验。",
    ),
    AuditRuleSpec(
        "quality.json_extra_fields",
        "quality",
        "JSON 模式包含未声明多余字段",
        "Fix: 如业务依赖 additionalProperties=false 严格契约，请确认中转完整透传 json_schema.strict=true。",
    ),
    AuditRuleSpec(
        "quality.tool_not_triggered",
        "quality",
        "Function Calling 未触发工具调用",
        "Fix: 排查中转是否静默丢弃 tools / tool_choice 参数，切勿将 Agent 工具调用链路接入该端点。",
    ),
    AuditRuleSpec(
        "quality.tool_wrong_function",
        "quality",
        "Function Calling 调用了未定义函数",
        "Fix: 检查中转是否修改或截断 tools 定义，并在执行工具前严格做函数名白名单校验。",
    ),
    AuditRuleSpec(
        "quality.tool_invalid_arguments",
        "quality",
        "Function Calling 参数 Schema 无效",
        "Fix: 确认目标模型支持结构化工具参数并在工具执行器中启用 JSON Schema 校验与参数容错。",
    ),
    AuditRuleSpec(
        "quality.basic_probe_tampered",
        "quality",
        "基础探针答案被注水或篡改",
        "Fix: 排查中转是否注入额外广告/前后缀或替换了弱模型，使用 --bundle 留存响应哈希并考虑切换渠道。",
    ),
    AuditRuleSpec(
        "quality.instruction_not_followed",
        "quality",
        "确定性指令未遵循",
        "Fix: 检查中转是否覆写系统提示词、篡改温度参数或降级为弱指令遵循模型。",
    ),
    AuditRuleSpec(
        "quality.mojibake",
        "quality",
        "返回内容疑似乱码",
        "Fix: 检查中转反代与 SSE 分块解码是否按 UTF-8 边界正确切分，排查上游编码转换缺陷。",
    ),
    AuditRuleSpec(
        "quality.encoding_unpaired_surrogate",
        "quality",
        "编码异常",
        "Fix: 检查网关在拼接多字节 Unicode/Emoji 时是否破坏代理对（UTF-16 surrogate），修复流式字节切分逻辑。",
    ),
    AuditRuleSpec(
        "quality.long_context_needle_missed",
        "quality",
        "长上下文要点遗漏",
        "Fix: 排查中转是否静默截断历史消息或降级至短上下文模型，长文档任务上线前应补测真实上下文窗口。",
    ),
    AuditRuleSpec(
        "quality.non_deterministic_temp0",
        "quality",
        "结果不一致",
        "Fix: 排查中转是否忽略 temperature=0 或在多上游模型池间随机轮询，要求确定性输出的场景请改用直连渠道。",
    ),
    AuditRuleSpec(
        "quality.probe_failed",
        "quality",
        "测试失败:",
        "Fix: 展开该探针的 HTTP 状态码与响应证据定位失败原因，确认网关兼容性后重新验证。",
    ),
    AuditRuleSpec(
        "quality.health_check_failed",
        "quality",
        "API 健康检查失败",
        "Fix: 检查基础对话接口 /v1/chat/completions 可用性、路径前缀与请求体兼容性后再执行完整扫描。",
    ),
    AuditRuleSpec(
        "quality.endpoint_unreachable",
        "quality",
        "API 完全不可用",
        "Fix: 检查 --base-url 域名解析、TLS 证书、网络代理与上游服务状态，恢复连通后重新扫描。",
    ),
    AuditRuleSpec(
        "quality.json_schema_fallback",
        "quality",
        "不兼容严格 json_schema",
        "Fix: 如业务需要严格 Schema 约束，请切换支持 json_schema 的渠道；否则在客户端改用 json_object + 本地校验。",
    ),
    AuditRuleSpec(
        "quality.json_mode_fallback",
        "quality",
        "不兼容 JSON 模式",
        "Fix: 避免向该模型发送 response_format 参数，改由提示词约束并在客户端做 JSON 解析与重试。",
    ),
    AuditRuleSpec(
        "quality.tool_fallback",
        "quality",
        "不兼容 Function Calling",
        "Fix: 不要对该端点下发 tools 参数，或改用明确支持 Function Calling 的模型与网关。",
    ),
    AuditRuleSpec(
        "quality.single_analysis_error",
        "quality",
        "单项分析失败:",
        "Fix: 检查原始响应是否包含非标准畸形字段，并保留 --bundle 证据包用于排查中转协议偏差。",
    ),
    AuditRuleSpec(
        "quality.load_capability_drop",
        "quality",
        "并发/多轮负载下出现能力或指纹降级",
        "Fix: 降低单 Key 并发并排查中转在高负载下是否静默切换至弱模型池；在生产调用链启用结构化输出校验与熔断告警。",
    ),
    # ── performance (18) ──
    AuditRuleSpec(
        "performance.rate_limit_or_quota",
        "performance",
        "触发速率限制或配额不足",
        "Fix: 检查账户额度与 RPM/TPM 限制，降低并发或开启客户端退避重试后重新采样。",
    ),
    AuditRuleSpec(
        "performance.proxy_cdn_headers",
        "performance",
        "检测到代理/CDN 特征",
        "Fix: 记录中间代理层特征用于延迟归因，流式场景需确认代理未开启响应缓冲。",
    ),
    AuditRuleSpec(
        "performance.proxy_cloudflare",
        "performance",
        "代理: Cloudflare",
        "Fix: 关注 Cloudflare 超时与 SSE 缓冲策略，确保长耗时推理请求在网关超时阈值内。",
    ),
    AuditRuleSpec(
        "performance.proxy_nginx",
        "performance",
        "反向代理: nginx",
        "Fix: 若出现流式缓冲，请在 nginx 侧显式配置 proxy_buffering off 与 X-Accel-Buffering: no。",
    ),
    AuditRuleSpec(
        "performance.cloudflare_cache",
        "performance",
        "Cloudflare 缓存状态",
        "Fix: 确认 /v1/chat/completions 接口配置了 Cache-Control: no-store，避免 CDN 缓存污染动态响应。",
    ),
    AuditRuleSpec(
        "performance.ratelimit_headers",
        "performance",
        "速率限制 Header",
        "Fix: 按响应头公布的速率上限配置客户端并发限流与重试退避策略。",
    ),
    AuditRuleSpec(
        "performance.fake_stream_buffered",
        "performance",
        "疑似假流式 / 整包缓冲输出",
        "Fix: 检查反向代理是否开启响应缓冲（nginx 设 proxy_buffering off）或中转是否伪装 SSE 整包吐出。",
    ),
    AuditRuleSpec(
        "performance.stream_itl_jitter",
        "performance",
        "流式传输中途卡顿 / ITL 抖动大",
        "Fix: 在不同时段增加采样排查上游限流或网络抖动，对首字与令牌间隔敏感的交互场景准备备用渠道。",
    ),
    AuditRuleSpec(
        "performance.stream_metrics_summary",
        "performance",
        "流式传输指标",
        "Fix: 使用 --snapshot 持久化本次 TTFT/TPOT/ITL 基线，定期做纵向回归对比。",
    ),
    AuditRuleSpec(
        "performance.latency_volatile",
        "performance",
        "延迟波动大",
        "Fix: 增加 --samples 次数在不同时段复测并核查多上游池抖动，为关键链路配置超时与熔断。",
    ),
    AuditRuleSpec(
        "performance.latency_summary",
        "performance",
        "延迟统计",
        "Fix: 如需统计显著的 p95/p99，请使用 --samples 20 或结合 --snapshot 进行纵向跟踪。",
    ),
    AuditRuleSpec(
        "performance.concurrent_partial_fail",
        "performance",
        "并发测试部分失败",
        "Fix: 降低客户端最大并发数、补充指数退避重试，并向中转确认单 Key 并发上限。",
    ),
    AuditRuleSpec(
        "performance.concurrent_latency_summary",
        "performance",
        "并发测试延迟",
        "Fix: 结合业务峰值 QPS 评估平均与最大并发延迟，必要时拆分多 Key 或多渠道负载均衡。",
    ),
    AuditRuleSpec(
        "performance.concurrent_latency_spike",
        "performance",
        "并发下延迟上升",
        "Fix: 限制客户端突发并发并在多端点之间做流量调度，避免上游排队造成尾延迟飙升。",
    ),
    AuditRuleSpec(
        "performance.gateway_upstream_retry",
        "performance",
        "网关触发上游重试/通道切换",
        "Fix: 排查中转主上游通道的健康度与限流配额，减少隐式重试带来的尾延迟与跨通道漂移风险。",
    ),
    AuditRuleSpec(
        "performance.fallback_pool_error",
        "performance",
        "错误信息暴露上游配额池/回退故障",
        "Fix: 向渠道运维核实上游共享配额池容量与可用通道数，为关键业务准备独立配额或直连备用端点。",
    ),
    AuditRuleSpec(
        "performance.shared_pool_rotation",
        "performance",
        "检测到共享配额池动态轮换信号",
        "Fix: 共享多账号配额池轮换易引发限流抖动与上下文策略不一致，核心生产链路应切换至独享账号或固定上游渠道。",
    ),
    AuditRuleSpec(
        "performance.shared_pool_marker",
        "performance",
        "检测到共享配额池/渠道池标识",
        "Fix: 关注共享配额池在高峰期的配额争用与限流波动，结合 --samples 与 --snapshot 持续监测多时段稳定性。",
    ),
    # ── incomplete (4) ──
    AuditRuleSpec(
        "incomplete.evidence_insufficient",
        "incomplete",
        "测试未完成（证据不足）:",
        "Fix: 该项受超时/限流/5xx/截断影响未产出结论，适当增大 --timeout 或避开高峰时段重试。",
    ),
    AuditRuleSpec(
        "incomplete.invalid_audit_probe",
        "incomplete",
        "测试未完成（调用无效）:",
        "Fix: 检查模型权限、请求路径与参数兼容性，修正审计配置后重新运行。",
    ),
    AuditRuleSpec(
        "incomplete.preflight_timeout",
        "incomplete",
        "API 前置检查超时",
        "Fix: 增大 --timeout 参数并排查本机到中转的网络连通性后重试。",
    ),
    AuditRuleSpec(
        "incomplete.task_exception",
        "incomplete",
        "测试异常中断",
        "Fix: 查看异常详情并重新执行扫描，确保完整采集全部探针证据。",
    ),
)


def _count_groups(rules: Sequence[AuditRuleSpec]) -> dict[str, int]:
    groups: dict[str, int] = {}
    for rule in rules:
        groups[rule.group] = groups.get(rule.group, 0) + 1
    return groups


AUDIT_RULE_GROUPS: dict[str, int] = _count_groups(AUDIT_RULES)
AUDIT_RULE_COUNT: int = len(AUDIT_RULES)

CATEGORY_DEFAULT_FIXES: dict[str, str] = {
    "security": "Fix: 立即核查该中转端点的安全隔离与凭据策略，导出 --bundle 证据包并评估是否下线该渠道。",
    "identity": "Fix: 使用 --compare 与官方端点并排对比行为与模型身份声明，核实是否存在静默替换或降级。",
    "quality": "Fix: 核对请求协议参数与响应正文质量，必要时补充客户端强校验或切换更稳定的上游渠道。",
    "performance": "Fix: 结合 --samples 与 --snapshot 多时段复测延迟/流式表现，并排查反代缓冲或限流瓶颈。",
    "model": "Fix: 运行 relay-audit --models 核对精确模型清单并避开不透明聚合/非标准别名。",
    "incomplete": "Fix: 增大 --timeout 或检查网络与限流状态后重新扫描，补齐未完成探针的证据。",
    "general": "Fix: 结合详细证据与 --bundle 证据包复核该条发现，确认根因后再重测验证。",
}


def get_rule_inventory() -> dict[str, Any]:
    """Return explicit audit rule inventory metadata for cross-version comparability."""
    return {
        "rule_count": AUDIT_RULE_COUNT,
        "rule_groups": dict(AUDIT_RULE_GROUPS),
    }


def resolve_finding_rule(title: str, category: str = "general") -> AuditRuleSpec | None:
    """Deterministically resolve a finding title/category to its canonical AuditRuleSpec."""
    clean_title = title.strip()
    if not clean_title:
        return None
    # Prefer exact or prefix match within the same group, then global prefix/substring match.
    for rule in AUDIT_RULES:
        if rule.group == category and (
            clean_title == rule.title_match
            or clean_title.startswith(rule.title_match)
            or rule.title_match in clean_title
        ):
            return rule
    for rule in AUDIT_RULES:
        if (
            clean_title == rule.title_match
            or clean_title.startswith(rule.title_match)
            or rule.title_match in clean_title
        ):
            return rule
    return None


def get_finding_rule_id(title: str, category: str = "general") -> str:
    """Return canonical rule_id for a finding, falling back to `<category>.general`."""
    spec = resolve_finding_rule(title, category)
    if spec is not None:
        return spec.rule_id
    safe_cat = (category or "general").strip() or "general"
    return f"{safe_cat}.general"


def get_finding_fix(title: str, category: str = "general", explicit_fix: str = "") -> str:
    """Return a concrete, deterministic `Fix:` remediation instruction for any finding."""
    if explicit_fix and explicit_fix.strip():
        text = explicit_fix.strip()
        return text if text.startswith("Fix:") else f"Fix: {text}"
    spec = resolve_finding_rule(title, category)
    if spec is not None:
        return spec.fix
    return CATEGORY_DEFAULT_FIXES.get(category, CATEGORY_DEFAULT_FIXES["general"])
