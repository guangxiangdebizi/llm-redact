# 来源与许可

## 固定的参考版本

- 上游：<https://github.com/Calcium-Ion/AstrLink>。
- 提交：`e0c8b2bd680ac69747a2ec38e7ca27c91a920332`。
- 核对日期：2026-12-02。
- 原模块路径：`github.com/QuantumNous/astrlink`，仅作为出处标识，不是本项目依赖。

上游根 `LICENSE` 是 Apache License 2.0 全文。`README.md` 的 License 节和 `LICENSING.md` 均说明：自有源码可以单独按 Apache-2.0 使用；链接 RelayKit 的组合程序适用 AGPL-3.0，单独的 Apache 授权仍然有效。

`LICENSES/` 包含 AGPL-3.0、多个 MIT 组件和其他组件的 Apache-2.0 声明。它们不把第三方实现重新授权为根许可证。选用文件位于 `core/internal/privacy/`，没有下级许可证、单文件版权头或第三方实现标记；选中的原文件只依赖标准库及上游自有的类型和协议助手。本项目去掉后者并重新实现所需接口，不链接上游完整 Core。

## 文件对应表

下表中的上游路径均相对于该固定提交。标为“改写”的文件保留部分原实现或模式，因此同样计入派生来源。

| 本项目文件 | 上游路径 | 许可 | 处理方式 |
|---|---|---|---|
| `LICENSE` | `LICENSE` | Apache-2.0 | 搬运完整许可文本 |
| `internal/engine/generic_secret.go` | `core/internal/privacy/generic_secret.go` | Apache-2.0 | 改写注释，保留熵、引用及示例值判断 |
| `internal/engine/validators.go` | `core/internal/privacy/regex.go` 的校验辅助函数 | Apache-2.0 | 改写到独立包，保留校验逻辑 |
| `internal/engine/regex.go` | `core/internal/privacy/regex.go` 的基础模式与 value 捕获思路 | Apache-2.0 | 改写规则调度，新增中文、凭据子规则和置信度 |
| `internal/engine/extract.go` | `core/internal/privacy/extract.go` | Apache-2.0 | 改写类型引用，去除模型字段上下文，增加数值片段及请求元数据位置 |
| `internal/engine/extract_chat.go` | `core/internal/privacy/extract_chat.go` | Apache-2.0 | 保留位置白名单，工具文本启用结构校验 |
| `internal/engine/extract_responses.go` | `core/internal/privacy/extract_responses.go` | Apache-2.0 | 改写协议类型，保留类型白名单 |
| `internal/engine/extract_anthropic.go` | `core/internal/privacy/extract_anthropic.go` | Apache-2.0 | 去除专属系统提示头助手，保留签名块保护 |
| `internal/engine/extract_gemini.go` | `core/internal/privacy/extract_gemini.go` | Apache-2.0 | 保留内容位置与工具载荷白名单 |
| `internal/engine/json_parse.go` | `core/internal/privacy/json_parse.go` | Apache-2.0 | 保留标准库语法检查、游标解析、重复键及深度检查 |
| `internal/engine/structured_json.go` | `core/internal/privacy/structured_json.go` | Apache-2.0 | 保留字面量和转义对齐，调整辅助函数组织 |
| `internal/engine/json_parse_test.go` | `core/internal/privacy/json_parse_test.go` | Apache-2.0 | 迁移全部解析器单测和独立 Token 参考 fuzz，调整包和协议名 |
| `internal/engine/extract_whitelist_test.go` | `core/internal/privacy/extract_whitelist_test.go` | Apache-2.0 | 迁移全部抽取夹具和白名单测试；参与者 name 和请求元数据是本项目新增位置 |
| `internal/engine/upstream_regex_test.go` | `core/internal/privacy/regex_test.go` | Apache-2.0 | 迁移基础覆盖、数值反例、包版本、坐标、取消、大量命中、引用过滤及生成凭据用例 |
| `internal/engine/structured_json_test.go` | `core/internal/privacy/structured_json_test.go` 的字面量扫描用例 | Apache-2.0 | 迁移扫描和转义字节范围断言 |
| `internal/engine/types.go`、`engine.go`、`document.go` | 行为参考 `types.go`、`engine.go`、`document.go` | Apache-2.0 行为参考 | 新写独立类型、策略执行、字节级 JSON 编辑与映射生成 |
| `internal/engine/restore.go`、`sse.go`、`matcher.go` | 无复制来源 | 本项目 Apache-2.0 | 新写随机占位符、嵌套 JSON 和分通道 SSE 还原 |
| `internal/engine/policy.go`、`dictionary.go`、`external.go`、`domain.go` | 无复制来源 | 本项目 Apache-2.0 | 新写分层策略、持久化转移表 AC、HTTP 钩子和后缀检测 |
| `redact.go`、`redact_test.go` | 无复制来源 | 本项目 Apache-2.0 | 新写公共 API 和可执行示例 |
| `cmd/llm-redact/`、`examples/` | 无复制来源 | 本项目 Apache-2.0 | 新写 CLI、代理、NER 演示及其 HTTP 测试 |
| 其他 `*_test.go` | 无复制来源 | 本项目 Apache-2.0 | 新写本项目规则、策略、边界、协议及流式用例 |
| README、其他文档、CI、忽略规则 | 无复制来源 | 本项目 Apache-2.0 | 新写 |

## 测试迁移边界

基础规则测试使用新的检测输入类型。新引擎保留不同子规则的候选，因此迁移测试的文本比较助手按 kind 和文本去重；新增测试另行检查子规则来源。原夹具中的非保留域名、个人化标签和非文档地址已替换为示例标识或文档地址。

上游的存储、审计、模型下载、专属对象 ID 和告警界面不属于本库功能；相应用例没有搬入。本库借鉴其语义与自然形状占位符思路，独立实现请求级 HMAC 派生、冲突检查、同值映射和流式还原，没有复制该部分源码。本库新增测试覆盖字节编辑、映射隔离、动作合并、HTTP 协议和流式行为。

## 未复制的范围

没有复制或链接 RelayKit、ingress、数据库、审计持久化、访问令牌管理、Web 界面及其依赖。上游 ingress 的流式还原写回没有被复用；本库在 `sse.go` 中独立实现 SSE 事件解析与语义通道拼接。

派生源文件已标注 Apache-2.0 和本文件入口。原文件没有单文件版权头；`NOTICE` 保留项目级来源署名。`go.mod` 不声明外部依赖，运行时仅使用 Go 标准库。
