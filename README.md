# llm-redact

独立的 Go LLM 出站隐私规则引擎：检测请求文本，替换敏感值，并在 JSON 或 SSE 回复中按会话还原。

## 功能

- OpenAI Chat / Responses、Anthropic Messages、Gemini 协议白名单抽取。
- 中国手机号、座机、身份证、统一社会信用代码、银行卡及全角数字检测。
- 密钥、JWT、私钥、Cookie、URL 密码和内部域名规则。
- 自定义正则、Aho-Corasick 词典、HTTP 外部检测器。
- 按 kind、检测器和三层字符串 scope 配置策略；支持 observe 和试运行。
- UTF-8 字节偏移、原始 JSON 字节编辑、会话隔离、分通道流式还原。
- 仅依赖 Go 标准库，Apache-2.0。

## 安装

需要 Go 1.25 或更新版本。

```sh
go install github.com/guangxiangdebizi/llm-redact/cmd/llm-redact@latest
```

本地源码构建：

```sh
go build -o llm-redact ./cmd/llm-redact
go test ./...
```

## 五分钟库用法

```go
package main

import (
    "fmt"
    "log"

    redact "github.com/guangxiangdebizi/llm-redact"
)

func main() {
    engine, err := redact.New(redact.Options{})
    if err != nil { log.Fatal(err) }

    result, err := engine.RedactRequest(redact.OpenAIChat, []byte(
        `{"messages":[{"role":"user","content":"联系 13900000000"}]}`))
    if err != nil { log.Fatal(err) } // ErrBlocked 表示策略拒绝请求。
    fmt.Println(string(result.Body))

    // 把 result.Body 发给模型，收到回复后使用同一个会话。
    if result.Session != nil {
        token := result.Session.Entries[0].Token
        reply := []byte(`{"choices":[{"message":{"content":"` + token + `"}}]}`)
        restored, err := result.Session.RestoreResponse(redact.OpenAIChat, reply)
        if err != nil { log.Fatal(err) }
        fmt.Println(string(restored))
    }

    findings, err := engine.Scan("13900000000")
    if err != nil { log.Fatal(err) }
    fmt.Println(findings[0].Kind)
}
```

请求没有改写时，`Session` 为 nil。`RedactRequestContext` 和 `ScanContext` 接受调用方的 context。

流式回复使用 `session.RestoreSSE(ctx, protocol, upstreamReader, downstreamWriter)`。纯文本分块使用 `session.NewTextRestorer()`，依次调用 `Push(chunk)`，最后调用 `Flush()`。每条流创建自己的还原器。

## CLI

以下命令采用 POSIX shell 写法；Windows 也可用文件重定向调用编译后的程序。

```sh
printf '联系 13900000000' | llm-redact scan
llm-redact redact --protocol openai-chat --map session.mapping.json < request.json > safe.json
llm-redact restore --protocol openai-chat --map session.mapping.json < response.json
llm-redact restore --protocol openai-chat --map session.mapping.json --sse < response.sse
printf '联系 13900000000' | llm-redact dry-run
llm-redact dry-run --protocol openai-responses < request.json
```

协议名为 `openai-chat`、`openai-responses`、`anthropic`、`gemini`。CLI 拒绝覆盖已有映射文件。映射含允许还原的原文，应保留在本地受保护位置；Windows 文件访问权限由所在目录的 ACL 决定。

`scan` 返回全部检测候选及抑制原因。`dry-run` 返回候选、实际决策、预期决策和改写预览。`redact` 遇到 block 时不输出请求。

## 策略和扩展

全部内置 kind 默认开启，默认动作是 `redact`。凭据类和 `ip_address` 默认不还原，其余默认还原。策略可覆盖这些默认值。

### 默认 kind 表

| kind | 默认开关 | 默认还原 | 示例 |
|---|---|---|---|
| `email` | 开 | 是 | `a@b.cn` |
| `phone` | 开 | 是 | `+1 202 555 0198` |
| `cn_mobile` | 开 | 是 | `13900000000` |
| `landline` | 开 | 是 | `(0571)00001234` |
| `cn_id_card` | 开 | 是 | 虚构前 17 位 `99000020000229001` 加校验位 |
| `cn_uscc` | 开 | 是 | 虚构前 17 位 `91990000A12345678` 加校验位 |
| `payment_card` | 开 | 是 | 测试卡号 `4111111111111111` |
| `account` | 开 | 是 | `account number: 000012345678` |
| `common_secret` | 开 | 否 | `redis://:Pa55w0rd@db.example.com` 中的密码 |
| `ip_address` | 开 | 否 | `192.0.2.8`、`2001:db8::8` |
| `url` | 开 | 是 | `https://service.example.com/path` |
| `internal_domain` | 开 | 是 | `service.internal` |
| `private_person` | 开 | 是 | 外部 NER 返回的人名 |
| `private_address` | 开 | 是 | 外部 NER 返回的地址 |
| `private_date` | 开 | 是 | 外部 NER 返回的日期 |

后三类没有内置 NER 模型；启用开关只使检测器返回的候选参与策略。自定义 `credential` 分组同样默认不还原。

请求元数据也参与检测和改写：Chat 的 `user`、`metadata` 直接字符串值、`messages[].name`；Responses 的 `user`、`metadata` 直接字符串值、`safety_identifier`、`prompt_cache_key`；Anthropic 的 `metadata.user_id`。这些位置一律不还原，即使显式开启 kind 还原。同一原值在一个请求内共用占位符；正文与元数据同值时，正文也不回填。稳定性限于本次请求，不跨请求关联用户。Gemini 没有本库通用处理的等价元数据字段，不新增抽取位置。元数据对象的键、嵌套对象和非字符串值保持不动。

URL authority 的 userinfo 不作为邮箱报告；`${...}`、`{{...}}` 模板不触发内置邮箱规则。真实 URL 密码仍按凭据检测，模板之外的主机名仍按域名规则检测。

下面示例关闭邮箱、显式开启 IP 还原，并提高身份证阈值：

```go
engine, err := redact.New(redact.Options{
    Policy: redact.Policy{
        Kinds: map[redact.Kind]redact.KindPolicy{
            "email": {Enabled: redact.Bool(false)},
            "ip_address": {Restore: redact.Bool(true)},
            "cn_id_card": {MinConfidence: redact.Confidence(0.99)},
        },
    },
    InternalSuffixes: []string{"project.example"},
    Dictionaries: []redact.DictionaryConfig{{
        ID: "projects", Kind: "project_code",
        Words: []string{"项目甲", "ProjectOrchid"},
        WholeWord: false,
    }},
})
_ = engine
_ = err
```

`Options.Regex` 接收带稳定 ID 的规则；`(?P<value>...)` 只替换捕获值。`Options.External` 接收 HTTP 检测器。详见[架构与扩展](docs/ARCHITECTURE.md)。

三层策略使用 `Config{Version: 1, Global: ..., Groups: ..., Individuals: ...}`，由 `Resolve(groupID, individualID)` 合并。CLI 用 `--config policy.json --group group-a --individual user-a` 选择 scope。`ExportConfig` 掩盖外部检测器请求头；`ImportConfig(data, previous)` 在检测器 ID 和 URL 均未改变时回填 `***`。

`Observe: redact.Bool(true)` 只检测，不改写、不拦截、不创建会话。命中的 `WouldAction` 和结果的 `WouldDecision` 报告预期动作。

### 占位符

普通 token 为 `<PRIVATE_<KIND>_<16hex>>`，例如 `<PRIVATE_CN_MOBILE_0123456789abcdef>`。凭据使用 `<SECRET_<16hex>>`。邮箱、URL 和 IP 默认使用 natural 风格：

| kind | natural 形状 |
|---|---|
| `email` | `redacted-<12hex>@private.invalid` |
| `url` | `https://private.invalid/r/<16hex>` |
| `ip_address`（IPv4） | RFC 5737 文档网段中的地址 |
| `ip_address`（IPv6） | `2001:db8::/32` 中的地址 |

`Policy.Style` 或单个 `KindPolicy.Style` 可设为 `token` / `natural`；kind 设置优先。其他 kind 的 natural 设置回退到语义 token，凭据始终使用 SECRET。IPv4 空间不足或反复冲突时回退到 `<PRIVATE_IP_ADDRESS_<16hex>>`。

每次请求独立生成随机 HMAC 密钥。同一会话内精确字节相同的替换值共用占位符，不做号码格式或大小写归一化。若任一出现位置禁止还原，所有同值位置均不还原；例如 name 和正文共用同一号码时，该号码不会在回复中恢复。映射版本为 2，仍可读取旧版 1 映射。

同一区间只保留一个主分类：`cn_id_card > cn_uscc > payment_card > cn_mobile > landline > 其他`。其余候选在 scan / dry-run 中标记 `overlapped_by:<kind>`。URL 密码优先于重叠邮箱候选。部分重叠的脱敏区间取并集；只要含凭据，就使用 SECRET 并遵循最严格还原策略。无命中的数组输出为 `[]`。

## 规则概览

| 类别 | kind | 判断依据 |
|---|---|---|
| 联系方式 | `email`、`phone`、`cn_mobile`、`landline` | 形状、位数、边界 |
| 身份与金融 | `cn_id_card`、`cn_uscc`、`payment_card`、`account` | 日期、MOD 11-2、MOD 31、Luhn、IBAN |
| 凭据 | `common_secret` | 前缀、赋值语境、熵、示例值过滤；URL 密码仅排除完整模板，不设熵门槛 |
| 网络 | `ip_address`、`url`、`internal_domain` | 解析、域名后缀及边界 |
| 可接模型 | `private_person`、`private_address`、`private_date` | 外部检测器；没有内置 NER 模型 |

身份证、信用代码校验错误时置信度为 0.85，默认阈值为 0.80。运营者将阈值设为 0.99 即可只保留校验通过的候选。完整子规则、语境降级和示例见 [RULES.md](docs/RULES.md)。

## 示例与验证

```sh
# 最小 Chat / Responses HTTP 代理，支持 SSE。
UPSTREAM_URL=https://api.example.com go run ./examples/proxy

# 演示 HTTP NER 协议，匹配固定的虚构文字“示例人物甲”。
go run ./examples/ner-stub

go vet ./...
go test -race ./...
go test ./internal/engine -run '^$' -bench BenchmarkDictionary100K512KB -benchmem
```

代理默认监听 `localhost:8080`，假 NER 服务监听 `localhost:8091`。可通过 `LISTEN_ADDR`、`UPSTREAM_API_KEY` 调整代理。代理示例负责身份头转发、禁止重定向、关闭压缩和清除失效长度头；不提供用户管理。

教材式实现讲解见 [ARCHITECTURE.md](docs/ARCHITECTURE.md)，文件级来源和许可见 [PROVENANCE.md](docs/PROVENANCE.md)。

## 致谢与许可

部分隐私逻辑派生自 [AstrLink](https://github.com/Calcium-Ion/AstrLink) 的 Apache-2.0 自有源码；本项目独立维护，与 AstrLink 无隶属关系。

本项目采用 [Apache-2.0](LICENSE)，署名见 [NOTICE](NOTICE)。

## 局限

- 规则检测无法覆盖未配置的语义型个人信息，需要接入相应外部检测器。
- 签名思维块、加密历史和非文本媒体不参与改写。
- 全角折叠只处理 U+FF10–U+FF19，不做其他 Unicode 兼容归一化。
- 结构化工具数值替换为字符串占位符，可能改变工具参数类型。
- SSE 在未决占位符前缀处暂缓有序事件，最多缓冲 1024 个事件或 8 MiB。
- 随机占位符按请求隔离，不提供跨请求的稳定映射或历史会话存储。
- 规则未进行生产数据精确率或召回率评估。

## English

llm-redact is a standalone, standard-library-only Go privacy engine for model requests. It supports protocol-aware extraction, Chinese contact and identity rules, credential detection, dictionaries, external detectors, policy layers, and request-scoped JSON/SSE restoration. Requires Go 1.25+. Licensed under Apache-2.0. Independently maintained; not affiliated with AstrLink.
