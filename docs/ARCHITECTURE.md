# 架构与实现精读

## 1. 主线：文本、字节区间、策略、改写、还原

本库把“从协议找出哪些文字可以检查”和“这些文字是否敏感”分开。协议抽取器只认识字段；检测器只认识片段和 UTF-8 字节偏移；策略层决定是否执行；还原会话只持有本次请求的占位符映射。

```mermaid
flowchart TD
    A[请求 JSON + 协议] --> B[语法 UTF-8 重复键 深度检查]
    B --> C[协议白名单抽取 Segment]
    C --> D[按注册顺序执行检测器]
    D --> E[结构化 JSON 字面量和转义对齐]
    E --> F[kind 开关 阈值 白名单 动作]
    F --> G{整体决策}
    G -->|block| H[返回 ErrBlocked 无请求体]
    G -->|allow 或 warn| I[原请求 无会话]
    G -->|redact| J[区间并集 占位符 原始字节编辑]
    F -->|observe| O[原请求 + WouldDecision 无会话]
    J --> K[脱敏请求 + Session]
    K --> L[调用方发送到模型]
    L --> M{回复格式}
    M -->|JSON| N[回复白名单 + 嵌套 JSON 还原]
    M -->|SSE| P[事件解析 + 独立语义通道 + 前缀缓冲]
    K -. 映射 .-> N
    K -. 映射 .-> P
```

对外入口在 `redact.go`。实现位于 `internal/engine/`。初读可按 `New` → `RedactRequestContext` → `detect` → `run` → `Session.RestoreResponse` / `Session.RestoreSSE` 的顺序查找。

## 2. JSON 文档为何不整体重新序列化

`json_parse.go:parsePrivacyJSON` 先用 `encoding/json.Valid` 验证完整语法，再用游标建立检查树。数字保留为 `json.Number`，不会被转换为 float64。对象键先解码再比较，所以 `"name"` 和 `"n\u0061me"` 被判定为重复键。最大深度为 128。

`document.go:readDocument` 同时收集叶子的原始 `[start,end)`、JSON Pointer、直接所属 key 和解码值。`replace` 只编码发生变化的叶子，`applyEdits` 按字节顺序拼接原文。因此空白、键顺序、大整数、无关转义和未改字段的字节保持不变。

JSON Pointer 用 `~0` 表示 `~`、`~1` 表示 `/`。数组元素使用十进制下标。抽取顺序是协议根的定义顺序、对象键排序、数组下标顺序，因而片段 ID 可重现。

## 3. 四种协议如何抽取

`extract.go:position` 是一个小型位置描述器：`text` 允许字符串，`fields` 决定对象字段，`items` 决定数组元素。零值位置不读任何内容。未知字段和未知内容块默认跳过。

| 协议 | 入口函数 | 读取内容 | 保留不动 |
|---|---|---|---|
| Chat | `chatMessageField` | message 文本、refusal、无签名推理、工具 arguments、工具结果、prediction；独立读取参与者 name；顶层 user 和 metadata 字符串值 | model、call ID、工具名、媒体、签名 |
| Responses | `responsesItemField` | instructions、文本 input、消息内容、function_call arguments、工具输出、已知文本结果；user、metadata 字符串值、safety_identifier、prompt_cache_key | 引用项 ID、encrypted_content、未知 item、工具身份 |
| Anthropic | `anthropicBlockField` | system、text、无签名 thinking、tool_use input、tool_result、文本 document source、metadata.user_id | 有签名的 assistant thinking、图片、证书式签名字段、未知块 |
| Gemini | `geminiPartField` | systemInstruction、parts.text、代码、functionCall.args、functionResponse.response | 函数名、thought signatures、inlineData、fileData、视频元数据 |

REST 的 camelCase 和协议支持的 snake_case 形式均由对应抽取器处理。工具声明默认跳过，`Options.InspectToolDeclarations` 开启后检查描述、示例和 JSON Schema 的文本字段，不改 schema 的属性名、类型、枚举和 pattern。

元数据由 `requestRoots` 明确列出，Chat 的参与者 name 由 `extractDocument` 独立读取。Chat / Responses 的 `metadata` 只读取直接字符串值，不递归扫描对象或数组，不改键或其他类型；Anthropic 只读取 `metadata.user_id` 字符串。Responses compact 沿用 Responses 的元数据位置。Gemini 没有本库通用处理的等价元数据字段，因此不新增位置，也不猜测未知字段。

工具载荷中的业务字段名由调用方定义，不能把一个普通的 `id` 字符串当成协议 ID 而跳过。`payload` 会遍历这些业务字符串；`isNonTextMediaChild` 按媒体形状排除非文本数据。直接的 JSON 数值也形成片段。

## 4. 正则、捕获值和校验

`regex.go:builtins` 为每条规则建立稳定的 `Rule` 名。每个规则有 kind、RE2 正则、可选的值校验函数、边界函数和数值折叠标记。`regexDetector.Detect` 先找到匹配，再检查边界和内容，最后产生不含原文的 `Finding`。

普通匹配报告整个区间。存在 `(?P<value>...)` 或 `(?<value>...)` 时，只报告第一个实际参与匹配的 value 捕获组。空捕获和未参与的捕获不产生候选。因此 `app_secret=凭据` 可以保留 key 和引号，只替换凭据。

`NewRegex` 在创建时校验 ID、kind、动作和正则。最多 128 条，每条 pattern 最多 8192 字节，不能匹配空串。每条自定义规则以自身 ID 单独注册，能独立关闭。Go 正则不支持回溯型扩展。

### 联系方式和身份

- `numericBoundary` 拒绝直接相邻的数字，也拒绝一个空格、短横、点或 tab 外的数字；这阻止把长订单号的一段当成电话。
- 手机模式明确吸收 `+86`、`86`、`0086` 前缀，再判断完整区间的边界。
- 座机按 01x / 02x 三位区号和其他四位区号分支，读取 7–8 位本地号码及可选分机。
- `validIDDate` 校验身份证日期；`idChecksum` 使用 ISO 7064 MOD 11-2 权重和映射表。
- `usccChecksum` 使用 GB 32100 的 31 字符表和 MOD 31 权重。
- `validators.go` 保留 Luhn、常见银行卡分组、IBAN 模 97、IP 和 HTTP URL 校验。

内置邮箱规则先计算非邮箱上下文区间：`scheme://...@` 的 userinfo 前缀，以及 `${...}`、`{{...}}` 模板。URL 前缀不跨路径、查询、片段、空白、引号或尖括号；后接主机和可选数字端口，逗号、分号及中文句读可结束 URL，避免吞入相邻邮箱。排除范围只到 userinfo 结束的 `@`，不含主机。候选与排除区间相交时直接跳过，不产生被抑制的邮箱记录。区间按序生成，邮箱候选用单向游标判定相交，避免为每个候选重扫全文。路径、查询和相邻文本仍可命中邮箱；模板外的主机域名与真实 URL 密码继续由各自规则检测。自定义正则不使用此内置邮箱过滤。

日期无效的身份证直接丢弃。身份证或信用代码校验错误时给 0.85，校验正确时给 1；策略阈值决定是否执行。

### 上下文降级

`nearby` 在候选前后截取固定字节窗口，再截断到同一行，不跨行借用语境。信用代码窗口为 32 字节；全数字候选缺少指定关键词时降为 0.5。银行卡窗口为 24 字节；订单、运单、流水和英文 order / tracking / serial 语境将 Luhn 命中降为 0.5，包含 `order_no` 等字段名。

`unionpay_fallback` 只补报无分隔、以 62 开头、16–19 位且 Luhn 错误的候选，置信度 0.85。订单语境不补报；`Engine.detect` 再排除被其他有效分类覆盖的补报候选，记录 `covered`。

### JSON 数字误报抑制

`numberLeafAt` 用解析后的字面量范围定位候选。只有候选完整覆盖一个数字，且直接 key 标准化后是 count、size、bytes、id、total，才记录 `json_numeric_key` 并降为 0.5。标准化仅转小写、去下划线。

字符串中的同一号码不受该规则影响。phone、mobile、tel、手机以及无直接 key 的数组元素保留。嵌套对象和转义引号由 JSON 解析器处理，不靠正则猜 key。

## 5. 全角数字：等长折叠视图

`FoldDigits` 只处理 U+FF10–U+FF19。一个全角数字占三个 UTF-8 字节，视图用一个 ASCII 数字和两个 NUL 字节替代：

```text
原始：  １       ３       ９
字节： EF BC 91 EF BC 93 EF BC 99
视图： 31 00 00 33 00 00 39 00 00
```

原文和视图字节数相等，检测器报告的偏移无需反向映射。数字原子写成 `[0-9]\x00{0,2}`，固定前缀数字也允许填充。正则结束后补齐尾部填充，再用 `runeBoundary` 检查原文边界。

校验前用 `asciiDigits` 把全角数字变成 ASCII 并去除填充，再计算位数、日期或校验位。改写始终使用原文，不把 NUL 视图发给模型。`numeric_test.go` 检查全角区间、边界及还原后的 UTF-8。

## 6. 密钥判断与示例值过滤

`generic_secret.go:plausibleGenericSecret` 要求值含数字、Shannon 熵至少为 3 bits/byte、不是代码引用，并排除 example、sample、your、fake、test 等示例词。`identifierPath` 识别对象属性和配置路径；`genericSecretBoundary` 拒绝函数调用、索引和模板的截断前缀。

厂商前缀、JWT 和 PEM 使用 `secretShape`：同样检查示例词、引用和熵，但不要求必须含数字。PEM 还要求 BEGIN / END 的私钥类型一致，公钥和证书没有对应的命中规则。

无前缀的华为云 AK 还需 key 语境和 20 位大写字母数字。app secret、环境变量、Cookie 和带凭据 URL 都把捕获组缩到值。URL 密码先做百分号解码再判断，替换符只用 URL 安全字符，保留用户名、主机和路径。

## 7. 内部域名和词典

`domain.go:NewDomains` 接收后缀列表，逐个跳过非法后缀。内置后缀检测器 ID 是 `internal_domain`；配置列表默认空，非空时另建 `internal_suffixes` 检测器。先找完整主机名，再判断后缀，避免把 `svc.corp.label` 或 `svc.corp-x` 的前半段当成内部主机。句末点留在区间外。

`dictionary.go:NewDictionary` 为每个词典建一个 Aho-Corasick 自动机：

1. 跳过空词，按大小写设置折叠并合并重复词。
2. 将词的 UTF-8 字节插入 trie。
3. 广度优先建立失败链接。
4. 将失败状态的后缀输出物化到当前状态。
5. 为每个状态构建继承失败状态的完整字节转移表。

转移表使用持久化二叉字节索引，每次更新只复制九个节点；查一个 byte 固定走八层。这样不必为每个 trie 状态分配 256 个整数，也不在扫描时沿失败链接回退。

扫描每个输入 byte 做常数次索引，再输出当前状态已物化的命中。因此扫描复杂度为 O(文本字节数 + 命中数)，不随词条数逐条重扫。后缀输出物化的构建内存与状态及物化输出数量有关。

不区分大小写时只折叠 ASCII，偏移不变。`wholeWord` 用 Unicode 字母、数字和下划线定义词字符：词典中的“项目甲”不会作为整词匹配“大项目甲”。空词表得到根状态自动机，正常返回零命中。

## 8. 外部检测器协议

`external.go:NewExternal` 建立 HTTP 客户端。默认超时 800 ms，允许 1–60000 ms。自定义头按配置发送，不允许自动跟随重定向。响应体最多 4 MiB。

```json
{
  "segments": [{"id": 0, "text": "前示例人物甲后"}],
  "kinds": ["private_person"]
}
```

```json
{
  "findings": [
    {"segment": 0, "start": 3, "end": 18,
     "kind": "private_person", "confidence": 0.93}
  ]
}
```

start / end 是片段原始 UTF-8 字节偏移，半开区间。例中的“前”占三字节，“示例人物甲”占十五字节。不是 Python 码点或 UTF-16 下标。

`externalDetector.detect` 丢弃越界、拆开 rune、未知 kind 或非法置信度。外部响应不能通过 action、suppression 或 detector 字段改变本地策略。错误策略 `block` 为默认值：检测失败返回错误，调用方不得发送请求；`skip` 则丢弃本检测器结果后继续，不伪造策略 block 命中。

`examples/ner-stub` 是可运行的协议示例，不包含模型权重。外部检测器会收到配置允许发送的完整片段，调用方应选择相应的数据处理位置。

## 9. 注册、策略和动作

`Engine.New` 按以下顺序注册：`builtin`、`internal_domain`、可选 `internal_suffixes`、每条自定义正则、每个词典、每个外部检测器、调用方额外注册项。ID 必须唯一。`Policy.Detectors` 未列出的 ID 默认开启。`DetectorIDs` 返回执行顺序。

kind 注册表由 `Kinds` 和 `KindRegistry` 提供中英文名、分组、规则标记、默认开关、默认动作和自定义标记。源配置中的未知 kind 自动登记为 business 分组；`Options.CustomKinds` 可提供完整定义。全部内置 kind 默认开启，预置 NER 类别仍需检测器产生候选。

`kindPolicy` 按零值默认补齐：全局动作 redact、最低置信度 0.80、凭据及 ip_address 不还原、其余 kind 可还原。指针字段 nil 表示继承，false 和 0 都是有效显式值。

动作优先级是：命中自带动作 > 显式 kind 动作 > 全局动作。整体决策按 block > redact > warn > allow。开关、阈值或白名单抑制先于执行动作。allow / warn 不创建映射；block 不返回可发送请求体。observe 保留假设决策，但执行决策固定为 allow，原文不变且会话为 nil。

`Enabled=false` 关闭整个策略，不调用检测器。启用时，扫描返回所有合法候选，包括 `low_confidence`、`kind_disabled`、`json_numeric_key`、`allowlisted`、`overlapped_by:<kind>`、`observe` 等原因。结果最后按片段和起始偏移稳定排序，保留检测器和子规则来源。无候选时返回非 nil 空切片，JSON 为 `[]`。

`Config.Resolve` 的层次是 global → group → individual，scope 都是普通字符串 ID。`MergePolicies` 对标量继承、对 kinds 的每个属性和 detectors 的每个 key 合并；非 nil 的列表替换上层列表，显式空列表清空。

`ImportConfig` 拒绝未知字段、重复 JSON 键、非法枚举、非法 ID、非法置信度、版本错误及超时越界。`ExportConfig` 深复制后把全部外部请求头变为 `***`，不改调用方原对象。再次导入时，只有同一检测器 ID、同一 URL 和同一头名才能从 previous 回填；没有旧值就报错。

## 10. 结构对齐、冲突和占位符

`structured_json.go:alignStructuredFindings` 把工具 JSON 中的候选裁到它覆盖的字面量：字符串不拆转义，数字扩成完整字面量，纯语法命中丢弃。跨多个字段的命中保留覆盖的值，避免一起吞掉语法或无关 key。

`overlap.go:suppressOverlaps` 先处理同一区间的分类冲突。可执行候选按 `cn_id_card > cn_uscc > payment_card > cn_mobile > landline > 其他` 选主分类，其余保留为 `overlapped_by:<kind>`。较低分类的 block、凭据标记和禁止还原限制仍传给主分类。内置邮箱在检测时已排除 URL userinfo；其他检测器返回的重叠 email 仍由 URL 密码优先抑制。UnionPay 兜底不覆盖其他有效分类。

`run` 再对每个片段的 redact 区间取并集，避免重复替换和偏移漂移。相邻但不重叠的区间不合并。并集内任一有效分类不允许还原，则整个并集不还原；只要有凭据参与，就使用 SECRET 形状。warn 和 allow 候选不扩张 redact 并集。

占位符同时承担类型提示和精确映射键的作用。普通 token 为 `<PRIVATE_<KIND>_<16hex>>`，如 `<PRIVATE_CN_MOBILE_0123456789abcdef>`；凭据为 `<SECRET_<16hex>>`。模型可以看到数据类别，而不需要知道原值。email、url、ip_address 默认采用 natural 风格，保留文本中的格式线索：

| 类别 | 形状 | 设计理由 |
|---|---|---|
| email | `redacted-<12hex>@private.invalid` | 保留邮箱结构，使用保留域名 |
| url | `https://private.invalid/r/<16hex>` | 保留 URI 结构，不指向真实服务 |
| IPv4 | `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24` 中的主机地址 | 使用 RFC 5737 文档网段，不生成任意公网或私网地址 |
| IPv6 | `2001:db8::/32` 中的地址 | 使用 IPv6 文档前缀 |

`Policy.Style` 设置全局风格，`KindPolicy.Style` 覆盖单个类别；值为 `token` 或 `natural`。没有 natural 定义的 kind 回退到 token；凭据始终使用 SECRET。

`newSession` 用 `crypto/rand` 生成 256 位密钥。`digest` 计算 `HMAC-SHA256(key, "llm-redact/v2\0" || uint64be(counter) || value)`，counter 初始为 0。固定宽度计数器避免拼接歧义。普通 token 和 URL 取前 64 位，邮箱取前 48 位。IPv4 根据摘要选择三个网段及 1–254 主机号；IPv6 保留前 32 位文档前缀，后 96 位来自摘要。

分配前检查原始请求、解码后的协议文本、嵌套 JSON 字符串和已有映射。候选不得是原文子串，也不得与已分配 token 相同或互为前缀。冲突时递增 counter 重算。IPv4 只有 762 个主机地址，1024 次冲突后改用语义 token，避免空间耗尽时无限重试。

替换前先汇总所有精确字节相同的值，每个值共用一个 token。还原许可取所有出现位置的 AND；任一位置含凭据时选 SECRET。未涉及凭据的跨 kind 同值沿用首个出现位置的类别。不同号码格式、邮箱大小写或百分号编码不做语义归一化，避免还原改变原来的写法。JSON 字符串先解码，所以普通字符与其 Unicode 转义写法共用映射。

`NoRestorePaths` 支持路径分量 `*` 和前缀匹配。内置禁止还原路径为 `/messages/*/name`、`/user`、`/metadata`、`/safety_identifier`、`/prompt_cache_key`。用户配置的路径与内置路径叠加；空列表或 `Restore=true` 不能解除这些限制。前缀按完整路径分量匹配，`/user_label` 不会被 `/user` 覆盖。正文与元数据同值时，两处都不回填；生成前先聚合限制，因此不依赖字段出现顺序。占位符稳定性限于本次请求，随机会话密钥不提供跨请求用户关联。

禁止还原条目只导出 token、kind 和 restore=false，不保存 value。返回会话前清除生成密钥及按原值索引的临时表。新映射版本为 2；`ParseSession` 仍接受版本 1 的 `RDX_<32hex>_<n>_END`，按映射原有 Restore 标记处理。

普通字符串只替换候选字节。工具 JSON 数字写成带引号的字符串 token，再校验 JSON。`<`、`>` 在外层 JSON 中可能编码为 `\u003c`、`\u003e`；还原器在解码后的字符串上匹配，不依赖原始 JSON 字面形式。所有替换成功后才返回正文和 Session；失败不返回部分改写结果。

## 11. JSON 和纯文本还原

`Session.RestoreText` 做一次同步替换，不递归展开原值内看起来像 token 的文本。只读取 Restore=true 的条目。`ParseSession` 严格校验版本、token 形状、重复或前缀歧义、UTF-8，以及不可还原条目不得带 value。新旧版本都不根据当前默认策略重新解释 Restore 标记。

匹配使用映射中的精确字节，不归一化模型改写后的大小写、IPv6 写法或 HTML 实体。自然形状不是身份认证标记；模型凭空生成恰好同值的地址也会匹配。生成时的原文冲突检查与 IP 默认不还原共同减少误还原。

`RestoreResponse` 用回复白名单寻找文本，不修改响应 ID、工具名、媒体和签名。`restoreContent` 识别本身是 JSON 的字符串并在叶子层还原，由内到外各编码一次，避免原值中的引号、反斜杠或换行破坏 function.arguments 等嵌套 JSON。

`NewTextRestorer` 构建 token trie。`Push` 输出确定不可能属于未完成 token 的前缀，只保留匹配 trie 前缀的尾部；`Flush` 把最终仍不完整的内容按原文输出。token 查找不按全部映射逐条比较。

## 12. SSE 跨块和跨事件还原

`sse.go:RestoreSSE` 从 io.Reader 连续读取，即使网络把 CRLF、UTF-8 或 JSON 转义拆到不同 read 中，也先组装完整事件。多行 data 用换行连接后解析；event、id、retry 和注释行按原顺序保留。输出统一为 LF，仍保留原事件数量和顺序。

`deltaFields` 将协议位置映射到独立通道：

| 协议 | 通道键 |
|---|---|
| Chat 文本 | choice.index + 字段名 |
| Chat 工具 | choice.index + tool_call.index |
| Responses | output_index + content_index + 增量类型 |
| Anthropic | content block index + 增量字段 |
| Gemini 文本 | candidate.index + part 下标 + thought 标记 |

每个 `streamLane` 只拼接本通道的文本。`drain` 在 token 开始处的词法状态决定是否做内层 JSON 转义。完整 token 的原值写回开始事件的对应字段，后续事件删掉已经消费的 token 字节；其他内容仍留在自己的事件里。

全局事件队列在有未决前缀时等待，直到队首事件可安全输出。不同通道不会误拼 token。一个 choice 或 block 结束时只 flush 对应通道；全局完成或 EOF 时 flush 剩余通道，再按顺序输出。done / completed 的完整快照独立还原，不当作增量重复追加。

每个事件最多 1 MiB；未决队列最多 1024 个事件或 8 MiB，同时保留的通道最多 1024 个，超过即返回错误。写出一个事件后，如果下游实现 Flush，就立刻刷新。读取阻塞的取消由调用方关闭 reader 或 HTTP 请求的 context 完成。

## 13. 性能与验证入口

- 正则在建引擎时编译；内置和自定义规则复用编译结果。
- 原始文档只进行批量字节编辑，不对每个替换重扫全文。
- 词典构建后只读，大小写无需变化时直接使用原字符串。
- 结构化工具 JSON 保留解析结果用于字面量定位。
- Session 按请求生成，Engine 建成后可供并发请求使用；调用方不能并发修改 Session.Entries。

```sh
go vet ./...
go test -race ./...
go test ./internal/engine -run '^$' -bench BenchmarkDictionary100K512KB -benchmem
go test ./internal/engine -run '^$' -fuzz '^FuzzPrivacyJSON$' -fuzztime=30s
```

`numeric_test.go` 对应中文规则；`secrets_test.go` 对应子规则；`dictionary_test.go` 对比朴素匹配参考并含十万词条 × 512 KiB 基准；`policy_test.go` 覆盖继承与机密导入；`sse_test.go` 遍历 token 的每个切点并按单字节读取网络流。`examples/proxy/main_test.go` 和 `examples/ner-stub/main_test.go` 启动真实 HTTP 服务验证完整往返。

## 14. 局限

- 协议白名单之外的字段不参与检测，协议扩展需要补充相应位置和夹具。
- 规则和外部检测结果不代表模型能理解占位符的原始语义。
- 数字型工具参数改为字符串 token 后，依赖原数值类型的工具可能拒绝请求。
- SSE 的有序缓冲会使一个通道的未决前缀暂时延迟后续通道及保活事件。
- 使用随机请求级映射时，历史重放不保证占位符或缓存前缀稳定。
