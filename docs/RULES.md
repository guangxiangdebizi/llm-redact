# 内置规则

命中使用 `[Start,End)` UTF-8 字节偏移，不携带原文。示例均为测试构造值；证件与信用代码测试通过算法生成校验位，不使用真实主体资料。

## 默认值

全部内置 kind 默认开启。默认动作 redact，最低置信度 0.80。凭据和 `ip_address` 默认不可还原，其余默认可还原。完整默认表见 [README](../README.md#默认-kind-表)。预置 NER kind 仍需要外部检测器。

同一区间按 `cn_id_card > cn_uscc > payment_card > cn_mobile > landline > 其他` 选择主分类；仅在可执行候选中选择。被覆盖候选保留，标记 `overlapped_by:<kind>`。其他类别同级时先比较置信度，再按 kind 名排序；同 kind 同置信度保留先注册的来源。UnionPay 兜底不压过其他有效分类。较低优先级命中的 block 或不可还原限制不会因分类抑制而丢失。不同区间的部分重叠仍取脱敏并集。

内置正则的检测器 ID 为 `builtin`。内部域名检测器 ID 为 `internal_domain`，配置后缀检测器 ID 为 `internal_suffixes`。每个命中同时报告稳定的 `Rule` 子规则名。

## 联系方式

| kind | 子规则 | 匹配内容 | 校验与边界 | 虚构示例 |
|---|---|---|---|---|
| `cn_mobile` | `cn_mobile` | `1[3-9]` 开头的 11 位、86 系列前缀、3-4-4 分组 | 两边不能邻接数字，也不能隔一个分隔符再邻接数字；支持全角数字 | `+86 139-0000-0000` |
| `landline` | `landline` | 0 开头区号 + 7–8 位本地号码、可选分机 | 01x / 02x 三位区号，其余四位；数字边界；支持全角 | `(0571)00001234 转 123` |
| `phone` | `international_phone` | 带 `+` 的国际号码 | 10–15 位数字、非全同数字 | `+99 0000 0000` |
| `phone` | `formatted_phone` | 括号或短横区号的分组号码 | 位数、数字边界 | `(999) 000-0000` |
| `email` | `email` | 邮箱地址 | 域名最后一段不能为纯数字，不接受长 label 的截断前缀；排除 URL userinfo 和 `${...}` / `{{...}}` 模板 | `user@example.com` |

## 身份和金融

| kind | 子规则 | 匹配内容 | 校验 | 虚构示例或生成方法 |
|---|---|---|---|---|
| `cn_id_card` | `cn_id_card` | 18 位，末位可为 X / x | 真实日期 + ISO 7064 MOD 11-2；校验错误 0.85 | 对虚构前 17 位 `99000020000229001` 计算校验位 |
| `cn_uscc` | `cn_uscc` | GB 32100 字母表的 18 字符 | MOD 31；校验错误 0.85；全数字需 32 字节内同一行关键词 | 对 `91990000A12345678` 计算第 18 位 |
| `payment_card` | `luhn` | 13–19 位、常见空格或短横分组 | Luhn + 分组 + 数字边界；16–19 位订单语境降到 0.5 | 测试中对 `629900001234567` 计算 Luhn 校验位 |
| `payment_card` | `unionpay_fallback` | 62 开头、无分隔、16–19 位、Luhn 错误 | 置信度 0.85；订单语境不补报；被其他有效命中覆盖则抑制 | 修改上述生成卡号的最后一位 |
| `account` | `iban` | IBAN 形状 | 重排并计算模 97 | 在测试中构造并校验 IBAN |
| `account` | `context_account` | account / acct 后的账号值 | 8–20 位、非全同数字，只报告值 | `account number: 000012345678` |

身份证日期无效时不产生候选。信用代码字符表为 `0123456789ABCDEFGHJKLMNPQRTUWXY`，不含 I、O、Z、S、V。

信用代码语境词：信用代码、社会信用、uscc、税号。银行卡订单语境词：订单、运单、流水、order、tracking、serial。窗口按原文 UTF-8 字节计数，不跨行；英文不区分大小写，也识别 `order_no` 等字段名。

工具结果为结构化 JSON 时，完整数值命中直接属于 count / size / bytes / id / total key，会报告 `json_numeric_key` 并降为 0.5。key 先转小写再去下划线；数组元素不继承父对象 key，字符串数值不受该项抑制。phone / mobile / tel / 手机保留。

## 凭据：统一 kind `common_secret`

除 `url_password` 外，下表经过示例值过滤。通用凭据规则保留 `your_api_key_here`、`fake_token_for_ci_42`、模板和配置引用。

| 稳定子规则名 | 匹配内容 | 附加条件 | 虚构示例 |
|---|---|---|---|
| `vendor_token` | 常见 API token 前缀 | 完整 base64url 边界、足够熵、不含示例词 | `sk-proj-Q7mR2vZ9pL4nX8cK1dF6` |
| `aliyun_access_key` | 阿里云 LTAI 前缀 | 完整边界、足够熵、示例过滤 | `LTAI` + 20 位字母数字 |
| `tencent_access_key` | 腾讯云 AKID 前缀 | 完整边界、足够熵、示例过滤 | `AKIDQ7mR2vZ9pL4nX8cK1dF6` |
| `gitlab_token` | GitLab glpat- 前缀 | 完整边界、足够熵、示例过滤 | `glpat-` + 20 位以上随机字符 |
| `bearer` | Bearer 后的凭据值 | 通用密钥判断、引用边界 | `Bearer Q7mR2vZ9pL4nX8cK1dF6` |
| `key_assignment` | api_key / token / secret / password 等赋值 | 只报告 value 捕获组 | `api_key=Q7mR2vZ9pL4nX8cK1dF6` |
| `huawei_ak` | 华为云 AK 的 20 位大写字母数字 | key 为 huawei_ak / hw_access_key / access_key_id；裸值不命中 | `huawei_ak=Q7MR2VZ9PL4NX8CK1DF6` |
| `app_secret` | 钉钉 / 飞书应用密钥键值 | appsecret / app_secret / client_secret；key 可带引号 | `app_secret=Q7mR2vZ9pL4nX8cK1dF6` |
| `app_secret_prose` | 中文散文中的飞书 / 钉钉应用密钥 | 只替换凭据，不吞掉中文标签 | `飞书应用密钥是 Q7mR2vZ9pL4nX8cK1dF6` |
| `jwt` | eyJ 开头的三段 base64url | 两侧不是更长 base64url 串的一部分；不接受第四段 | `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aW9uYWwifQ.c2lnbmF0dXJl` |
| `pem_private_key` | 普通、RSA、EC、DSA、OPENSSH、ENCRYPTED 私钥块 | BEGIN / END 类型一致、正文通过密钥形状检查；整块替换 | `-----BEGIN PRIVATE KEY-----` 开头的测试块 |
| `env_secret` | shell / env 中以 _PASSWORD / _SECRET / _TOKEN / _KEY 结尾的变量赋值 | 只替换值；支持 export 和引号 | `DB_PASSWORD=Q7mR2vZ9pL4nX8cK1dF6` |
| `cookie_session` | sessionid / JSESSIONID / session / access_token / token / auth / sid | 只报告 Cookie 值 | `sid=Q7mR2vZ9pL4nX8cK1dF6` |
| `url_password` | 任意 `scheme://user:pass@host` 或 `scheme://:pass@host` 的密码 | 不设长度、数字或熵门槛，不按示例词排除；用户名可空；仅报告 password | `redis://:Pa55w0rd@db.example.com` |

通用赋值凭据要求含数字、Shannon 熵至少 3 bits/byte、不含示例词、不是标识符引用。前缀凭据、JWT 和 PEM 不强制含数字，仍检查熵和示例词。公钥与证书不命中。

URL 密码仅排除完整单层 `${...}`、`{{...}}`、`<...>`、`%...%`、全 `*` 或全 `x`（不区分大小写）。有效百分号转义先解码后判断；无效转义仍按密码处理。`password`、`test`、单字符、`your_api_key_here` 都是有效候选。组合模板如 `${A}suffix` 不豁免。密码捕获到 authority 中最后一个 `@`，不越过路径、查询和片段分隔符；这些字符在密码内应使用百分号编码。内置邮箱不产生 userinfo 候选；其他检测器的重叠 email 仍标记 `overlapped_by:common_secret`。HTTP URL 本身若也命中，其并集含密码，因此整个 URL 不还原。

## 网络

| kind | 子规则 | 内容与判断 | 虚构示例 |
|---|---|---|---|
| `url` | `http_url` | 可解析的 HTTP / HTTPS URL；句末标点留在外部 | `https://service.example.com/path` |
| `ip_address` | `ipv4` | 可解析 IPv4 | 文档地址 `192.0.2.4` |
| `ip_address` | `ipv6` | 可解析 IPv6，拒绝常见源代码双冒号片段 | 文档地址 `2001:db8::1` |
| `internal_domain` | `suffix` | internal / corp / lan / local / intranet 后缀，或管理员后缀列表 | `service.internal`、`node.project.example` |

`service.corp.label`、`service.corp-x` 不作为内置内部域名命中。`service.corp.` 命中时不包含句末点。管理员配置列表默认为空，非法后缀单独跳过。

## 自定义来源

词典输出配置的 kind、检测器 ID 及子规则名 `dictionary`。不区分大小写时只折叠 ASCII；整词模式按 Unicode 字母、数字、下划线判断边界。

外部检测器输出请求中的 kind、其检测器 ID 及子规则名 `external`。`private_person`、`private_address`、`private_date` 是预置类别，没有内置模型。

完整正反例和边界见 `internal/engine/*_test.go`。全角用例只折叠全角数字，不处理数学字母数字或其他 NFKC 字符。
