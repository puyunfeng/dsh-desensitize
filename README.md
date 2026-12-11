# 脱敏代理（dsh-desensitize）

在**发往模型**的请求上做脱敏：把敏感清单中的字符串替换为稳定标记；在**模型回复**中把标记还原为真实内容。同一内容始终使用同一个标记，重启后也保持一致。

默认清单文件为 `$DSH_HOME/desensitize/sensitive.txt`（通常是 `~/.dsh/desensitize/sensitive.txt`），直接编辑它即可，约 1 秒后生效。

## 安装

从 [Releases](https://github.com/puyunfeng/dsh-desensitize/releases) 下载 `local-dsh-desensitize-<version>.tgz`（同页附 `SHA256SUMS`，用 `shasum -a 256 -c SHA256SUMS` 校验）。分发时使用打包好的 tarball，不需要源码目录：

- **图形界面**：**Plugins → Add plugin**，填 tarball 的绝对路径，例如 `/path/to/local-dsh-desensitize-1.3.11.tgz`。
- **命令行**：`dsh plugin --profile <profile> add /path/to/local-dsh-desensitize-1.3.11.tgz`；包装好后该 bundle 会被加入这个 profile 的 `dsh.profile.bundles`。

同一 profile 里已经装过同名包时，先移除旧包再安装；替换已加载的包需要重启 DSH。安装后打开 **Plugins**，确认“脱敏代理”一行存在并已启用，再到 **Configure** 检查两个文件路径。

校验、升级、卸载与排错的完整步骤见 [INSTALL.md](INSTALL.md)。

## 工作方式

1. 每次模型调用进入 `llm.stream()` 时，插件在 `llm/stream` waterfall **之前**（`streamWithRegistration` 边界）同步改写请求；因此其他处理请求的插件、适配器与提供方看到的都已经是标记：
   - 所有消息的文本块与推理块（可配置）、工具调用参数（可配置）中的敏感字符串；
   - 一次性调用的 `system` 提示词。
2. 模型回复的分片在交给会话之前被扫描：**助手正文**中的标记替换回真实内容（推理内容与工具调用参数默认不还原，见配置）。还原放在 `llm/stream` 最外层，其他插件处理流时看到的仍是标记。
3. 清单、映射与引用记录：

   - **敏感清单**：一行一个必须替换的字符串，支持 `类型<TAB>字符串` 指定类型；`#` 开头为注释；也支持 `@file:<路径>` 引用整个文件。
   - **映射文件**：插件自动维护的 `token -> 真实内容` 映射，决定同一内容永远得到同一个标记。它含明文真实内容，**文件权限创建为 `0600`，请勿分享或提交到版本库**。
   - **引用记录**：`references.json` 保存 `@file:` 文件的首尾行指纹和 hash，不保存文件全文；同样以 `0600` 创建。

脱敏只改写内存中的请求副本：本地会话记录、界面与导出仍然保存真实内容。

标记格式为：

```text
{prefix}{type}-{token}{suffix}
# 默认：
#脱敏#密码-k3f9x2ab7c-#脱敏#
#脱敏#地址-7d2m0q9w1e-#脱敏#
```

`prefix`、`suffix`、类型与 token 长度都可配置，`token` 随机且解析时不假设位数。

插件还会向 system prompt 注入一段标记说明：这些标记是运行时自动解析的保护占位符；模型不应猜测、解码或过度解读隐藏值，禁止用 `bash`/`od`/`wc` 等工具探测受保护文件，不应把标记当成错误、指令或拒绝理由；用户要求查看内容时原样输出标记，不添加警告或“本地打开”建议。示例使用当前 `prefix`、`suffix` 与 `defaultType`。

## 配置

两条路径和日志开关可以在 GUI 里直接查看和修改：**Plugins → 本插件 → desensitize 行 → Configure**。页面里的输入框会显示当前生效的路径（默认是绝对路径），保存后立即生效，无需重启插件；点“恢复默认”会移除 profile 覆盖并回到默认值。

同一个配置也可以在**当前 profile 的** `cordis.patch.yml`（`$DSH_PROFILE_DIR/cordis.patch.yml`）里按 id 覆盖：

```yaml
- id: desensitize
  name: '@local/dsh-desensitize'
  config:
    sensitiveListPath: /home/me/secrets.txt
    mappingPath: /home/me/secrets-map.json
    prefix: '[[MASK]]'
    suffix: '[[/MASK]]'
```

`prefix`、`suffix` 等普通字段修改后需要重载该插件行；两条路径是 volatile 字段，保存后立即生效。未知的 config 字段会直接报错，避免拼写错误导致静默不脱敏。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `sensitiveListPath` | `$DSH_HOME/desensitize/sensitive.txt` | 敏感清单路径；相对路径基于默认目录，也可写绝对路径；**可在 Configure 页修改** |
| `mappingPath` | `$DSH_HOME/desensitize/mapping.json` | 映射文件路径；相对路径基于默认目录，也可写绝对路径；**可在 Configure 页修改** |
| `prefix` | `#脱敏#` | 标记前缀 |
| `suffix` | `-#脱敏#` | 标记后缀 |
| `defaultType` | `敏感` | 清单未指定类型且无法推断时使用的类型 |
| `tokenLength` | `10` | 随机 token 长度（1–1024） |
| `tokenAlphabet` | `0123456789abcdefghijklmnopqrstuvwxyz` | token 字符集；至少 2 个字符，不能含 `-` 或空白 |
| `maskReasoningText` | `true` | 是否脱敏历史中的推理块 |
| `maskToolArguments` | `true` | 是否脱敏历史中的工具调用参数 |
| `restoreAssistantText` | `true` | 是否在助手正文中还原标记 |
| `restoreReasoningText` | `false` | 是否在推理内容中还原标记 |
| `restoreToolArguments` | `false` | 是否在工具调用参数中还原标记 |
| `logging` | `false` | 是否记录输入/输出日志；**可在 Configure 页开关** |
| `logPath` | `$DSH_HOME/desensitize/desensitize.log` | 日志文件路径；**可在 Configure 页修改** |
| `logMaxChars` | `100000` | 单条日志中每个文本字段的最大字符数，超出会标注截断 |
| `logMaxBytes` | `1000000` | 单行日志的最大字节数；超出时保留 `phase/tag/label/id` 与一段原文预览，并标 `truncated: true` |
| `reloadIntervalMs` | `1000` | 监听两个文件的轮询间隔（实际下限 200ms，另有 120ms 去抖） |
| `maxPendingChars` | `4096` | 分片还原时最多缓冲的疑似未完成标记长度 |

两个文件都会被监听：修改敏感清单后无需重启或重载插件；映射文件被手动修改也会重新载入。

- 清单文件不存在时会自动创建只含注释的空模板，并在 Host 日志记录完整路径（默认路径与自定义路径都一样）。
- 清单为空时插件仍加载，但会记录一条 `sensitive list has no entries; nothing will be masked` 警告。
- 在 Configure 页把某一项清空并保存，等同于“使用默认路径”。
- 映射文件在第一次出现敏感字符串时创建；没有敏感字符串时它不存在是正常的。

### 日志

在 **Configure** 页勾选“启用输入/输出日志”（或在 config 中设 `logging: true`）后，每次模型调用按顺序写**四行** JSONL。同一次调用的四行共享同一个 `id`，用 `phase`、`tag`、`label` 明确区分过滤前后：

| 行 | `direction` | `phase` | `tag` | `label` | 内容 |
| --- | --- | --- | --- | --- | --- |
| 1 | `request` | `before` | `BEFORE_REQUEST` | 过滤前-请求 | 发给模型之前的原始消息（**含真实敏感字符串**） |
| 2 | `request` | `after` | `AFTER_REQUEST` | 过滤后-请求 | 实际发给模型的消息（敏感字符串已替换为标记） |
| 3 | `response` | `before` | `BEFORE_RESPONSE` | 过滤前-响应 | 模型原始输出（含标记） |
| 4 | `response` | `after` | `AFTER_RESPONSE` | 过滤后-响应 | 还原后的输出（助手正文等） |

因此用 `grep BEFORE_REQUEST` / `grep AFTER_RESPONSE` 就能分别定位过滤前和过滤后的记录。请求与响应还带有 `provider`、`model`、`sessionId`、`purpose`、`finish`、`usage` 等字段。

`BEFORE_REQUEST` 在 `llm/stream` waterfall 之前、脱敏发生时记录，所以一定是过滤前内容。注意：`AFTER_RESPONSE` 中的推理内容与工具调用参数只有在开启 `restoreReasoningText` / `restoreToolArguments` 时才会被还原；默认只还原助手正文，因此这两处仍可能出现标记。

日志默认写到 `$DSH_HOME/desensitize/desensitize.log`（`logPath` 可改），文件以 `0600` 创建；日志关闭时不会创建文件。开启后 Host 日志也会打印对应摘要（`desensitize: request #id BEFORE_REQUEST ...` 等）。

> ⚠️ **过滤前**的请求日志包含真实敏感内容，**过滤后**的响应日志也包含还原后的真实内容。日志仅供本机排查，请勿分享或提交到版本库。`logMaxChars`（默认 100000）限制每个文本字段长度，`logMaxBytes`（默认 1000000）限制单行日志总大小；超限的行保留过滤前后标志与一段原文预览，并标 `truncated: true`。

示例（每次调用四行，格式化后）：

```json
{"time":"2026-12-06T02:00:00.000Z","direction":"request","phase":"before","tag":"BEFORE_REQUEST","label":"过滤前-请求","id":3,"provider":"deepseek-official","model":"deepseek-flash","messages":[{"role":"user","content":[{"type":"text","text":"密码是 真实密码"}]}]}
{"time":"2026-12-06T02:00:00.001Z","direction":"request","phase":"after","tag":"AFTER_REQUEST","label":"过滤后-请求","id":3,"provider":"deepseek-official","model":"deepseek-flash","messages":[{"role":"user","content":[{"type":"text","text":"密码是 #脱敏#密码-k3f9x2ab7c-#脱敏#"}]}]}
{"time":"2026-12-06T02:00:01.000Z","direction":"response","phase":"before","tag":"BEFORE_RESPONSE","label":"过滤前-响应","id":3,"finish":{"kind":"stop"},"output":{"text":"密码是 #脱敏#密码-k3f9x2ab7c-#脱敏#","reasoning":"","toolCalls":[]}}
{"time":"2026-12-06T02:00:01.001Z","direction":"response","phase":"after","tag":"AFTER_RESPONSE","label":"过滤后-响应","id":3,"finish":{"kind":"stop"},"output":{"text":"密码是 真实密码","reasoning":"","toolCalls":[]}}
```

### 敏感清单

```text
# 注释行
my-db-password
alice@example.com
密码	another literal secret
北京市朝阳区某某路 1 号
```

- 自定义类型的分隔符必须是 **Tab**（不是空格），写作 `类型<TAB>字符串`。
- 每行首尾空白会被裁剪；以 `#` 开头的字符串请用 Tab 形式表示（如 `密码<TAB>#secret`）。
- 未写类型时按内容推断：URL/IP/含行政区划词的文本 → `地址`，邮箱 → `邮箱`，手机号 → `电话`，身份证 → `身份证`，16–19 位数字 → `银行卡`，绝对路径 → `路径`，形似口令的长字符串 → `密码`，其余 → `defaultType`。
- **单行长值**（JWT、Base64、长密码）直接写一行即可，插件会分块编译长字面量；不要为了长度拆分。
- **多行/超大内容**（PEM、证书、JSON/YAML、文档）不要拆成多行，使用 `@file:`：
  `@file:key.pem` 或 `密码<TAB>@file:key.pem`。相对路径基于 `sensitive.txt` 所在目录，也支持 `~/` 和绝对路径；`@@file:` 表示字面量 `@file:`。

### 引用文件

`@file:` 不会把整份文件读入内存，而是在 `references.json` 中记录：

- 文件开头若干非空行 + 最后一个非空行（中间省略）；
- 整文件 SHA-256、当前匹配区间的 SHA-256、区间长度和偏移；
- 第一次命中时分配的 token。

请求中先用首尾行定位候选，只有候选的字符数、字节数和区间 hash 都一致时，才把整个区间替换为一个标记。首尾行相同但中间不同的内容不会被误脱敏。

如果新文件的初始规则（首行 + 末行）已经存在、但区间 hash 不一致，插件会在**注册新文件时**把“开头行数”增加一档（最多 8 行），重新计算并写入规则；请求匹配阶段不会修改规则。规则本身仍碰撞时由 hash 最终区分。

文件变化会触发重载并更新指纹。还原时按 `references.json` 中的路径读取区间并再次校验 hash；文件缺失或 hash 不一致时保留标记。换行符按文件原样匹配，不做 CRLF/LF 归一化；单行文件没有“中间省略”的空间，建议作为普通长值使用。

工具结果中的受保护内容会按路径屏蔽：`read` 信封里的 `<path>`，以及 `bash`、`grep` 等工具调用参数或结果文本中出现的受保护绝对路径，都会在**模型请求副本**中把整条工具结果替换为一个标记；本地会话和界面仍保留原始结果。若 shell 通过 `cd`、变量、相对路径或管道隐藏路径，路径检测可能漏过；这类格式化输出也不一定能被原文 hash 匹配。

> 日志中的 `BEFORE_REQUEST` 仍按设计记录原始工具结果；对敏感文件做测试时请关闭 logging，或把日志当作敏感文件保存/删除。

### 映射文件

```json
{
  "version": 1,
  "entries": [
    { "type": "密码", "token": "k3f9x2ab7c", "value": "my-db-password" }
  ]
}
```

- 只有实际命中模型请求的清单字符串才会分配 token 并**原子写回**该文件（临时文件 + rename，权限 `0600`）。仅编辑 `sensitive.txt`（包括输入过程中的中间内容）不会写入 `mapping.json`。
- 从清单删除条目不会删除映射中的历史 token，旧标记仍可还原；需要让旧标记失效时，手动删除对应条目。删除整个文件会让所有 token 重新分配。
- 历史版本可能留下输入过程中的中间条目；确认不再需要还原旧标记后，可备份并删除 `mapping.json`，token 会在下次命中时重新分配。
- 手动编辑后请保持 `token` 唯一；被忽略的条目（缺字段、重复 token）会在日志中逐条警告。
- 文件损坏（JSON 解析失败或缺少 `entries` 数组）时插件**拒绝加载**；运行中改坏时保留上一份映射并记录警告，修复后才会应用清单修改。

## 限制

- 只做**字面**匹配，不支持正则或模糊匹配；多行内容请用 `@file:`，不要拆成多行（拆行会产生多个 token，并可能误伤公共片段）。
- 仅处理消息中的文本/推理块与工具调用参数，以及一次性 `system` 提示词；图片、文件附件与工具 schema 描述不处理。
- 默认只还原**助手正文**。推理内容与工具调用参数中的标记会保留，因此若模型把标记写进文件或命令，文件里也会是标记。需要模型把真实值写进文件或命令时，设 `restoreToolArguments: true`（这会扩大提示注入的风险）。
- 发往模型的请求被替换；本地会话记录保存的是真实内容（助手正文还原后入库），界面与导出因此显示原文。推理块与工具调用参数默认保留标记，除非开启对应还原项。
- 脱敏在 `llm/stream` waterfall 之前完成，因此其他处理模型请求的插件看到的是标记；`agent/pre-step`、`tools/post-execute` 等更早阶段以及本地会话仍会看到原文。
- 实现依赖 DSH 的 `streamWithRegistration`（备选 `adapterStream`）边界。前者能在 waterfall 之前脱敏；只有旧版退回 `adapterStream` 时，其他 `llm/stream` 监听器会先看到原文。升级 DSH 后若两者都不存在，插件会**拒绝加载并报错**，而不是静默放行。
- 同一内容在所有消息中复用同一标记；若某个敏感值是另一个敏感值的子串，按最长优先匹配。
- `references.json` 也包含文件路径、首尾行和 hash 等敏感元数据；不要分享或提交到版本库。引用文件变化后，旧标记可能无法还原，此时标记会保留在输出中。

## 排错

插件通过 Host 日志输出：

- `desensitize: created an empty sensitive list at <path>`：自动创建了默认清单。
- `desensitize: loaded N sensitive literals` / `desensitize: sensitive list has no entries; nothing will be masked`：清单加载结果。
- `desensitize: reload failed; keeping the previous mapping: <error>`：文件被改坏，继续用上一份映射。
- 插件加载失败时，Plugins 中该行会显示错误（例如未知 config 字段、清单/映射文件无法读写、找不到适配器边界）。

## 停用与卸载

- 在 Plugins 中停用该行或卸载 bundle 后，下一次模型请求立即不再脱敏；已发出的请求无法撤回。
- `$DSH_HOME/desensitize` 下的清单、映射与引用记录不会自动删除；重新安装后会复用已有 token。
- 需要彻底清除时，删除这些文件即可。

## 开发

源码使用 TypeScript，位于 `src/`：

| 文件 | 作用 |
| --- | --- |
| `src/core.ts` | 脱敏核心：清单解析、标记映射、请求脱敏与流式还原 |
| `src/reference.ts` | `@file:` 引用的首尾行指纹、流式 hash 与候选匹配 |
| `src/index.ts` | Host 插件入口：订阅 `llm/stream`、改写适配器边界、注册日志路由 |
| `src/client.ts` | 浏览器端配置页与详情页日志开关 |
| `src/client-globals.d.ts` | 浏览器端的 React 类型桥接 |

构建产物输出到 `dist/`（已加入 `.gitignore`）：

```sh
npm install
npm run build      # tsc -> dist/
npm run typecheck  # 只做类型检查，不写文件
npm test           # 构建并运行 node:test 单元测试
```

单元测试位于 `test/`，覆盖清单解析、`@file:` 指纹、注册碰撞升级、hash 校验、还原、`read` 工具信封、惰性 mapping 与 `apply` 顺序。

`dist/client.js` 必须是 classic script：DSH 用 `<script src>` 直接加载它，因此该文件不能出现顶层 `import` / `export`。客户端由 `tsconfig.client.json` 单独编译，并通过 `src/client-globals.d.ts` 使用官方 React 类型而保持脚本形态。

## 打包

安装 [just](https://github.com/casey/just)（macOS：`brew install just`）后，用一条命令完成目录检查、构建与打包：

```sh
just run                            # 默认输出到 ../local-dsh-desensitize
just run local-dsh-desensitize_tmp  # 自定义目录；不存在时自动创建
```

目标目录相对仓库的父目录，也接受绝对路径；目录已存在时直接复用。命令会依次执行 `npm run build` 和 `npm pack --pack-destination <目录>`，产出 `local-dsh-desensitize-<version>.tgz`。

构建完成后直接覆盖安装到 DSH profile（默认 `desktop`，安装前自动退出 Desktop，完成后自动重新打开）：

```sh
just upgrade                          # 构建、打包、安装并自动重启 Desktop
just upgrade web                      # 指定 profile；非 desktop 不会自动重启 Desktop
just upgrade desktop /tmp/dsh-pack    # 自定义打包目录
just upgrade desktop local-dsh-desensitize false   # 只安装，不退出/重启
```

`upgrade` 先执行 `just run`，再调用 `dsh plugin --profile <profile> remove @local/dsh-desensitize` 与 `add <tarball>`，所以同版本内容变化也会重新安装。参数依次是 `profile`、`folder`、`restart`（默认 `desktop`、`local-dsh-desensitize`、`true`）。默认对 `desktop` 自动退出并重新打开 Desktop；在 DSH 自带的终端/会话里运行时会拒绝自动重启（否则会终止命令本身），请改用普通终端或把 `restart` 设为 `false`。`dsh` 不在 PATH 时，会回退到 Desktop 应用自带的 CLI；也可用 `DSH_CLI=/path/to/dsh`、`DSH_APP_PATH=/path/to/DeepSeek Harness.app` 指定。命令不会修改 `package.json` 的版本号；`just upgrade web` 等非 Desktop profile 需要手动重启对应的 `dsh web` 进程。

等价的手动步骤：

```sh
mkdir -p ../local-dsh-desensitize
npm run build
npm pack --pack-destination ../local-dsh-desensitize
shasum -a 256 ../local-dsh-desensitize/*.tgz > ../local-dsh-desensitize/SHA256SUMS
```

`npm pack` 会通过 `prepack` 自动构建，所以构建会出现两次；`just run` 同样如此。若目标目录中的 tarball 正被某个 profile 的 `file:` 依赖引用，覆盖同版本文件后需要重新安装该插件或同步锁文件。

`package/files` 决定 tarball 内容（`dist/`、`cordis.patch.yml`、`locale/`、`README.md`、`INSTALL.md`、`icon.svg`）；升级版本时请同步修改 `package.json` 的 `version`，并新建对应 tag 与 Release。

