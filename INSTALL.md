# 脱敏代理（dsh-desensitize）安装说明

`local-dsh-desensitize-1.3.11.tgz` 是可直接分发的 DSH 插件 bundle。从 1.3.5 起项目使用 TypeScript 编写，tarball 内是编译后的 `dist/`，其他客户端不需要源码目录，也不需要访问 npm registry。

## 校验

```sh
shasum -a 256 -c SHA256SUMS
```

Windows 可使用 `certutil -hashfile local-dsh-desensitize-1.3.11.tgz SHA256` 后与 `SHA256SUMS` 对照。

## 环境要求

- DSH `0.2.2-rc.5` 上验证通过；插件挂在 `streamWithRegistration`（备选 `adapterStream`）边界上，在 `llm/stream` waterfall 之前完成脱敏；DSH 升级后若两个接口都不存在，插件会拒绝加载并报错，而不是静默放行。
- Node.js ≥ 24.9.0（DSH 自身要求）。
- 使用 Web 界面：本包向 `@deepseek-ai/dsh-client-ui-plugin-manager` 与 `@deepseek-ai/dsh-client-ui-settings` 注册配置页。

## 方式一：图形界面

1. 打开 DSH Web，进入 **Plugins**。
2. 点 **Add plugin**，填入 tarball 的绝对路径，例如：
   `/home/me/plugins/local-dsh-desensitize-1.3.11.tgz`
3. 安装完成后列表里出现「脱敏代理」，点开该 bundle 的 **desensitize** 行 → **Configure**，确认两个文件路径。
4. 如果安装前已存在旧版本，请先按下文「升级」移除旧包。

## 方式二：命令行

```sh
dsh plugin --profile desktop add /home/me/plugins/local-dsh-desensitize-1.3.11.tgz
```

`desktop` 是 Desktop 的 profile 名；Web 版通常用 `web`。`dsh plugin` 除了把包装进 profile，还会把该 bundle 写进 profile 的 `dsh.profile.bundles`。确认组合结果：

```sh
dsh --profile desktop --dump-config | grep -A3 '^# == @local/dsh-desensitize'
# - id: desensitize
#   name: '@local/dsh-desensitize'
#   config: {}
```

DSH 正在运行时，新安装的 bundle 通常会在后续请求中加载；**替换或升级已加载的包需要重启 DSH**。

## 升级（从 1.3.10 或更早版本）

1.3.11 沿用 `dist/` 包布局；请先移除旧包，再安装新包：

- 图形界面：**Plugins** → 找到「脱敏代理」→ 移除；再用 **Add plugin** 安装 `local-dsh-desensitize-1.3.11.tgz`。
- 命令行：

  ```sh
  dsh plugin --profile desktop remove @local/dsh-desensitize
  dsh plugin --profile desktop add /home/me/plugins/local-dsh-desensitize-1.3.11.tgz
  ```

2. 重启 DSH（替换已加载的模块需要重启）。

3. 打开 **Plugins**，确认「脱敏代理」一行存在并已启用；原有 `$DSH_HOME/desensitize/` 下的清单与映射会被复用，同一内容仍然是同一个标记。

## 首次使用

- 第一次加载时，插件会自动创建 `$DSH_HOME/desensitize/sensitive.txt`（只含注释的空模板）。把必须替换的字符串一行一个写进去，约 1 秒后生效。
- 映射文件 `$DSH_HOME/desensitize/mapping.json` 在第一次命中敏感字符串时创建，权限 `0600`；它含明文真实内容，不要分享或提交到版本库。
- 使用 `@file:<路径>` 引用多行/超大敏感文件时，插件会在同目录生成 `references.json`，只保存首尾行指纹与 hash（不保存文件全文），同样为 `0600`。
- 两个路径都可在 **Plugins → 脱敏代理 → desensitize → Configure** 中修改；日志开关与日志路径也在同一页。
- 开启日志后，每次模型调用写四行 JSONL：`BEFORE_REQUEST`、`AFTER_REQUEST`、`BEFORE_RESPONSE`、`AFTER_RESPONSE`。完整配置项、日志格式与限制见包内 `README.md`。

## 包内文件

```text
package/package.json            bundle 清单（exports 指向 dist/，dsh.bundle.patch 指向 cordis.patch.yml）
package/cordis.patch.yml        Host 插件行：id desensitize
package/dist/index.js           Host 入口：请求脱敏、响应还原、日志路由
package/dist/core.js            脱敏核心逻辑
package/dist/reference.js       @file 引用指纹与 hash 匹配
package/dist/client.js          Web 端配置页（classic script，由 DSH 直接加载）
package/dist/core.d.ts          类型声明
package/dist/index.d.ts         类型声明
package/dist/*.map              源码映射
package/locale/zh.json          中文标题与描述
package/locale/en.json          英文标题与描述
package/icon.svg                插件图标
package/README.md               完整使用说明
package/INSTALL.md              本安装说明
package/LICENSE                 MIT 许可证
```

tarball 不含 `src/`；TypeScript 源码与构建命令见仓库的 `README.md`。

## 注意

- tarball 只含插件代码，**不含任何敏感清单、映射或日志数据**；每个客户端各自维护 `$DSH_HOME/desensitize/` 下的文件。
- 包名为 `@local/dsh-desensitize` 且 `private: true`，只用于本地/离线分发，不能 `npm publish`。
- 映射文件与日志含真实内容；分享日志前请先脱敏。

## 排错

- **Plugins 中该行报错**：常见原因是未知 config 字段、清单/映射文件无法读写，或当前 DSH 版本没有适配器边界。请按错误信息修复后重载该行。
- **Configure 页显示“当前 profile 无法读取该插件的配置”**：确认安装的是完整 tarball（包含 `dist/` 与 `package.json`），并重启 DSH。
- **没有脱敏效果**：确认清单非空（Host 日志会输出 `desensitize: loaded N sensitive literals` 或 `sensitive list has no entries`），并确认该插件行已启用。
- **升级后仍是旧行为**：旧模块可能仍在内存中，重启 DSH 即可。

## 卸载

- 图形界面：**Plugins** 中移除该 bundle。
- 命令行：

  ```sh
  dsh plugin --profile desktop remove @local/dsh-desensitize
  ```

卸载不会删除 `$DSH_HOME/desensitize/` 下的清单与映射文件；重新安装后会复用已有标记。需要彻底清除时，删除该目录即可。
