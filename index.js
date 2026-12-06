/**
 * dsh-desensitize 插件包：在每次模型调用前脱敏清单中的敏感字符串，
 * 并在模型输出中还原对应标记。
 *
 * 本文件只做接线：脱敏、映射与还原逻辑见 `src/core.js`，
 * Plugins 下的配置页见 `client.js`。
 * @module dsh-desensitize
 */
import path from 'node:path'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import {
  Desensitizer,
  createRestoreStream,
  createStreamCollector,
  createTeeStream,
  defaultFilePaths,
  defaultLogPath,
  normalizeSettings,
  patchDispatch,
} from './src/core.js'

/** Cordis 插件标识。 */
export const name = 'desensitize'

/** 适配器边界属于 `llm` 服务。 */
export const inject = ['llm']

const DEFAULTS = { ...defaultFilePaths(), logPath: defaultLogPath() }

/**
 * 从正在运行的 profile 或安装目录加载 schemastery。Config schema 让
 * Plugins 页能为两个 volatile 路径字段显示表单；即使没有它，插件仍会
 * 依据原始行配置进行脱敏。
 */
async function loadSchemastery() {
  for (const base of [process.env.DSH_PROFILE_DIR, process.env.DSH_INSTALL_DIR]) {
    if (typeof base !== 'string' || base.trim().length === 0) continue
    try {
      const require = createRequire(path.join(base, 'package.json'))
      const file = require.resolve('@deepseek-ai/schemastery')
      const loaded = await import(pathToFileURL(file).href)
      const schema = loaded.default ?? loaded
      if (typeof schema?.object === 'function') return schema
    } catch {
      // 继续尝试下一个目录；即使没有表单 schema，插件本身仍可正常脱敏。
    }
  }
  return undefined
}

const z = await loadSchemastery()

/**
 * 插件配置 schema。`sensitiveListPath` 与 `mappingPath` 是 volatile 字段，
 * 因此可以在 Plugins 页编辑并即时生效，无需重启插件；其余字段仍在
 * `cordis.patch.yml` 中配置。
 */
export const Config = z?.object({
  sensitiveListPath: z
    .string()
    .default(DEFAULTS.sensitiveListPath)
    .volatile()
    .description('Sensitive list file: one literal string per line.'),
  mappingPath: z
    .string()
    .default(DEFAULTS.mappingPath)
    .volatile()
    .description('Marker mapping file maintained by the plugin.'),
  logging: z
    .boolean()
    .default(false)
    .volatile()
    .description('Write request and response records to the log file.'),
  logPath: z
    .string()
    .default(DEFAULTS.logPath)
    .volatile()
    .description('Log file written while logging is enabled.'),
  prefix: z.string().description('Marker prefix.'),
  suffix: z.string().description('Marker suffix.'),
  defaultType: z.string().description('Marker type used when none is inferred.'),
  tokenLength: z.number().description('Random token length.'),
  tokenAlphabet: z.string().description('Characters used to generate tokens.'),
  maskReasoningText: z.boolean().description('Mask reasoning blocks.'),
  maskToolArguments: z.boolean().description('Mask tool-call arguments.'),
  restoreAssistantText: z.boolean().description('Restore markers in assistant text.'),
  restoreReasoningText: z.boolean().description('Restore markers in reasoning blocks.'),
  restoreToolArguments: z.boolean().description('Restore markers in tool-call arguments.'),
  reloadIntervalMs: z.number().description('Polling interval for both files.'),
  maxPendingChars: z.number().description('Largest unfinished marker buffered while streaming.'),
  logMaxChars: z.number().description('Largest logged text field, in characters.'),
  logMaxBytes: z.number().description('Largest one log line, in bytes.'),
})

/**
 * 挂载脱敏代理。
 * @param ctx - 持有 `llm` 服务的 Host 上下文。
 * @param config - Loader 行配置；未提供的字段使用默认值。
 */
export function apply(ctx, config) {
  const settings = normalizeSettings(config)
  const desensitizer = new Desensitizer(settings, ctx.logger)
  desensitizer.start()
  ctx.effect(() => () => desensitizer.stop(), 'desensitize: watch config files')

  // Plugins 页修改路径时，volatile 引用会被就地更新；
  // 这里直接采用新值，无需等待插件重启。
  ctx.on('loader/volatile-update', () => {
    try {
      desensitizer.rebind(normalizeSettings(config))
    } catch (error) {
      ctx.logger?.warn?.(`desensitize: configuration not applied: ${String(error)}`)
    }
  })

  // 同一次模型调用的请求与响应日志共用同一个编号。
  let nextRequestId = 0
  const requestIds = new WeakMap()
  const requestIdFor = (options) => {
    if (options === null || typeof options !== 'object') return ++nextRequestId
    let id = requestIds.get(options)
    if (id === undefined) {
      id = ++nextRequestId
      requestIds.set(options, id)
    }
    return id
  }

  // 打补丁到最终的适配器边界。`adapterStream` 在 `llm/stream` waterfall
  // 之后运行，因此其他监听器仍看到未改动的循环请求，而提供方只收到脱敏内容。
  ctx.effect(
    () => patchDispatch(ctx.llm, (options) => desensitizer.maskRequest(options)),
    'desensitize: mask model requests',
  )

  // 在循环提交之前，还原模型输出中的标记；开启日志时同时记录原始输出与还原结果。
  ctx.on('llm/stream', (options, next) => {
    const source = next()
    const current = desensitizer.settings
    const id = requestIdFor(options)
    // 请求日志在 waterfall 这里记录：拿到的是循环构建的原始请求，
    // 不受适配器边界上可能残留的旧补丁影响。AFTER 用同一份脱敏结果。
    if (current.logging) {
      desensitizer.logRequest(options, desensitizer.maskRequest(options), id)
    }
    const restore =
      desensitizer.enabled &&
      desensitizer.byToken.size > 0 &&
      (current.restoreAssistantText || current.restoreReasoningText || current.restoreToolArguments)
    if (!restore && !current.logging) return source
    let stream = source
    const raw = current.logging ? createStreamCollector() : undefined
    const output = current.logging ? createStreamCollector() : undefined
    if (raw !== undefined) stream = createTeeStream(stream, (chunk) => raw.push(chunk))
    if (restore) stream = createRestoreStream(stream, desensitizer, current)
    if (output !== undefined) {
      stream = createTeeStream(stream, (chunk) => output.push(chunk), () =>
        desensitizer.logResponse(
          {
            id,
            sessionId: options?.sessionId,
            purpose: options?.purpose,
            provider: options?.provider,
            model: options?.model,
          },
          raw.snapshot(),
          output.snapshot(),
        ),
      )
    }
    return stream
  })

  // 详情页快捷开关使用的轻量路由：读取/切换 logging，直接通过配置编辑器落盘，
  // 不经过 Settings 客户端/远程通道。Web 服务器在路由匹配前已做认证。
  ctx.inject(['webServer', 'configEditor'], (webCtx) => {
    webCtx.effect(
      () =>
        webCtx.webServer.register({
          kind: 'exact',
          path: '/desensitize/logging',
          handler: (request, response) => {
            const send = (status, payload) => {
              response.statusCode = status
              response.setHeader('content-type', 'application/json; charset=utf-8')
              response.setHeader('cache-control', 'no-store')
              response.end(JSON.stringify(payload))
            }
            // 命名路由不经过浏览器认证栅栏；这里复用 connection 服务的
            // Host/Origin 校验与已认证 Peer 检查，未认证请求一律拒绝。
            const connection = ctx.get('connection')
            if (connection === undefined || typeof connection.requestRejection !== 'function') {
              send(503, { ok: false, error: 'connection service unavailable' })
              return
            }
            let rejection
            try {
              const headers = new Headers()
              for (const [key, value] of Object.entries(request.headers)) {
                if (value === undefined) continue
                headers.set(key, Array.isArray(value) ? value.join(', ') : value)
              }
              const authority = request.headers.host ?? 'localhost'
              rejection = connection.requestRejection(
                new Request(`http://${authority}${request.url ?? '/'}`, { method: request.method, headers }),
              )
            } catch {
              rejection = 403
            }
            if (rejection !== undefined) {
              send(rejection, { ok: false, error: 'unauthorized' })
              return
            }
            if (request.method === 'GET' || request.method === 'HEAD') {
              send(200, { enabled: desensitizer.settings.logging === true })
              return
            }
            if (request.method !== 'POST') {
              send(405, { ok: false, error: 'method not allowed' })
              return
            }
            void (async () => {
              try {
                let body = ''
                for await (const chunk of request) {
                  body += chunk
                  if (body.length > 4096) throw new Error('request body too large')
                }
                const parsed = body.length === 0 ? {} : JSON.parse(body)
                const enabled = parsed?.enabled === true
                const entry = ctx.fiber?.entry
                if (entry === undefined) throw new Error('plugin entry unavailable')
                await webCtx.configEditor.edit(entry, (current) => ({
                  ...(current ?? {}),
                  logging: enabled,
                }))
                send(200, { ok: true, enabled })
              } catch (error) {
                send(500, { ok: false, error: String(error) })
              }
            })()
          },
        }),
      'desensitize: logging route',
    )
  })

  ctx.logger?.info(
    `desensitize: ready; ${desensitizer.entryCount} sensitive ${desensitizer.entryCount === 1 ? 'literal' : 'literals'}; list ${settings.sensitiveListPath}; mapping ${settings.mappingPath}; logging ${settings.logging ? `on (${settings.logPath})` : 'off'}`,
  )
}
