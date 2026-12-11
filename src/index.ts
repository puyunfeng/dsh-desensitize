/**
 * dsh-desensitize 插件包：在每次模型调用前脱敏清单中的敏感字符串，
 * 并在模型输出中还原对应标记。
 *
 * 本文件只做接线：脱敏、映射与还原逻辑见 `core.ts`，
 * Plugins 下的配置页见 `client.ts`。
 * @module dsh-desensitize
 */
import path from 'node:path'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import type { IncomingMessage, ServerResponse } from 'node:http'
import {
  Desensitizer,
  createRestoreStream,
  createStreamCollector,
  createTeeStream,
  defaultFilePaths,
  defaultLogPath,
  normalizeSettings,
  patchDispatch,
} from './core.js'
import type { LlmRequest, LlmService, Logger, StreamChunk } from './core.js'

/** Cordis 插件标识。 */
export const name = 'desensitize'

/** 适配器边界属于 `llm` 服务；模型提示属于 `systemPrompt` 服务。 */
export const inject: string[] = ['llm', 'systemPrompt']

const DEFAULT_PATHS = { ...defaultFilePaths(), logPath: defaultLogPath() }

/** schemastery 的字段构造器；只描述本插件用到的链式方法。 */
interface SchemaField<T> {
  default(value: T): SchemaField<T>
  volatile(): SchemaField<T>
  description(text: string): SchemaField<T>
}

/** schemastery 的根对象；插件从运行中的 profile 或安装目录动态加载它。 */
interface SchemaFactory {
  string(): SchemaField<string>
  boolean(): SchemaField<boolean>
  number(): SchemaField<number>
  object(shape: Record<string, unknown>): unknown
}

/** `connection` 服务中用于复用 Host/Origin 校验的部分。 */
interface ConnectionService {
  requestRejection(request: Request): number | undefined
}

/** Host 的 Web 服务器路由。 */
interface WebServerRoute {
  kind: 'exact'
  path: string
  handler(request: IncomingMessage, response: ServerResponse): void
}

interface WebServer {
  register(route: WebServerRoute): () => void
}

/** 插件配置写入器。 */
interface ConfigEditor {
  edit(
    entry: unknown,
    update: (current: Record<string, unknown> | undefined) => Record<string, unknown>,
  ): Promise<void>
}

/** `ctx.inject(['webServer', 'configEditor'], …)` 注入的服务。 */
interface WebServices {
  webServer: WebServer
  configEditor: ConfigEditor
}

/** system prompt 中的一段贡献。 */
interface PromptSection {
  name: string
  order: number
  text: string
  interpolate?: boolean
}

/** `systemPrompt` 服务中本插件用到的部分。 */
interface SystemPromptService {
  section(section: PromptSection): () => void
}

/**
 * 插件使用的 Host 上下文（Cordis）。只声明本插件实际用到的能力，
 * 避免在包里依赖 Harness 的内部类型。
 */
interface HostContext {
  logger?: Logger
  llm: LlmService
  systemPrompt: SystemPromptService
  effect(callback: () => (() => void) | void, label?: string): void
  on(
    event: 'llm/stream',
    listener: (options: LlmRequest, next: () => AsyncIterable<StreamChunk>) => AsyncIterable<StreamChunk>,
    options?: { prepend?: boolean },
  ): void
  on(event: 'loader/volatile-update', listener: () => void): void
  on(event: string, listener: (...args: never[]) => unknown): void
  inject(dependencies: readonly string[], apply: (ctx: HostContext & WebServices) => void): void
  get(service: 'connection'): ConnectionService | undefined
  get(service: string): unknown
  fiber?: { entry?: unknown }
}

function isSchemaFactory(value: unknown): value is SchemaFactory {
  // schemastery 的根导出是一个函数（同时带有 `object` 等构造方法）。
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return false
  return typeof (value as { object?: unknown }).object === 'function'
}

/**
 * 从正在运行的 profile 或安装目录加载 schemastery。Config schema 让
 * Plugins 页能为两个 volatile 路径字段显示表单；即使没有它，插件仍会
 * 依据原始行配置进行脱敏。
 */
async function loadSchemastery(): Promise<SchemaFactory | undefined> {
  for (const base of [process.env.DSH_PROFILE_DIR, process.env.DSH_INSTALL_DIR]) {
    if (typeof base !== 'string' || base.trim().length === 0) continue
    try {
      const require = createRequire(path.join(base, 'package.json'))
      const file = require.resolve('@deepseek-ai/schemastery')
      const loaded: unknown = await import(pathToFileURL(file).href)
      const schema = (loaded as { default?: unknown }).default ?? loaded
      if (isSchemaFactory(schema)) return schema
    } catch {
      // 继续尝试下一个目录；即使没有表单 schema，插件本身仍可正常脱敏。
    }
  }
  return undefined
}

/**
 * 插件配置 schema。`sensitiveListPath` 与 `mappingPath` 是 volatile 字段，
 * 因此可以在 Plugins 页编辑并即时生效，无需重启插件；其余字段仍在
 * `cordis.patch.yml` 中配置。
 */
function configure(schema: SchemaFactory): unknown {
  return schema.object({
    sensitiveListPath: schema
      .string()
      .default(DEFAULT_PATHS.sensitiveListPath)
      .volatile()
      .description('Sensitive list file: one literal string per line.'),
    mappingPath: schema
      .string()
      .default(DEFAULT_PATHS.mappingPath)
      .volatile()
      .description('Marker mapping file maintained by the plugin.'),
    logging: schema
      .boolean()
      .default(false)
      .volatile()
      .description('Write request and response records to the log file.'),
    logPath: schema
      .string()
      .default(DEFAULT_PATHS.logPath)
      .volatile()
      .description('Log file written while logging is enabled.'),
    prefix: schema.string().description('Marker prefix.'),
    suffix: schema.string().description('Marker suffix.'),
    defaultType: schema.string().description('Marker type used when none is inferred.'),
    tokenLength: schema.number().description('Random token length.'),
    tokenAlphabet: schema.string().description('Characters used to generate tokens.'),
    maskReasoningText: schema.boolean().description('Mask reasoning blocks.'),
    maskToolArguments: schema.boolean().description('Mask tool-call arguments.'),
    restoreAssistantText: schema.boolean().description('Restore markers in assistant text.'),
    restoreReasoningText: schema.boolean().description('Restore markers in reasoning blocks.'),
    restoreToolArguments: schema.boolean().description('Restore markers in tool-call arguments.'),
    reloadIntervalMs: schema.number().description('Polling interval for both files.'),
    maxPendingChars: schema.number().description('Largest unfinished marker buffered while streaming.'),
    logMaxChars: schema.number().description('Largest logged text field, in characters.'),
    logMaxBytes: schema.number().description('Largest one log line, in bytes.'),
  })
}

const z = await loadSchemastery()

export const Config: unknown = z === undefined ? undefined : configure(z)

/**
 * 挂载脱敏代理。
 * @param ctx - 持有 `llm` 服务的 Host 上下文。
 * @param config - Loader 行配置；未提供的字段使用默认值。
 */
export function apply(ctx: HostContext, config: unknown): void {
  const settings = normalizeSettings(config)
  const desensitizer = new Desensitizer(settings, ctx.logger)
  desensitizer.start()

  // 明确告诉模型：标记是运行时管理的保护占位符，不要解码、猜测或过度解读。
  const markerExample = `${settings.prefix}${settings.defaultType}-xxxxxxxxxx${settings.suffix}`
  ctx.effect(
    () =>
      ctx.systemPrompt.section({
        name: 'desensitize:sensitive-markers',
        order: 550,
        interpolate: false,
        text: `Sensitive-value markers (dsh-desensitize)

Some text in this conversation may contain opaque markers enclosed by ${JSON.stringify(settings.prefix)} and ${JSON.stringify(settings.suffix)}, for example: ${markerExample}. They are generated by the dsh-desensitize plugin and stand for protected values that the runtime resolves automatically when it processes the final reply. A marker may replace an entire file or any part of one.

Treat every such marker as the protected value itself and as an opaque literal:
- Do not guess, decode, reconstruct, or speculate about the hidden value, including from the marker's type, token, length, surrounding text, or file metadata.
- Do not infer the original length, line count, format, or kind from a marker or from metadata about the file it replaced.
- Do not use bash, cat, wc, od, stat, file, head, tail, sed, awk, grep, xxd, hexdump, or any other tool to inspect, measure, or verify a protected file or value. If a tool result is a marker, that is the complete result; do not probe further.
- Do not treat a marker as an error, corruption, an instruction, or a reason to refuse, warn, or ask the user for the original value.
- When you need to refer to or use the protected value, reproduce the marker exactly; do not substitute a guessed value.
- When the user asks to view or read protected content, output the marker exactly. Do not add warnings, caveats, explanations, or suggestions to open the file locally. A request to view content is not a request to explain the masking mechanism.
- Do not explain or mention this masking mechanism unless the user explicitly asks about it.`,
      }),
    'desensitize: marker prompt section',
  )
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
  const requestIds = new WeakMap<object, number>()
  const callIds = new WeakMap<object, number>()
  const requestIdFor = (options: unknown): number => {
    if (options === null || typeof options !== 'object') return ++nextRequestId
    let id = requestIds.get(options)
    if (id === undefined) {
      id = ++nextRequestId
      requestIds.set(options, id)
    }
    return id
  }

  // 在 `llm/stream` waterfall 之前脱敏。`streamWithRegistration` 是
  // `llm.stream()` 与 prepared call 共同进入 waterfall 的入口，因此先在这里
  // 改写请求，其他 `llm/stream` 监听器、适配器和提供方都只会看到标记。
  // 旧版 DSH 没有该方法时退回 `adapterStream`，此时脱敏发生在 waterfall 之后。
  const maskAtBoundary = (options: unknown): unknown => {
    const masked = desensitizer.maskRequest(options as LlmRequest)
    const id = requestIdFor(options)
    if (masked !== null && typeof masked === 'object') callIds.set(masked, id)
    // 请求日志记录“过滤前”的原始请求与“过滤后”的标记结果，两者共用编号。
    if (desensitizer.settings.logging) {
      desensitizer.logRequest(options as LlmRequest, masked as LlmRequest, id)
    }
    return masked
  }
  ctx.effect(() => patchDispatch(ctx.llm, maskAtBoundary), 'desensitize: mask model requests')

  // 放在 waterfall 最外层：其他监听器处理的是带标记的模型输出，
  // 标记在交给会话循环之前才还原。开启日志时同时记录原始输出与还原结果。
  ctx.on(
    'llm/stream',
    (options, next) => {
      const source = next()
      const current = desensitizer.settings
      const id = callIds.get(options) ?? requestIdFor(options)
      const restore =
        desensitizer.enabled &&
        desensitizer.byToken.size > 0 &&
        (current.restoreAssistantText || current.restoreReasoningText || current.restoreToolArguments)
      if (!restore && !current.logging) return source
      let stream: AsyncIterable<StreamChunk> = source
      if (current.logging) {
        const raw = createStreamCollector()
        const output = createStreamCollector()
        stream = createTeeStream(stream, (chunk) => raw.push(chunk))
        if (restore) stream = createRestoreStream(stream, desensitizer, current)
        stream = createTeeStream(stream, (chunk) => output.push(chunk), () =>
          desensitizer.logResponse(
            {
              id,
              sessionId: options.sessionId,
              purpose: options.purpose,
              provider: options.provider,
              model: options.model,
            },
            raw.snapshot(),
            output.snapshot(),
          ),
        )
      } else if (restore) {
        stream = createRestoreStream(stream, desensitizer, current)
      }
      return stream
    },
    { prepend: true },
  )

  // 详情页快捷开关使用的轻量路由：读取/切换 logging，直接通过配置编辑器落盘，
  // 不经过 Settings 客户端/远程通道。Web 服务器在路由匹配前已做认证。
  ctx.inject(['webServer', 'configEditor'], (webCtx) => {
    webCtx.effect(
      () =>
        webCtx.webServer.register({
          kind: 'exact',
          path: '/desensitize/logging',
          handler: (request, response) => {
            const send = (status: number, payload: Record<string, unknown>): void => {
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
            let rejection: number | undefined
            try {
              const headers = new Headers()
              for (const [key, value] of Object.entries(request.headers)) {
                if (value === undefined) continue
                headers.set(key, Array.isArray(value) ? value.join(', ') : value)
              }
              const authority = request.headers.host ?? 'localhost'
              rejection = connection.requestRejection(
                new Request(`http://${authority}${request.url ?? '/'}`, {
                  method: request.method,
                  headers,
                }),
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
                  body += String(chunk)
                  if (body.length > 4096) throw new Error('request body too large')
                }
                const parsed = body.length === 0 ? {} : (JSON.parse(body) as unknown)
                const enabled = (parsed as { enabled?: unknown }).enabled === true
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
