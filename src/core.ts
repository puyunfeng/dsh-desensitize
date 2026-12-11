/**
 * 脱敏核心：敏感字符串清单、稳定的标记映射、请求脱敏器与流式还原器。
 *
 * 模型永远看不到清单中的敏感字符串。发往模型的请求在适配器边界被改写为
 * `前缀 + 类型 + "-" + token + 后缀`；每个 token 都持久化到映射文件，因此
 * 同一内容无论在后续轮次还是重启后都得到同一个标记。模型输出会被扫描，
 * 标记在进入会话日志之前还原为真实内容。
 *
 * 除读写两个配置文件外，本模块是纯函数逻辑。
 * @module dsh-desensitize/core
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomInt } from 'node:crypto'
import {
  MAX_PREFIX_LINES,
  MAX_REFERENCE_CANDIDATES,
  findReferenceMatches,
  readFileRange,
  referenceRange,
  referenceSignature,
  scanReferenceFile,
} from './reference.js'
import type { ReferenceRule } from './reference.js'

const MAPPING_VERSION = 1
const DEFAULT_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz'
/** V8 单个正则字面量约 32K 上限；按此大小分块留足余量。 */
const LITERAL_CHUNK_SIZE = 8192

/** 新建敏感清单时写入的注释模板。 */
const SENSITIVE_TEMPLATE = `# dsh-desensitize 敏感清单
# 每行一个必须脱敏的字符串；每次模型调用前，所有出现处都会被替换。
# 以 "#" 开头的行是注释。
# 可在字符串前用 "类型<TAB>" 指定标记类型，例如：
#   密码<TAB>correct horse battery staple
# 未指定类型时会自动推断（密码/地址/邮箱/电话/身份证/银行卡/路径/敏感）。
`

/** 规范化后的插件设置。 */
export interface Settings {
  prefix: string
  suffix: string
  defaultType: string
  tokenLength: number
  tokenAlphabet: string
  sensitiveListPath: string
  mappingPath: string
  logPath: string
  logging: boolean
  logMaxChars: number
  logMaxBytes: number
  maskReasoningText: boolean
  maskToolArguments: boolean
  restoreAssistantText: boolean
  restoreReasoningText: boolean
  restoreToolArguments: boolean
  reloadIntervalMs: number
  maxPendingChars: number
}

/** 日志器接口；DSH 的 `ctx.logger` 满足该结构。 */
export interface Logger {
  info(message: string): void
  warn(message: string): void
  error(message: string): void
}

/** 默认配置值；均可在 cordis.patch.yml 中覆盖。 */
export const DEFAULTS: Readonly<Settings> = Object.freeze({
  prefix: '#脱敏#',
  suffix: '-#脱敏#',
  defaultType: '敏感',
  tokenLength: 10,
  tokenAlphabet: DEFAULT_ALPHABET,
  sensitiveListPath: '',
  mappingPath: '',
  maskReasoningText: true,
  maskToolArguments: true,
  restoreAssistantText: true,
  restoreReasoningText: false,
  restoreToolArguments: false,
  reloadIntervalMs: 1000,
  maxPendingChars: 4096,
  logging: false,
  logPath: '',
  logMaxChars: 100000,
  logMaxBytes: 1000000,
})

/** 未显式指定类型时，用于推断标记类型的正则规则。 */
const TYPE_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^[a-z][a-z0-9+.-]*:\/\//i, '地址'],
  [/^[^\s@]+@[^\s@]+\.[^\s@]+$/, '邮箱'],
  [/^\d{1,3}(?:\.\d{1,3}){3}$/, '地址'],
  [/^(?:[A-Za-z]:[\\/]|\/|~\/)/, '路径'],
  [/[省市区县路街道巷号楼栋室弄镇村]/, '地址'],
  [/^1[3-9]\d{9}$/, '电话'],
  [/^\d{17}[\dXx]$/, '身份证'],
  [/^\d{16,19}$/, '银行卡'],
]

/** 本插件认识的配置键；其他键说明配置写错了。 */
const CONFIG_KEYS: ReadonlySet<string> = new Set([
  'prefix',
  'suffix',
  'defaultType',
  'tokenLength',
  'tokenAlphabet',
  'sensitiveListPath',
  'mappingPath',
  'maskReasoningText',
  'maskToolArguments',
  'restoreAssistantText',
  'restoreReasoningText',
  'restoreToolArguments',
  'reloadIntervalMs',
  'maxPendingChars',
  'logging',
  'logPath',
  'logMaxChars',
  'logMaxBytes',
])

/** 清单中的一条敏感字符串。 */
export interface SensitiveEntry {
  type: string
  value: string
  /** `@file:` 引用；此时 value 为空，文件在 reload 时解析。 */
  file?: string
}

/** 映射文件中的一条稳定标记。 */
export interface MappingEntry {
  type: string
  token: string
  value: string
  marker: string
}

/** 映射文件的磁盘结构。 */
export interface MappingFile {
  version: number
  entries: MappingEntry[]
}

/** 映射表中由 `@file:` 引用产生的 token 条目。 */
export interface ReferenceTokenEntry {
  type: string
  token: string
  marker: string
  reference: ReferenceRule
}

/** 校验 sidecar 中的一条引用记录；插件私有格式，坏记录直接跳过。 */
function parseReferenceRule(raw: unknown): ReferenceRule | undefined {
  if (raw === null || typeof raw !== 'object') return undefined
  const record = raw as Record<string, unknown>
  if (!Array.isArray(record.paths) || record.paths.length === 0) return undefined
  const paths = record.paths.filter((value): value is string => typeof value === 'string' && value.length > 0)
  if (paths.length !== record.paths.length) return undefined
  if (typeof record.type !== 'string' || record.type.length === 0) return undefined
  const token = record.token === undefined || record.token === null
    ? null
    : typeof record.token === 'string' && record.token.length > 0 ? record.token : undefined
  if (token === undefined) return undefined
  if (typeof record.separator !== 'string' || record.separator.length === 0) return undefined
  if (!Array.isArray(record.prefix) || record.prefix.length === 0) return undefined
  const prefix = record.prefix.filter((value): value is string => typeof value === 'string')
  if (prefix.length !== record.prefix.length) return undefined
  if (!Number.isSafeInteger(record.prefixCount) || (record.prefixCount as number) < 1) return undefined
  const prefixCount = Math.min(record.prefixCount as number, prefix.length)
  if (!Array.isArray(record.suffix) || record.suffix.length === 0) return undefined
  const suffix = record.suffix.filter((value): value is string => typeof value === 'string')
  if (suffix.length !== record.suffix.length) return undefined
  for (const field of ['fileHash', 'rangeHash'] as const) {
    if (typeof record[field] !== 'string' || (record[field] as string).length === 0) return undefined
  }
  for (const field of ['startOffset', 'endOffset', 'chars', 'bytes'] as const) {
    if (!Number.isSafeInteger(record[field]) || (record[field] as number) < 0) return undefined
  }
  if ((record.endOffset as number) <= (record.startOffset as number)) return undefined
  const pathMeta: Record<string, { size: number; mtimeMs: number }> = {}
  if (record.pathMeta !== undefined && record.pathMeta !== null) {
    if (typeof record.pathMeta !== 'object') return undefined
    for (const [key, value] of Object.entries(record.pathMeta as Record<string, unknown>)) {
      if (value === null || typeof value !== 'object') return undefined
      const meta = value as { size?: unknown; mtimeMs?: unknown }
      if (!Number.isSafeInteger(meta.size) || typeof meta.mtimeMs !== 'number' || !Number.isFinite(meta.mtimeMs)) {
        return undefined
      }
      pathMeta[key] = { size: meta.size as number, mtimeMs: meta.mtimeMs }
    }
  }
  return {
    paths,
    type: record.type,
    token,
    separator: record.separator,
    prefix,
    prefixCount,
    suffix,
    fileHash: record.fileHash as string,
    rangeHash: record.rangeHash as string,
    startOffset: record.startOffset as number,
    endOffset: record.endOffset as number,
    chars: record.chars as number,
    bytes: record.bytes as number,
    pathMeta,
    ...(record.mixedLineEndings === true ? { mixedLineEndings: true } : {}),
  }
}

/** 模型消息中的一个内容块；只关心与脱敏有关的字段。 */
export interface ContentBlock {
  type: string
  text?: string
  id?: string
  name?: string
  arguments?: string
  [key: string]: unknown
}

/** 一条模型消息。 */
export interface LlmMessage {
  role?: string
  content?: readonly ContentBlock[]
  [key: string]: unknown
}

/** 一次模型请求中本插件会读取的字段。 */
export interface LlmRequest {
  messages?: readonly LlmMessage[]
  system?: string
  sessionId?: string
  purpose?: string
  provider?: string
  model?: string
  [key: string]: unknown
}

/** 模型流分片；本插件只识别其中一部分 `type`。 */
export interface StreamChunk {
  type: string
  index?: number
  text?: string
  id?: string
  name?: string
  argumentsDelta?: string
  block?: ContentBlock
  usage?: unknown
  reason?: unknown
  [key: string]: unknown
}

/** 收集器累计出的一次工具调用。 */
export interface ToolCallSnapshot {
  id: string
  name: string
  arguments: string
}

/** 收集器累计出的一次响应。 */
export interface StreamSnapshot {
  text: string
  reasoning: string
  toolCalls: ToolCallSnapshot[]
  finish?: unknown
  usage?: unknown
}

/** 从模型流累计可读输出的收集器。 */
export interface StreamCollector {
  push(chunk: StreamChunk): void
  snapshot(): StreamSnapshot
}

/** 响应日志中的调用元数据。 */
export interface ResponseMeta {
  id?: number
  sessionId?: string
  purpose?: string
  provider?: string
  model?: string
}

/** 流式还原时跨分片保留的未完成标记。 */
interface PendingText {
  text: string
  kind: 'text' | 'reasoning'
  index: number
}

interface PendingToolCall {
  text: string
  kind: 'tool'
  index: number
  chunk: StreamChunk
}

type PendingEntry = PendingText | PendingToolCall

/** 从 harness 主目录或用户主目录解析默认数据目录。 */
export function defaultDataDir(env: NodeJS.ProcessEnv = process.env): string {
  const home = typeof env.DSH_HOME === 'string' ? env.DSH_HOME.trim() : ''
  return path.join(home.length > 0 ? home : path.join(os.homedir(), '.dsh'), 'desensitize')
}

/** 解析两个默认文件路径；用作 schema 默认值和兜底值。 */
export function defaultFilePaths(env: NodeJS.ProcessEnv = process.env): {
  sensitiveListPath: string
  mappingPath: string
} {
  const dir = defaultDataDir(env)
  return {
    sensitiveListPath: path.join(dir, 'sensitive.txt'),
    mappingPath: path.join(dir, 'mapping.json'),
  }
}

/** 解析默认日志文件路径。 */
export function defaultLogPath(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(defaultDataDir(env), 'desensitize.log')
}

/** 展开开头的 `~`，并把配置路径解析为绝对路径。 */
export function resolveConfiguredPath(value: unknown, baseDir: string): string {
  const raw = typeof value === 'string' ? value.trim() : ''
  if (raw.length === 0) return ''
  const expanded =
    raw === '~' ? os.homedir() : raw.startsWith('~/') ? path.join(os.homedir(), raw.slice(2)) : raw
  return path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(baseDir, expanded)
}

/** 把 Loader 的实时配置引用替换为当前普通值。 */
export function plainConfig(raw: unknown): Record<string, unknown> {
  const source: unknown = raw === undefined || raw === null ? {} : raw
  const plain: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(source as object)) {
    plain[key] =
      value !== null && typeof value === 'object' && typeof (value as { get?: unknown }).get === 'function'
        ? (value as { get: () => unknown }).get()
        : value
  }
  return plain
}

function readString(value: unknown, field: string, fallback: string): string {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'string') throw new Error(`desensitize: config "${field}" must be a string`)
  return value
}

function readBoolean(value: unknown, field: string, fallback: boolean): boolean {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'boolean') throw new Error(`desensitize: config "${field}" must be a boolean`)
  return value
}

function readPositiveInteger(value: unknown, field: string, fallback: number, max: number): number {
  if (value === undefined || value === null) return fallback
  if (!Number.isSafeInteger(value) || (value as number) < 1 || (value as number) > max) {
    throw new Error(`desensitize: config "${field}" must be an integer between 1 and ${max}`)
  }
  return value as number
}

/**
 * 校验插件配置行，并把两个文件路径解析为绝对路径。
 * 值可能是普通值，也可能是 Loader 传入的 volatile 实时引用。
 * @param raw - Loader 行的 `config` 对象。
 * @returns 规范化后的设置。
 */
export function normalizeSettings(raw: unknown): Settings {
  const source = plainConfig(raw)
  const unknown = Object.keys(source).filter((key) => !CONFIG_KEYS.has(key))
  if (unknown.length > 0) {
    throw new Error(
      `desensitize: unknown config ${unknown.length === 1 ? 'key' : 'keys'} ${unknown.map((key) => `"${key}"`).join(', ')}; allowed keys are ${[...CONFIG_KEYS].join(', ')}`,
    )
  }
  const defaults = defaultFilePaths()
  const prefix = readString(source.prefix, 'prefix', DEFAULTS.prefix)
  const suffix = readString(source.suffix, 'suffix', DEFAULTS.suffix)
  if (prefix.length === 0) throw new Error('desensitize: config "prefix" must not be empty')
  if (suffix.length === 0) throw new Error('desensitize: config "suffix" must not be empty')
  if (prefix === suffix) throw new Error('desensitize: config "prefix" and "suffix" must differ')
  const defaultType = readString(source.defaultType, 'defaultType', DEFAULTS.defaultType).trim()
  if (defaultType.length === 0) throw new Error('desensitize: config "defaultType" must not be empty')
  const tokenAlphabet = readString(source.tokenAlphabet, 'tokenAlphabet', DEFAULTS.tokenAlphabet)
  if (tokenAlphabet.length < 2) {
    throw new Error('desensitize: config "tokenAlphabet" needs at least two characters')
  }
  if (/[-\s]/.test(tokenAlphabet)) {
    throw new Error('desensitize: config "tokenAlphabet" must not contain "-" or whitespace')
  }
  const sensitiveListPath =
    resolveConfiguredPath(readString(source.sensitiveListPath, 'sensitiveListPath', ''), defaultDataDir()) ||
    defaults.sensitiveListPath
  const mappingPath =
    resolveConfiguredPath(readString(source.mappingPath, 'mappingPath', ''), defaultDataDir()) ||
    defaults.mappingPath
  return {
    prefix,
    suffix,
    defaultType,
    tokenLength: readPositiveInteger(source.tokenLength, 'tokenLength', DEFAULTS.tokenLength, 1024),
    tokenAlphabet,
    sensitiveListPath,
    mappingPath,
    logPath:
      resolveConfiguredPath(readString(source.logPath, 'logPath', ''), defaultDataDir()) || defaultLogPath(),
    logging: readBoolean(source.logging, 'logging', DEFAULTS.logging),
    logMaxChars: readPositiveInteger(source.logMaxChars, 'logMaxChars', DEFAULTS.logMaxChars, 10000000),
    logMaxBytes: readPositiveInteger(source.logMaxBytes, 'logMaxBytes', DEFAULTS.logMaxBytes, 10000000),
    maskReasoningText: readBoolean(source.maskReasoningText, 'maskReasoningText', DEFAULTS.maskReasoningText),
    maskToolArguments: readBoolean(source.maskToolArguments, 'maskToolArguments', DEFAULTS.maskToolArguments),
    restoreAssistantText: readBoolean(source.restoreAssistantText, 'restoreAssistantText', DEFAULTS.restoreAssistantText),
    restoreReasoningText: readBoolean(source.restoreReasoningText, 'restoreReasoningText', DEFAULTS.restoreReasoningText),
    restoreToolArguments: readBoolean(source.restoreToolArguments, 'restoreToolArguments', DEFAULTS.restoreToolArguments),
    reloadIntervalMs: readPositiveInteger(source.reloadIntervalMs, 'reloadIntervalMs', DEFAULTS.reloadIntervalMs, 60000),
    maxPendingChars: readPositiveInteger(source.maxPendingChars, 'maxPendingChars', DEFAULTS.maxPendingChars, 1 << 20),
  }
}

/**
 * 推断一个敏感字符串的标记类型。
 * @param value - 清单中的原始字符串。
 * @param defaultType - 配置中的兜底类型。
 * @returns 简短的中文类型标签。
 */
export function classifyType(value: string, defaultType: string = DEFAULTS.defaultType): string {
  for (const [pattern, type] of TYPE_PATTERNS) if (pattern.test(value)) return type
  if (value.length >= 8 && /[A-Za-z]/.test(value) && /[\d\W_]/.test(value)) return '密码'
  return defaultType
}

/**
 * 解析敏感清单文件。
 * @param text - 文件内容。
 * @param defaultType - 未指定类型时的兜底类型。
 * @returns 按首次出现顺序去重后的条目，以及告警信息。
 */
export function parseSensitiveList(
  text: string,
  defaultType: string = DEFAULTS.defaultType,
): { entries: SensitiveEntry[]; warnings: string[] } {
  const entries: SensitiveEntry[] = []
  const warnings: string[] = []
  const seen = new Set<string>()
  for (const [index, line] of String(text).split(/\r?\n/).entries()) {
    const trimmed = line.trim()
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue
    const tab = line.indexOf('\t')
    const type = tab < 0 ? '' : line.slice(0, tab).trim()
    let value = (tab < 0 ? line : line.slice(tab + 1)).trim()
    if (value.startsWith('@@file:')) {
      // 行首两个 @：按字面量处理，去掉一个 @。
      value = value.slice(1)
    } else if (value.startsWith('@file:')) {
      const reference = value.slice('@file:'.length).trim()
      if (reference.length === 0) {
        warnings.push(`sensitive list line ${index + 1}: empty @file reference ignored`)
        continue
      }
      const key = `file:${reference}`
      if (seen.has(key)) {
        warnings.push(`sensitive list line ${index + 1}: duplicate file reference ignored`)
        continue
      }
      seen.add(key)
      entries.push({ type, value: '', file: reference })
      continue
    }
    if (value.length === 0) continue
    if (seen.has(value)) {
      warnings.push(`sensitive list line ${index + 1}: duplicate value ignored`)
      continue
    }
    seen.add(value)
    entries.push({ type: type.length > 0 ? type : classifyType(value, defaultType), value })
  }
  return { entries, warnings }
}

/** 递归脱敏已解析 JSON 值中的每个字符串。 */
function maskJsonValue(value: unknown, maskText: (text: string) => string, state: { changed: boolean }): unknown {
  if (typeof value === 'string') {
    const masked = maskText(value)
    if (masked !== value) state.changed = true
    return masked
  }
  if (Array.isArray(value)) {
    let changed = false
    const next = value.map((item: unknown) => {
      const masked = maskJsonValue(item, maskText, state)
      if (masked !== item) changed = true
      return masked
    })
    return changed ? next : value
  }
  if (value !== null && typeof value === 'object') {
    let next = value as Record<string, unknown>
    for (const [key, item] of Object.entries(value)) {
      const masked = maskJsonValue(item, maskText, state)
      if (masked !== item) {
        if (next === value) next = { ...(value as Record<string, unknown>) }
        next[key] = masked
      }
    }
    return next
  }
  return value
}

/** 确保日志文件存在并收紧为仅本人可读写。 */
function ensureLogFile(file: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  if (!fs.existsSync(file)) {
    fs.writeFileSync(file, '', { encoding: 'utf8', mode: 0o600 })
  }
  fs.chmodSync(file, 0o600)
}

/** 截断超长文本，保持日志行仍是合法 JSON。 */
function capText(value: string, max: number): string
function capText(value: unknown, max: number): unknown
function capText(value: unknown, max: number): unknown {
  if (typeof value !== 'string' || value.length <= max) return value
  return `${value.slice(0, max)}\n…[截断 ${value.length - max} 字符]`
}

/** 截断消息中的长文本字段，保留其余结构。 */
function capMessages(messages: unknown, max: number): unknown {
  if (!Array.isArray(messages)) return messages
  return messages.map((message: unknown) => {
    if (message === null || typeof message !== 'object') return message
    const record = message as LlmMessage
    if (!Array.isArray(record.content)) return message
    return {
      ...record,
      content: record.content.map((block: ContentBlock) => {
        if (block === null || typeof block !== 'object') return block
        if (block.type === 'text' || block.type === 'reasoning') {
          return typeof block.text === 'string' ? { ...block, text: capText(block.text, max) } : block
        }
        if (block.type === 'tool-call') {
          return typeof block.arguments === 'string' ? { ...block, arguments: capText(block.arguments, max) } : block
        }
        return block
      }),
    }
  })
}

/** 把一次响应的可读输出整理成日志字段。 */
function responseOutput(snapshot: StreamSnapshot | undefined, max: number): {
  text: string
  reasoning: string
  toolCalls: Array<ToolCallSnapshot & { arguments: string }>
} {
  return {
    text: capText(snapshot?.text ?? '', max),
    reasoning: capText(snapshot?.reasoning ?? '', max),
    toolCalls: (snapshot?.toolCalls ?? []).map((call) => ({
      ...call,
      arguments: capText(call.arguments, max),
    })),
  }
}

/**
 * 从模型分片累计可读输出，供请求/响应日志使用。
 * @returns 一个收集器：`push(chunk)` 送入分片，`snapshot()` 取当前累计值。
 */
export function createStreamCollector(): StreamCollector {
  const textBlocks = new Map<number, string>()
  const reasoningBlocks = new Map<number, string>()
  const calls = new Map<number, ToolCallSnapshot>()
  let finish: unknown
  let usage: unknown
  return {
    push(chunk: StreamChunk): void {
      if (chunk === null || typeof chunk !== 'object') return
      switch (chunk.type) {
        case 'text-delta': {
          if (typeof chunk.index !== 'number' || typeof chunk.text !== 'string') break
          textBlocks.set(chunk.index, (textBlocks.get(chunk.index) ?? '') + chunk.text)
          break
        }
        case 'reasoning-delta': {
          if (typeof chunk.index !== 'number' || typeof chunk.text !== 'string') break
          reasoningBlocks.set(chunk.index, (reasoningBlocks.get(chunk.index) ?? '') + chunk.text)
          break
        }
        case 'tool-call-delta': {
          if (typeof chunk.index !== 'number' || typeof chunk.argumentsDelta !== 'string') break
          const call = calls.get(chunk.index) ?? {
            id: typeof chunk.id === 'string' ? chunk.id : '',
            name: '',
            arguments: '',
          }
          if (typeof chunk.id === 'string') call.id = chunk.id
          if (typeof chunk.name === 'string' && chunk.name.length > 0) call.name = chunk.name
          call.arguments += chunk.argumentsDelta
          calls.set(chunk.index, call)
          break
        }
        case 'block-end': {
          if (typeof chunk.index !== 'number') break
          const block = chunk.block
          if (block === null || typeof block !== 'object') break
          if (block.type === 'text' && typeof block.text === 'string') {
            textBlocks.set(chunk.index, block.text)
          } else if (block.type === 'reasoning' && typeof block.text === 'string') {
            reasoningBlocks.set(chunk.index, block.text)
          } else if (
            block.type === 'tool-call' &&
            typeof block.id === 'string' &&
            typeof block.name === 'string' &&
            typeof block.arguments === 'string'
          ) {
            calls.set(chunk.index, { id: block.id, name: block.name, arguments: block.arguments })
          }
          break
        }
        case 'usage':
          usage = chunk.usage
          break
        case 'finish':
          finish = chunk.reason
          break
        default:
          break
      }
    },
    snapshot(): StreamSnapshot {
      return {
        text: [...textBlocks.values()].join(''),
        reasoning: [...reasoningBlocks.values()].join(''),
        toolCalls: [...calls.values()].map((call) => ({ ...call })),
        finish,
        usage,
      }
    },
  }
}

/**
 * 原样转发的分片包装：观察每个分片，并在流结束时执行回调。
 * @param source - 上游分片流。
 * @param onChunk - 每个分片的观察回调。
 * @param onDone - 流结束（含提前取消）时的回调。
 */
export async function* createTeeStream<T>(
  source: AsyncIterable<T>,
  onChunk?: (chunk: T) => void,
  onDone?: () => void,
): AsyncGenerator<T> {
  try {
    for await (const chunk of source) {
      try {
        onChunk?.(chunk)
      } catch {
        // 日志观察失败不影响模型流。
      }
      yield chunk
    }
  } finally {
    try {
      onDone?.()
    } catch {
      // 日志写出失败不影响模型流。
    }
  }
}

/**
 * 脱敏引擎：持有映射、脱敏正则，以及必须跨分片保留的还原状态。
 */
export class Desensitizer {
  settings: Settings
  logger: Logger | undefined
  enabled = false
  /** 标记条目（当前与历史），按文件顺序排列。 */
  mappingEntries: MappingEntry[] = []
  /** `真实内容 -> 映射条目`，用于脱敏。 */
  byValue = new Map<string, MappingEntry>()
  /** `小写 token -> 映射条目或引用条目`，用于还原。 */
  byToken = new Map<string, MappingEntry | ReferenceTokenEntry>()
  regex: RegExp | null = null
  /** 所有引用规则（含 inactive 的历史记录）。 */
  referenceRules: ReferenceRule[] = []
  /** 当前清单仍引用的规则，按开头锚点长度降序。 */
  private activeReferenceRules: ReferenceRule[] = []
  /** 当前清单引用的文件绝对路径。 */
  private activeReferencePaths = new Set<string>()
  /** 已注册 watch 的引用文件路径。 */
  private watchedReferencePaths = new Set<string>()
  /** 引用规则是否有未写回 sidecar 的变更。 */
  private referencesDirty = false
  /** 上次 sidecar 写入失败的文本，用于避免重复刷屏。 */
  private referencesFailure = ''
  /** 上次引用还原失败的文本，用于避免重复刷屏。 */
  private referenceRestoreFailure = ''
  /** 当前是否至少有一种匹配器（普通值或引用）。 */
  private hasMatchers = false
  /** 弱引用缓存：同一份历史在每个映射版本下只计算一次。 */
  private messageCache = new WeakMap<LlmMessage, LlmMessage>()
  private reloadTimer: ReturnType<typeof setTimeout> | null = null
  private watching = false
  /** 当前清单中的敏感字符串数量。 */
  entryCount = -1
  /** `真实内容 -> 清单类型`；首次命中时才分配 token。 */
  private sensitiveTypes = new Map<string, string>()
  /** 是否有已分配但尚未写回映射文件的条目。 */
  private mappingDirty = false
  /** 上次日志写入失败的文本，用于避免重复刷屏。 */
  private logFailure = ''
  /** 上次映射写入失败的文本，用于避免重复刷屏。 */
  private mappingFailure = ''
  private maskMatch = (match: string): string => this.maskLiteral(match)

  /**
   * @param settings - 由 {@link normalizeSettings} 规范化后的设置。
   * @param logger - 可选日志器，提供 `info`、`warn`、`error`。
   */
  constructor(settings: Settings, logger?: Logger) {
    this.settings = settings
    this.logger = logger
  }

  /** `references.json` 与 `mapping.json` 同目录。 */
  private get referencesPath(): string {
    return path.join(path.dirname(this.settings.mappingPath), 'references.json')
  }

  /** 加载两个文件、建立脱敏索引，并开始监听修改。 */
  start(): void {
    this.ensureSensitiveFile()
    this.reload()
    this.watch()
  }

  /** 停止监听文件并取消待执行的重载。 */
  stop(): void {
    if (this.reloadTimer !== null) {
      clearTimeout(this.reloadTimer)
      this.reloadTimer = null
    }
    for (const file of this.watchedReferencePaths) fs.unwatchFile(file)
    this.watchedReferencePaths.clear()
    if (!this.watching) return
    this.watching = false
    fs.unwatchFile(this.settings.sensitiveListPath)
    fs.unwatchFile(this.settings.mappingPath)
  }

  /**
   * 采用新配置。两个路径都是 volatile 字段，因此配置页的修改会直接
   * 走到这里，不需要重启插件。
   * @param next - 新规范化的设置。
   */
  rebind(next: Settings): void {
    if (
      next.sensitiveListPath === this.settings.sensitiveListPath &&
      next.mappingPath === this.settings.mappingPath
    ) {
      this.settings = next
      return
    }
    const previous = this.settings
    this.stop()
    this.settings = next
    this.entryCount = -1
    try {
      this.start()
    } catch (error) {
      this.settings = previous
      try {
        this.start()
      } catch {
        this.enabled = false
      }
      throw error
    }
  }

  /** 文件不存在时创建敏感清单，并记录其路径。 */
  private ensureSensitiveFile(): void {
    const file = this.settings.sensitiveListPath
    if (fs.existsSync(file)) return
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    fs.writeFileSync(file, SENSITIVE_TEMPLATE, { encoding: 'utf8', mode: 0o600 })
    fs.chmodSync(file, 0o600)
    this.report('info', `created an empty sensitive list at ${file}`)
  }

  /** 轮询监听两个配置文件；修改后无需重启即可重载。 */
  private watch(): void {
    if (this.watching) return
    this.watching = true
    const interval = Math.max(200, this.settings.reloadIntervalMs)
    const onChange = (): void => this.scheduleReload()
    fs.watchFile(this.settings.sensitiveListPath, { interval, persistent: false }, onChange)
    fs.watchFile(this.settings.mappingPath, { interval, persistent: false }, onChange)
  }

  /** 对重载去抖，避免一次保存触发多次读取；每次变化都重新计时。 */
  private scheduleReload(): void {
    if (this.reloadTimer !== null) clearTimeout(this.reloadTimer)
    this.reloadTimer = setTimeout(() => {
      this.reloadTimer = null
      try {
        this.reload()
      } catch (error) {
        this.report('warn', `reload failed; keeping the previous mapping: ${String(error)}`)
      }
    }, 120)
    if (typeof this.reloadTimer.unref === 'function') this.reloadTimer.unref()
  }

  /** 重新读取清单、映射与引用 sidecar，并重建全部派生索引。 */
  private reload(): void {
    const sensitiveText = fs.readFileSync(this.settings.sensitiveListPath, 'utf8')
    const { entries, warnings } = parseSensitiveList(sensitiveText, this.settings.defaultType)
    for (const warning of warnings) this.report('warn', warning)
    const normalEntries = entries.filter((entry) => entry.file === undefined)
    const fileEntries = entries.filter((entry) => entry.file !== undefined)

    const mapping = this.readMapping()
    const byValue = new Map<string, MappingEntry>()
    const byToken = new Map<string, MappingEntry | ReferenceTokenEntry>()
    for (const entry of mapping.entries) {
      if (byValue.has(entry.value)) {
        this.report('warn', `mapping: duplicate value ignored for token ${entry.token}`)
        continue
      }
      byValue.set(entry.value, entry)
      byToken.set(entry.token.toLowerCase(), entry)
    }
    // 不在重载时分配 token：正在编辑的清单会产生大量中间内容，
    // 只有真正命中请求的字符串才写入映射文件。
    const sensitiveTypes = new Map<string, string>()
    for (const entry of normalEntries) sensitiveTypes.set(entry.value, entry.type)

    const baseDir = path.dirname(this.settings.sensitiveListPath)
    const activePaths = new Map<string, string>()
    for (const entry of fileEntries) {
      const reference = entry.file ?? ''
      const resolved = resolveConfiguredPath(reference, baseDir)
      if (resolved === '') throw new Error('desensitize: empty @file reference')
      if (activePaths.has(resolved)) {
        this.report('warn', `duplicate @file reference ignored: ${resolved}`)
        continue
      }
      activePaths.set(resolved, entry.type)
    }

    const references = this.readReferences()
    const rules = this.rebuildReferences(references, activePaths)
    for (const rule of rules) {
      if (rule.token !== null) byToken.set(rule.token.toLowerCase(), this.referenceTokenEntry(rule))
    }

    this.mappingEntries = mapping.entries
    this.byValue = byValue
    this.byToken = byToken
    this.sensitiveTypes = sensitiveTypes
    this.referenceRules = rules
    this.activeReferencePaths = new Set(activePaths.keys())
    this.activeReferenceRules = rules
      .filter((rule) => rule.paths.some((file) => this.activeReferencePaths.has(file)))
      .sort((left, right) => this.referencePrefixLength(right) - this.referencePrefixLength(left))
    this.regex = this.buildRegex(normalEntries)
    this.hasMatchers = this.regex !== null || this.activeReferenceRules.length > 0
    this.messageCache = new WeakMap()
    this.enabled = true
    this.syncReferenceWatchers(activePaths.keys())
    this.commitReferences()
    const count = entries.length
    if (count !== this.entryCount) {
      this.entryCount = count
      if (count === 0) this.report('warn', 'sensitive list has no entries; nothing will be masked')
      else this.report('info', `loaded ${count} sensitive ${count === 1 ? 'literal' : 'literals'}`)
    }
  }

  /** 当前规则开头锚点的文本长度，用于匹配顺序。 */
  private referencePrefixLength(rule: ReferenceRule): number {
    const count = Math.max(1, Math.min(rule.prefixCount, rule.prefix.length))
    return rule.prefix.slice(0, count).join(rule.separator).length
  }

  /** 引用 token 在 `byToken` 中的条目。 */
  private referenceTokenEntry(rule: ReferenceRule): ReferenceTokenEntry {
    const token = rule.token ?? ''
    return {
      type: rule.type,
      token,
      marker: this.renderMarker(rule.type, token),
      reference: rule,
    }
  }

  /**
   * 建立/更新引用规则。新路径或内容变化的路径会重新注册；
   * 未变化的路径按 pathMeta 复用已有记录。
   */
  private rebuildReferences(previous: ReferenceRule[], activePaths: Map<string, string>): ReferenceRule[] {
    const rules = previous
    for (const [file, type] of activePaths) {
      const stat = fs.statSync(file)
      const owner = rules.find((rule) => rule.paths.includes(file))
      if (owner !== undefined) {
        const meta = owner.pathMeta[file]
        if (meta !== undefined && meta.size === stat.size && meta.mtimeMs === stat.mtimeMs) {
          if (type.length > 0 && type !== owner.type) {
            this.report('warn', `@file ${file}: type "${type}" differs from existing "${owner.type}"; keeping existing`)
          }
          continue
        }
        owner.paths = owner.paths.filter((candidate) => candidate !== file)
        delete owner.pathMeta[file]
        this.referencesDirty = true
      }
      this.registerReference(file, type, stat, rules)
    }
    const next = rules.filter((rule) => rule.paths.length > 0)
    if (next.length !== rules.length) this.referencesDirty = true
    return next
  }

  /**
   * 注册一个引用文件。初始规则是首行 + 末行；只有同一规则已存在、
   * 且区间 hash 不一致时，才增加开头行数并重新比较。
   */
  private registerReference(file: string, type: string, stat: fs.Stats, rules: ReferenceRule[]): void {
    const scan = scanReferenceFile(file)
    if (scan.mixedLineEndings) this.report('warn', `@file ${file}: mixed line endings; matching keeps raw bytes`)
    const sameContent = rules.find((rule) => rule.fileHash === scan.fileHash)
    if (sameContent !== undefined) {
      if (type.length > 0 && sameContent.type !== type) {
        this.report('warn', `@file ${file}: type "${type}" differs from existing "${sameContent.type}"; keeping existing`)
      }
      if (!sameContent.paths.includes(file)) sameContent.paths.push(file)
      sameContent.pathMeta[file] = { size: stat.size, mtimeMs: stat.mtimeMs }
      this.referencesDirty = true
      return
    }
    const maxCount = Math.max(1, Math.min(MAX_PREFIX_LINES, scan.prefix.length))
    const resolvedType = type.length > 0
      ? type
      : classifyType(scan.prefix[0] ?? '', this.settings.defaultType)
    const range = referenceRange(file, scan)
    let count = 1
    for (;;) {
      const clamped = Math.min(count, maxCount)
      const signature = referenceSignature(scan.separator, scan.prefix, scan.suffix, clamped)
      const peers = rules.filter((rule) => {
        const ruleCount = Math.max(1, Math.min(rule.prefixCount, rule.prefix.length))
        return ruleCount === clamped
          && referenceSignature(rule.separator, rule.prefix, rule.suffix, ruleCount) === signature
      })
      const same = peers.find((rule) => rule.rangeHash === range.rangeHash)
      if (same !== undefined) {
        if (type.length > 0 && same.type !== type) {
          this.report('warn', `@file ${file}: type "${type}" differs from existing "${same.type}"; keeping existing`)
        }
        if (!same.paths.includes(file)) same.paths.push(file)
        same.pathMeta[file] = { size: stat.size, mtimeMs: stat.mtimeMs }
        this.referencesDirty = true
        return
      }
      if (peers.length > 0 && clamped < maxCount) {
        count = clamped + 1
        continue
      }
      const rule: ReferenceRule = {
        paths: [file],
        type: resolvedType,
        token: null,
        separator: scan.separator,
        prefix: scan.prefix,
        prefixCount: clamped,
        suffix: scan.suffix,
        fileHash: scan.fileHash,
        rangeHash: range.rangeHash,
        startOffset: range.startOffset,
        endOffset: range.endOffset,
        chars: range.chars,
        bytes: range.bytes,
        pathMeta: { [file]: { size: stat.size, mtimeMs: stat.mtimeMs } },
        ...(scan.mixedLineEndings ? { mixedLineEndings: true } : {}),
      }
      rules.push(rule)
      this.referencesDirty = true
      if (peers.length > 0) {
        this.report('warn', `@file ${file}: rule still collides after ${clamped} prefix lines; hash will disambiguate`)
      }
      return
    }
  }

  /** 读取 `references.json`；损坏时告警并重建。 */
  private readReferences(): ReferenceRule[] {
    const file = this.referencesPath
    if (!fs.existsSync(file)) return []
    let parsed: unknown
    try {
      parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown
    } catch (error) {
      this.report('warn', `references file ${file} is unreadable (${String(error)}); rebuilding`)
      return []
    }
    if (parsed === null || typeof parsed !== 'object' || !Array.isArray((parsed as { references?: unknown }).references)) {
      this.report('warn', `references file ${file} must be an object with a "references" array; rebuilding`)
      return []
    }
    const rules: ReferenceRule[] = []
    for (const [index, raw] of (parsed as { references: unknown[] }).references.entries()) {
      const rule = parseReferenceRule(raw)
      if (rule === undefined) {
        this.report('warn', `references entry ${index + 1} ignored: invalid shape`)
        continue
      }
      rules.push(rule)
    }
    return rules
  }

  /** 原子写回 `references.json`；失败只告警，规则仍留在内存。 */
  private commitReferences(): void {
    if (!this.referencesDirty) return
    const file = this.referencesPath
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
      const body = `${JSON.stringify({ version: 1, references: this.referenceRules }, null, 2)}\n`
      const temporary = `${file}.${process.pid}.tmp`
      fs.writeFileSync(temporary, body, { encoding: 'utf8', mode: 0o600 })
      fs.renameSync(temporary, file)
      fs.chmodSync(file, 0o600)
      this.referencesDirty = false
      this.referencesFailure = ''
    } catch (error) {
      const text = String(error)
      if (this.referencesFailure !== text) {
        this.referencesFailure = text
        this.report('warn', `references write failed (${file}): ${text}`)
      }
    }
  }

  /** 只监听当前清单引用到的文件；移除的引用取消监听。 */
  private syncReferenceWatchers(files: Iterable<string>): void {
    const next = new Set(files)
    const interval = Math.max(200, this.settings.reloadIntervalMs)
    for (const file of this.watchedReferencePaths) {
      if (!next.has(file)) fs.unwatchFile(file)
    }
    for (const file of next) {
      if (!this.watchedReferencePaths.has(file)) {
        fs.watchFile(file, { interval, persistent: false }, () => this.scheduleReload())
      }
    }
    this.watchedReferencePaths = next
  }

  /** 读取映射文件；已有文件无法读取时直接报错。 */
  private readMapping(): MappingFile {
    const file = this.settings.mappingPath
    if (!fs.existsSync(file)) return { version: MAPPING_VERSION, entries: [] }
    let parsed: unknown
    try {
      parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown
    } catch (error) {
      throw new Error(
        `cannot parse mapping file ${file} (${String(error)}); fix or remove it, then reload the plugin`,
      )
    }
    if (parsed === null || typeof parsed !== 'object' || !Array.isArray((parsed as { entries?: unknown }).entries)) {
      throw new Error(`mapping file ${file} must be an object with an "entries" array`)
    }
    const document = parsed as { version?: unknown; entries: unknown[] }
    if (document.version !== undefined && document.version !== MAPPING_VERSION) {
      this.report('warn', `mapping file version ${String(document.version)} is not ${MAPPING_VERSION}; reading it anyway`)
    }
    const entries: MappingEntry[] = []
    const tokens = new Set<string>()
    for (const [index, raw] of document.entries.entries()) {
      if (raw === null || typeof raw !== 'object') {
        this.report('warn', `mapping entry ${index + 1} ignored: not an object`)
        continue
      }
      const record = raw as { token?: unknown; value?: unknown; type?: unknown }
      if (typeof record.token !== 'string' || record.token.length === 0) {
        this.report('warn', `mapping entry ${index + 1} ignored: missing "token"`)
        continue
      }
      if (typeof record.value !== 'string' || record.value.length === 0) {
        this.report('warn', `mapping entry ${index + 1} ignored: missing "value"`)
        continue
      }
      const token = record.token
      if (tokens.has(token.toLowerCase())) {
        this.report('warn', `mapping entry ${index + 1} ignored: duplicate token ${token}`)
        continue
      }
      tokens.add(token.toLowerCase())
      const type =
        typeof record.type === 'string' && record.type.length > 0 ? record.type : this.settings.defaultType
      entries.push({ type, token, value: record.value, marker: this.renderMarker(type, token) })
    }
    return { version: MAPPING_VERSION, entries }
  }

  /** 原子写入映射文件，避免崩溃时留下半截文件。 */
  private writeMapping(mapping: MappingFile): void {
    const file = this.settings.mappingPath
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    const entries = mapping.entries.map(({ type, token, value }) => ({ type, token, value }))
    const body = `${JSON.stringify({ version: MAPPING_VERSION, entries }, null, 2) ?? ''}\n`
    const temporary = `${file}.${process.pid}.tmp`
    fs.writeFileSync(temporary, body, { encoding: 'utf8', mode: 0o600 })
    fs.renameSync(temporary, file)
    fs.chmodSync(file, 0o600)
  }

  /** 生成一个未被现有标记使用的 token。 */
  private createEntry(type: string, value: string, byToken: Map<string, MappingEntry | ReferenceTokenEntry>): MappingEntry {
    const { tokenAlphabet, tokenLength } = this.settings
    let token: string
    do {
      token = ''
      for (let i = 0; i < tokenLength; i += 1) token += tokenAlphabet.charAt(randomInt(tokenAlphabet.length))
    } while (byToken.has(token.toLowerCase()))
    return { type, token, value, marker: this.renderMarker(type, token) }
  }

  /** 首次命中时分配并记录 token；之后复用同一标记。 */
  private maskLiteral(match: string): string {
    const existing = this.byValue.get(match)
    if (existing !== undefined) return existing.marker
    const type = this.sensitiveTypes.get(match) ?? classifyType(match, this.settings.defaultType)
    const entry = this.createEntry(type, match, this.byToken)
    this.mappingEntries.push(entry)
    this.byValue.set(match, entry)
    this.byToken.set(entry.token.toLowerCase(), entry)
    this.mappingDirty = true
    return entry.marker
  }

  /** 把本次请求新分配的标记原子写回映射文件；失败只告警，不阻塞脱敏。 */
  private commitMapping(): void {
    if (!this.mappingDirty) return
    try {
      this.writeMapping({ version: MAPPING_VERSION, entries: this.mappingEntries })
      this.mappingDirty = false
      this.mappingFailure = ''
    } catch (error) {
      const text = String(error)
      if (this.mappingFailure !== text) {
        this.mappingFailure = text
        this.report('warn', `mapping write failed; new markers stay in memory: ${text}`)
      }
    }
  }

  /** 按类型与 token 渲染精确的标记文本。 */
  private renderMarker(type: string, token: string): string {
    return `${this.settings.prefix}${type}-${token}${this.settings.suffix}`
  }

  /** 用当前敏感清单构建“最长优先”的字面量正则；超长值分块以绕开 V8 单字面量上限。 */
  private buildRegex(entries: readonly SensitiveEntry[]): RegExp | null {
    if (entries.length === 0) return null
    const escape = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    const values = [...entries]
      .map((entry) => entry.value)
      .sort((left, right) => right.length - left.length)
      .map((value) => {
        if (value.length <= LITERAL_CHUNK_SIZE) return escape(value)
        const chunks: string[] = []
        for (let index = 0; index < value.length; index += LITERAL_CHUNK_SIZE) {
          chunks.push(`(?:${escape(value.slice(index, index + LITERAL_CHUNK_SIZE))})`)
        }
        return chunks.join('')
      })
    return new RegExp(values.join('|'), 'g')
  }

  /**
   * 记录一次发往模型的请求：先写“过滤前”（原文），再写“过滤后”（标记）。
   * 两条日志共用同一个 `id`，用 `phase` / `tag` / `label` 区分。
   */
  logRequest(options: LlmRequest | undefined, masked: LlmRequest | undefined, id: number): void {
    if (!this.settings.logging) return
    const max = this.settings.logMaxChars
    const time = new Date().toISOString()
    const shared = {
      time,
      direction: 'request',
      id,
      sessionId: options?.sessionId,
      purpose: options?.purpose,
      provider: options?.provider,
      model: options?.model,
    }
    this.writeLog({
      ...shared,
      phase: 'before',
      label: '过滤前-请求',
      tag: 'BEFORE_REQUEST',
      messages: capMessages(options?.messages, max),
      ...(typeof options?.system === 'string' ? { system: capText(options.system, max) } : {}),
    })
    this.writeLog({
      ...shared,
      phase: 'after',
      label: '过滤后-请求',
      tag: 'AFTER_REQUEST',
      messages: capMessages(masked?.messages, max),
      ...(typeof masked?.system === 'string' ? { system: capText(masked.system, max) } : {}),
    })
    const before = Array.isArray(options?.messages) ? options.messages.length : 0
    const after = Array.isArray(masked?.messages) ? masked.messages.length : 0
    this.report('info', `request #${id} BEFORE_REQUEST messages=${before}`)
    this.report('info', `request #${id} AFTER_REQUEST messages=${after}`)
  }

  /**
   * 记录一次模型响应：先写“过滤前”（模型原始输出，含标记），
   * 再写“过滤后”（还原后的输出）。
   */
  logResponse(meta: ResponseMeta, raw: StreamSnapshot | undefined, restored: StreamSnapshot | undefined): void {
    if (!this.settings.logging) return
    const max = this.settings.logMaxChars
    const shared = {
      time: new Date().toISOString(),
      direction: 'response',
      ...meta,
      finish: raw?.finish,
      ...(raw?.usage === undefined ? {} : { usage: raw.usage }),
    }
    this.writeLog({
      ...shared,
      phase: 'before',
      label: '过滤前-响应',
      tag: 'BEFORE_RESPONSE',
      output: responseOutput(raw, max),
    })
    this.writeLog({
      ...shared,
      phase: 'after',
      label: '过滤后-响应',
      tag: 'AFTER_RESPONSE',
      output: responseOutput(restored, max),
    })
    this.report(
      'info',
      `response #${meta.id ?? '?'} BEFORE_RESPONSE chars=${(raw?.text ?? '').length} toolCalls=${(raw?.toolCalls ?? []).length}`,
    )
    this.report(
      'info',
      `response #${meta.id ?? '?'} AFTER_RESPONSE chars=${(restored?.text ?? '').length} toolCalls=${(restored?.toolCalls ?? []).length}`,
    )
  }

  /** 追加一行 JSON 日志；失败只告警，不影响脱敏。 */
  private writeLog(entry: Record<string, unknown>): void {
    if (!this.settings.logging) return
    const file = this.settings.logPath
    try {
      ensureLogFile(file)
      let line = JSON.stringify(entry) ?? '{}'
      const maxBytes = Math.max(1024, this.settings.logMaxBytes)
      if (line.length > maxBytes) {
        // 单行超限时保留过滤前后标志与一段原文预览，避免一次调用写满磁盘。
        const envelope = {
          time: entry.time,
          direction: entry.direction,
          phase: entry.phase,
          label: entry.label,
          tag: entry.tag,
          ...(entry.id === undefined ? {} : { id: entry.id }),
          ...(entry.sessionId === undefined ? {} : { sessionId: entry.sessionId }),
          ...(entry.provider === undefined ? {} : { provider: entry.provider }),
          ...(entry.model === undefined ? {} : { model: entry.model }),
          truncated: true,
          originalChars: line.length,
        }
        let previewLength = Math.max(0, maxBytes - 4096)
        for (let attempt = 0; attempt < 24; attempt += 1) {
          const candidate = JSON.stringify({ ...envelope, preview: line.slice(0, previewLength) }) ?? '{}'
          if (candidate.length <= maxBytes || previewLength === 0) {
            line = candidate
            break
          }
          previewLength = Math.floor(previewLength / 2)
        }
      }
      fs.appendFileSync(file, line + '\n', { encoding: 'utf8' })
    } catch (error) {
      if (this.logFailure !== String(error)) {
        this.logFailure = String(error)
        this.report('warn', `log write failed (${file}): ${String(error)}`)
      }
    }
  }

  /** 有日志器时通过 harness 日志器输出。 */
  private report(level: 'info' | 'warn' | 'error', message: string): void {
    const line = `desensitize: ${message}`
    const logger = this.logger
    const write = logger?.[level]
    if (typeof write === 'function') {
      write.call(logger, line)
      return
    }
    if (level === 'error') console.error(line)
    else if (level === 'warn') console.warn(line)
    else console.info(line)
  }

  /** 对一个字符串脱敏；已处于标记内部的文本会跳过。 */
  maskText(text: string): string {
    if (!this.hasMatchers || typeof text !== 'string' || text.length === 0) return text
    const withReferences = this.maskReferences(text)
    return this.replaceOutsideMarkers(withReferences, (segment) => this.maskNormalSegment(segment))
  }

  /** 只对标记之外的片段应用回调。 */
  private replaceOutsideMarkers(text: string, replace: (segment: string) => string): string {
    const { prefix, suffix } = this.settings
    if (!text.includes(prefix)) return replace(text)
    let out = ''
    let index = 0
    for (;;) {
      const start = text.indexOf(prefix, index)
      if (start < 0) return out + replace(text.slice(index))
      out += replace(text.slice(index, start))
      const end = text.indexOf(suffix, start + prefix.length)
      if (end < 0) return out + replace(text.slice(start))
      out += text.slice(start, end + suffix.length)
      index = end + suffix.length
    }
  }

  /** 普通清单值的替换（引用标记已在外部插入，会被跳过）。 */
  private maskNormalSegment(segment: string): string {
    if (this.regex === null || segment.length === 0) return segment
    return segment.replace(this.regex, this.maskMatch)
  }

  /** 先处理 `@file:` 引用，再回到普通清单值。 */
  private maskReferences(text: string): string {
    if (this.activeReferenceRules.length === 0) return text
    return this.replaceOutsideMarkers(text, (segment) => this.maskReferenceSegment(segment))
  }

  /** 在一个非标记片段中查找并替换所有引用候选。 */
  private maskReferenceSegment(segment: string): string {
    if (segment.length === 0) return segment
    const candidates: Array<{ start: number; end: number; rule: ReferenceRule }> = []
    for (const rule of this.activeReferenceRules) {
      for (const span of findReferenceMatches(segment, rule, MAX_REFERENCE_CANDIDATES)) {
        candidates.push({ start: span.start, end: span.end, rule })
      }
    }
    if (candidates.length === 0) return segment
    candidates.sort((left, right) => left.start - right.start || (right.end - right.start) - (left.end - left.start))
    let out = ''
    let cursor = 0
    for (const candidate of candidates) {
      if (candidate.start < cursor) continue
      out += segment.slice(cursor, candidate.start) + this.maskReference(candidate.rule)
      cursor = candidate.end
    }
    return out + segment.slice(cursor)
  }

  /** 引用命中后分配/复用 token，并返回标记。 */
  private maskReference(rule: ReferenceRule): string {
    if (rule.token === null) {
      const entry = this.createEntry(rule.type, '', this.byToken)
      rule.token = entry.token
      this.byToken.set(entry.token.toLowerCase(), this.referenceTokenEntry(rule))
      this.referencesDirty = true
    }
    return this.renderMarker(rule.type, rule.token)
  }

  /** 还原引用标记：按路径读取区间并校验 hash；失败保持标记。 */
  private readReferenceValue(rule: ReferenceRule): string | undefined {
    for (const file of rule.paths) {
      try {
        const range = readFileRange(file, rule.startOffset, rule.endOffset)
        if (range.hash === rule.rangeHash) {
          this.referenceRestoreFailure = ''
          return range.text
        }
      } catch {
        // 尝试下一个路径。
      }
    }
    const message = `reference unavailable or changed; leaving marker for ${rule.paths[0] ?? 'unknown file'}`
    if (this.referenceRestoreFailure !== message) {
      this.referenceRestoreFailure = message
      this.report('warn', message)
    }
    return undefined
  }

  /** 脱敏工具调用参数 JSON，不改变其结构。 */
  maskToolArguments(raw: string): string {
    if (!this.hasMatchers || typeof raw !== 'string' || (!raw.includes('{') && !raw.includes('['))) {
      return this.maskText(raw)
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(raw) as unknown
    } catch {
      return this.maskText(raw)
    }
    const masked = maskJsonValue(parsed, (value) => this.maskText(value), { changed: false })
    return masked === parsed ? raw : (JSON.stringify(masked) ?? raw)
  }

  /** 脱敏一个内容块；没有变化时返回同一引用。 */
  maskBlock(block: ContentBlock): ContentBlock {
    if (block === null || typeof block !== 'object') return block
    if (block.type === 'text') {
      if (typeof block.text !== 'string') return block
      const text = this.maskText(block.text)
      return text === block.text ? block : { ...block, text }
    }
    if (block.type === 'reasoning' && this.settings.maskReasoningText) {
      if (typeof block.text !== 'string') return block
      const text = this.maskText(block.text)
      return text === block.text ? block : { ...block, text }
    }
    if (block.type === 'tool-call' && this.settings.maskToolArguments) {
      if (typeof block.arguments !== 'string') return block
      const args = this.maskToolArguments(block.arguments)
      return args === block.arguments ? block : { ...block, arguments: args }
    }
    return block
  }

  /**
   * 从 `read` 工具的文件信封中提取路径。
   *
   * 只接受 `<path>…</path>\n<type>file</type>\n<content>…\n</content>`，
   * 也就是 DSH `read` 工具的输出；其他工具结果不按路径匹配。
   */
  private readEnvelopePath(text: string): string | undefined {
    const open = '<path>'
    if (!text.startsWith(open)) return undefined
    const pathEnd = text.indexOf('</path>', open.length)
    if (pathEnd < 0) return undefined
    const header = '\n<type>file</type>\n<content>\n'
    const headerAt = pathEnd + '</path>'.length
    if (!text.startsWith(header, headerAt)) return undefined
    const contentStart = headerAt + header.length
    const endMarker = '\n</content>'
    if (!text.endsWith(endMarker) || text.length - endMarker.length < contentStart) return undefined
    const file = text.slice(open.length, pathEnd)
    if (file.length === 0 || file.includes('\n') || file.includes('\r')) return undefined
    return file
  }

  /** 按路径查找当前 active 的引用规则；符号链接回退到 realpath。 */
  private referenceRuleForPath(file: string): ReferenceRule | undefined {
    let resolved: string
    try {
      resolved = path.resolve(file)
    } catch {
      return undefined
    }
    for (const rule of this.activeReferenceRules) {
      for (const candidate of rule.paths) {
        if (path.resolve(candidate) === resolved) return rule
      }
    }
    let real: string
    try {
      real = fs.realpathSync(resolved)
    } catch {
      return undefined
    }
    for (const rule of this.activeReferenceRules) {
      for (const candidate of rule.paths) {
        try {
          if (fs.realpathSync(path.resolve(candidate)) === real) return rule
        } catch {
          // 忽略不可读路径，继续比较其他路径。
        }
      }
    }
    return undefined
  }

  /** 路径出现在参数/结果文本中时，前后必须是边界，避免 `/x/ss` 命中 `/x/ss2`。 */
  private containsProtectedPath(text: string, candidate: string): boolean {
    if (text.length === 0 || candidate.length === 0) return false
    const isPathChar = (char: string): boolean => /[A-Za-z0-9._~\/\\-]/.test(char)
    let from = 0
    for (;;) {
      const index = text.indexOf(candidate, from)
      if (index < 0) return false
      const before = index === 0 ? '' : text[index - 1] ?? ''
      const after = index + candidate.length >= text.length ? '' : text[index + candidate.length] ?? ''
      if (!isPathChar(before) && !isPathChar(after)) return true
      from = index + 1
    }
  }

  /** 在一段工具参数或工具结果中查找 active 引用规则。 */
  private referenceRuleForText(text: string): ReferenceRule | undefined {
    for (const rule of this.activeReferenceRules) {
      for (const candidate of rule.paths) {
        if (this.containsProtectedPath(text, candidate)) return rule
      }
    }
    return undefined
  }

  /** 预扫描助手 tool-call：参数里出现受保护路径的调用，其结果必须整体屏蔽。 */
  private protectedToolCalls(messages: readonly LlmMessage[]): Map<string, ReferenceRule> {
    const result = new Map<string, ReferenceRule>()
    if (this.activeReferenceRules.length === 0) return result
    for (const message of messages) {
      if (message === null || typeof message !== 'object' || !Array.isArray(message.content)) continue
      for (const block of message.content) {
        if (
          block.type !== 'tool-call' ||
          typeof block.id !== 'string' ||
          block.id.length === 0 ||
          typeof block.arguments !== 'string'
        ) {
          continue
        }
        const rule = this.referenceRuleForText(block.arguments)
        if (rule !== undefined) result.set(block.id, rule)
      }
    }
    return result
  }

  /** 判断一条 tool 消息是否对应受保护文件/路径；命中时整条结果替换。 */
  private toolResultRule(
    message: LlmMessage,
    protectedCalls?: ReadonlyMap<string, ReferenceRule>,
  ): ReferenceRule | undefined {
    if (message.role !== 'tool' || !Array.isArray(message.content)) return undefined
    const callId = typeof message.toolCallId === 'string' ? message.toolCallId : undefined
    if (callId !== undefined) {
      const fromCall = protectedCalls?.get(callId)
      if (fromCall !== undefined) return fromCall
    }
    for (const block of message.content) {
      if (block.type !== 'text' || typeof block.text !== 'string') continue
      const file = this.readEnvelopePath(block.text)
      if (file !== undefined) {
        const rule = this.referenceRuleForPath(file)
        if (rule !== undefined) return rule
      }
      const rule = this.referenceRuleForText(block.text)
      if (rule !== undefined) return rule
    }
    return undefined
  }

  /** 脱敏一条消息；对未变化的冻结消息复用缓存。 */
  maskMessage(message: LlmMessage, protectedCalls?: ReadonlyMap<string, ReferenceRule>): LlmMessage {
    if (message === null || typeof message !== 'object' || !Array.isArray(message.content)) return message
    const cached = this.messageCache.get(message)
    if (cached !== undefined) return cached
    // `read` 信封和 bash 等工具结果都可能携带受保护路径；命中时整条结果只留一个标记。
    if (message.role === 'tool') {
      const rule = this.toolResultRule(message, protectedCalls)
      if (rule !== undefined) {
        const result = { ...message, content: [{ type: 'text', text: this.maskReference(rule) }] }
        this.messageCache.set(message, result)
        return result
      }
    }
    let changed = false
    const content = message.content.map((block) => {
      const masked = this.maskBlock(block)
      if (masked !== block) changed = true
      return masked
    })
    const result = changed ? { ...message, content } : message
    this.messageCache.set(message, result)
    return result
  }

  /** 脱敏请求中的消息与一次性 system 提示词，保留其他字段。 */
  maskRequest<T extends object>(options: T): T {
    if (!this.enabled || !this.hasMatchers) return options
    if (options === null || typeof options !== 'object') return options
    try {
      const request = options as LlmRequest
      let messages = request.messages
      if (Array.isArray(messages)) {
        const protectedCalls = this.protectedToolCalls(messages)
        let changed = false
        const masked = messages.map((message) => {
          const next = this.maskMessage(message, protectedCalls)
          if (next !== message) changed = true
          return next
        })
        if (changed) messages = masked
      }
      let system = request.system
      if (typeof system === 'string') system = this.maskText(system)
      if (messages === request.messages && system === request.system) return options
      return { ...options, messages, ...(system === request.system ? {} : { system }) } as T
    } finally {
      this.commitMapping()
      this.commitReferences()
    }
  }

  /** 把标记主体（`类型-token`）解析为真实内容。 */
  lookupToken(body: string): string | undefined {
    const separator = body.lastIndexOf('-')
    if (separator < 0) return undefined
    const token = body.slice(separator + 1).trim().toLowerCase()
    if (token.length === 0) return undefined
    const entry = this.byToken.get(token)
    if (entry === undefined) return undefined
    if ('reference' in entry) return this.readReferenceValue(entry.reference)
    return entry.value
  }

  /**
   * 还原一个完整字符串；未闭合或未知的标记保持原样。
   * @param text - 一整段消息文本。
   */
  restoreText(text: string): string {
    if (typeof text !== 'string' || text.length === 0 || this.byToken.size === 0) return text
    if (!text.includes(this.settings.prefix)) return text
    return this.restorePart('', text, true).text
  }

  /**
   * 还原一个流式分片。分片在标记中途结束时，未完成部分作为 `pending`
   * 返回，与下一个分片拼接。
   * @param pending - 上一分片遗留的未完成文本。
   * @param delta - 新到的文本。
   * @param final - 该块之后是否不会再有任何文本。
   */
  restorePart(pending: string, delta: string, final: boolean): { text: string; pending: string } {
    const { prefix, suffix } = this.settings
    const text = pending + delta
    let out = ''
    let index = 0
    for (;;) {
      const start = text.indexOf(prefix, index)
      if (start < 0) {
        const keep = final ? 0 : this.partialPrefixLength(text, index)
        return {
          text: out + text.slice(index, text.length - keep),
          pending: keep === 0 ? '' : text.slice(text.length - keep),
        }
      }
      const end = text.indexOf(suffix, start + prefix.length)
      if (end < 0) {
        if (final) return { text: out + text.slice(index), pending: '' }
        return { text: out + text.slice(index, start), pending: text.slice(start) }
      }
      const value = this.lookupToken(text.slice(start + prefix.length, end))
      out += text.slice(index, start)
      out += value === undefined ? text.slice(start, end + suffix.length) : value
      index = end + suffix.length
    }
  }

  /** 末尾可能仍在增长为配置前缀的字符长度。 */
  private partialPrefixLength(text: string, from: number): number {
    const { prefix } = this.settings
    const limit = Math.min(prefix.length - 1, text.length - from)
    for (let length = limit; length > 0; length -= 1) {
      if (text.endsWith(prefix.slice(0, length))) return length
    }
    return 0
  }
}

/**
 * 包装适配器分片流，在会话循环组装持久消息之前还原助手文本中的标记。
 * @param source - `next()` 返回的分片流。
 * @param desensitizer - 持有映射的引擎。
 * @param settings - 规范化设置；决定还原哪些字段。
 */
export async function* createRestoreStream(
  source: AsyncIterable<StreamChunk>,
  desensitizer: Desensitizer,
  settings: Settings,
): AsyncGenerator<StreamChunk> {
  /** `索引 -> 未完成标记`，用于可能被分片截断的文本。 */
  const pending = new Map<number | string, PendingEntry>()
  const flush = (key: number | string): PendingEntry | undefined => {
    const entry = pending.get(key)
    if (entry === undefined) return undefined
    pending.delete(key)
    const text = desensitizer.restorePart(entry.text, '', true).text
    return text.length === 0 ? undefined : { ...entry, text }
  }
  const flushAsChunk = (entry: PendingEntry): StreamChunk => {
    if (entry.kind === 'tool') {
      return { ...entry.chunk, argumentsDelta: entry.text }
    }
    return entry.kind === 'reasoning'
      ? { type: 'reasoning-delta', index: entry.index, text: entry.text }
      : { type: 'text-delta', index: entry.index, text: entry.text }
  }
  for await (const chunk of source) {
    switch (chunk.type) {
      case 'text-delta':
      case 'reasoning-delta': {
        if (typeof chunk.index !== 'number' || typeof chunk.text !== 'string') {
          yield chunk
          break
        }
        const kind = chunk.type === 'text-delta' ? 'text' : 'reasoning'
        const enabled = kind === 'text' ? settings.restoreAssistantText : settings.restoreReasoningText
        if (!enabled) {
          yield chunk
          break
        }
        const previous = pending.get(chunk.index)?.text ?? ''
        const restored = desensitizer.restorePart(previous, chunk.text, false)
        let next = restored.text
        if (restored.pending.length > settings.maxPendingChars) {
          next += restored.pending
          pending.delete(chunk.index)
        } else if (restored.pending.length > 0) {
          pending.set(chunk.index, { text: restored.pending, kind, index: chunk.index })
        } else {
          pending.delete(chunk.index)
        }
        if (next.length > 0) yield { ...chunk, text: next }
        break
      }
      case 'tool-call-delta': {
        if (!settings.restoreToolArguments) {
          yield chunk
          break
        }
        if (typeof chunk.index !== 'number' || typeof chunk.argumentsDelta !== 'string') {
          yield chunk
          break
        }
        const key = `tool:${chunk.index}`
        const previous = pending.get(key)?.text ?? ''
        const restored = desensitizer.restorePart(previous, chunk.argumentsDelta, false)
        let next = restored.text
        if (restored.pending.length > settings.maxPendingChars) {
          next += restored.pending
          pending.delete(key)
        } else if (restored.pending.length > 0) {
          pending.set(key, { text: restored.pending, kind: 'tool', index: chunk.index, chunk })
        } else {
          pending.delete(key)
        }
        if (next.length > 0) yield { ...chunk, argumentsDelta: next }
        break
      }
      case 'block-end': {
        if (typeof chunk.index !== 'number') {
          yield chunk
          break
        }
        const flushed = flush(chunk.index) ?? flush(`tool:${chunk.index}`)
        if (flushed !== undefined) yield flushAsChunk(flushed)
        let block = chunk.block
        if (block !== null && typeof block === 'object') {
          if (block.type === 'text' && settings.restoreAssistantText && typeof block.text === 'string') {
            const text = desensitizer.restoreText(block.text)
            if (text !== block.text) block = { ...block, text }
          } else if (block.type === 'reasoning' && settings.restoreReasoningText && typeof block.text === 'string') {
            const text = desensitizer.restoreText(block.text)
            if (text !== block.text) block = { ...block, text }
          } else if (
            block.type === 'tool-call' &&
            settings.restoreToolArguments &&
            typeof block.arguments === 'string'
          ) {
            const argumentsText = desensitizer.restoreText(block.arguments)
            if (argumentsText !== block.arguments) block = { ...block, arguments: argumentsText }
          }
        }
        yield block === chunk.block ? chunk : { ...chunk, block }
        break
      }
      case 'finish': {
        for (const [key] of [...pending.entries()]) {
          const flushed = flush(key)
          if (flushed !== undefined) yield flushAsChunk(flushed)
        }
        yield chunk
        break
      }
      default:
        yield chunk
    }
  }
}

/** `llm` 服务上本插件会改写的两个适配器方法。 */
type DispatchFunction = (this: unknown, options: unknown, prepared?: unknown) => unknown

interface PatchedDispatch extends DispatchFunction {
  __desensitizeOriginal?: DispatchFunction
}

/** 已挂载的 `LlmRuntime` 服务（只描述本插件用到的部分）。 */
export interface LlmService {
  adapterStream?: unknown
  streamWithRegistration?: unknown
  [key: string]: unknown
}

/** 每个 llm 实例当前安装的补丁，保证热重载不会叠加多层。 */
const dispatchPatches = new WeakMap<LlmService, { dispose(): void }>()

/**
 * 在 `llm/stream` waterfall 之前脱敏每个请求。`streamWithRegistration` 是
 * `llm.stream()` 与 prepared call 共同进入 waterfall 的入口；先在这里改写
 * 请求，其他 `llm/stream` 监听器、适配器与提供方都只会看到标记。旧版 DSH
 * 没有该方法时退回 `adapterStream`，此时脱敏发生在 waterfall 之后。
 * @param llm - 已挂载的 `LlmRuntime` 服务。
 * @param mask - 同步请求变换函数。
 * @returns 恢复原方法的清理函数。
 */
export function patchDispatch(llm: LlmService, mask: (options: unknown) => unknown): () => void {
  if (llm === null || typeof llm !== 'object') throw new Error('desensitize: the llm service is unavailable')
  // 热重载时可能残留旧版本的补丁（甚至没有标记属性的旧闭包）。
  // 这些补丁都是实例自有属性；先删掉它们，露出原型上的真实方法。
  const previous = dispatchPatches.get(llm)
  if (previous !== undefined) previous.dispose()
  const prototype = Object.getPrototypeOf(llm) as Record<string, unknown> | null
  for (const key of ['streamWithRegistration', 'adapterStream'] as const) {
    if (typeof prototype?.[key] === 'function' && Object.prototype.hasOwnProperty.call(llm, key)) {
      delete llm[key]
    }
  }
  for (const key of ['streamWithRegistration', 'adapterStream'] as const) {
    const prototypeMethod = prototype?.[key]
    const base: unknown = typeof prototypeMethod === 'function' ? prototypeMethod : llm[key]
    if (typeof base !== 'function') continue
    let dispatch = base as PatchedDispatch
    // 实例自有的方法（测试替身等）继续沿标记链回溯，避免层层包裹。
    while (dispatch.__desensitizeOriginal !== undefined) dispatch = dispatch.__desensitizeOriginal
    const own = typeof prototypeMethod !== 'function'
    const patched: PatchedDispatch = function patchedDispatch(
      this: unknown,
      options: unknown,
      prepared?: unknown,
    ): unknown {
      return dispatch.call(this, mask(options), prepared)
    }
    patched.__desensitizeOriginal = dispatch
    llm[key] = patched
    const entry = {
      dispose(): void {
        if (llm[key] !== patched) return
        if (own) llm[key] = dispatch
        else delete llm[key]
      },
    }
    dispatchPatches.set(llm, entry)
    return () => {
      if (dispatchPatches.get(llm) !== entry) return
      entry.dispose()
      dispatchPatches.delete(llm)
    }
  }
  throw new Error(
    'desensitize: this DSH version exposes neither "adapterStream" nor "streamWithRegistration" on the llm service; masking cannot be installed',
  )
}
