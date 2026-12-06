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

const MAPPING_VERSION = 1
const DEFAULT_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz'

/** 新建敏感清单时写入的注释模板。 */
const SENSITIVE_TEMPLATE = `# dsh-desensitize 敏感清单
# 每行一个必须脱敏的字符串；每次模型调用前，所有出现处都会被替换。
# 以 "#" 开头的行是注释。
# 可在字符串前用 "类型<TAB>" 指定标记类型，例如：
#   密码<TAB>correct horse battery staple
# 未指定类型时会自动推断（密码/地址/邮箱/电话/身份证/银行卡/路径/敏感）。
`

/** 默认配置值；均可在 cordis.patch.yml 中覆盖。 */
export const DEFAULTS = Object.freeze({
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
const TYPE_PATTERNS = [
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
const CONFIG_KEYS = new Set([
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

/** 从 harness 主目录或用户主目录解析默认数据目录。 */
export function defaultDataDir(env = process.env) {
  const home = typeof env.DSH_HOME === 'string' ? env.DSH_HOME.trim() : ''
  return path.join(home.length > 0 ? home : path.join(os.homedir(), '.dsh'), 'desensitize')
}

/** 解析两个默认文件路径；用作 schema 默认值和兜底值。 */
export function defaultFilePaths(env = process.env) {
  const dir = defaultDataDir(env)
  return {
    sensitiveListPath: path.join(dir, 'sensitive.txt'),
    mappingPath: path.join(dir, 'mapping.json'),
  }
}

/** 解析默认日志文件路径。 */
export function defaultLogPath(env = process.env) {
  return path.join(defaultDataDir(env), 'desensitize.log')
}

/** 展开开头的 `~`，并把配置路径解析为绝对路径。 */
export function resolveConfiguredPath(value, baseDir) {
  const raw = typeof value === 'string' ? value.trim() : ''
  if (raw.length === 0) return ''
  const expanded =
    raw === '~' ? os.homedir() : raw.startsWith('~/') ? path.join(os.homedir(), raw.slice(2)) : raw
  return path.isAbsolute(expanded) ? path.normalize(expanded) : path.resolve(baseDir, expanded)
}

/** 把 Loader 的实时配置引用替换为当前普通值。 */
export function plainConfig(raw) {
  const source = raw === undefined || raw === null ? {} : raw
  const plain = {}
  for (const [key, value] of Object.entries(source)) {
    plain[key] = value !== null && typeof value === 'object' && typeof value.get === 'function' ? value.get() : value
  }
  return plain
}

function readString(value, field, fallback) {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'string') throw new Error(`desensitize: config "${field}" must be a string`)
  return value
}

function readBoolean(value, field, fallback) {
  if (value === undefined || value === null) return fallback
  if (typeof value !== 'boolean') throw new Error(`desensitize: config "${field}" must be a boolean`)
  return value
}

function readPositiveInteger(value, field, fallback, max) {
  if (value === undefined || value === null) return fallback
  if (!Number.isSafeInteger(value) || value < 1 || value > max) {
    throw new Error(`desensitize: config "${field}" must be an integer between 1 and ${max}`)
  }
  return value
}

/**
 * 校验插件配置行，并把两个文件路径解析为绝对路径。
 * 值可能是普通值，也可能是 Loader 传入的 volatile 实时引用。
 * @param raw - Loader 行的 `config` 对象。
 * @returns 规范化后的设置。
 */
export function normalizeSettings(raw) {
  const source = plainConfig(raw)
  if (typeof source !== 'object' || Array.isArray(source)) {
    throw new Error('desensitize: config must be an object')
  }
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
export function classifyType(value, defaultType = DEFAULTS.defaultType) {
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
export function parseSensitiveList(text, defaultType = DEFAULTS.defaultType) {
  const entries = []
  const warnings = []
  const seen = new Set()
  for (const [index, line] of String(text).split(/\r?\n/).entries()) {
    const trimmed = line.trim()
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue
    const tab = line.indexOf('\t')
    const type = tab < 0 ? '' : line.slice(0, tab).trim()
    const value = (tab < 0 ? line : line.slice(tab + 1)).trim()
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
function maskJsonValue(value, maskText, state) {
  if (typeof value === 'string') {
    const masked = maskText(value)
    if (masked !== value) state.changed = true
    return masked
  }
  if (Array.isArray(value)) {
    let changed = false
    const next = value.map((item) => {
      const masked = maskJsonValue(item, maskText, state)
      if (masked !== item) changed = true
      return masked
    })
    return changed ? next : value
  }
  if (value !== null && typeof value === 'object') {
    let next = value
    for (const [key, item] of Object.entries(value)) {
      const masked = maskJsonValue(item, maskText, state)
      if (masked !== item) {
        if (next === value) next = { ...value }
        next[key] = masked
      }
    }
    return next
  }
  return value
}

/** 确保日志文件存在并收紧为仅本人可读写。 */
function ensureLogFile(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
  if (!fs.existsSync(file)) {
    fs.writeFileSync(file, '', { encoding: 'utf8', mode: 0o600 })
  }
  fs.chmodSync(file, 0o600)
}

/** 截断超长文本，保持日志行仍是合法 JSON。 */
function capText(value, max) {
  if (typeof value !== 'string' || value.length <= max) return value
  return `${value.slice(0, max)}\n…[截断 ${value.length - max} 字符]`
}

/** 截断消息中的长文本字段，保留其余结构。 */
function capMessages(messages, max) {
  if (!Array.isArray(messages)) return messages
  return messages.map((message) => {
    if (message === null || typeof message !== 'object' || !Array.isArray(message.content)) return message
    return {
      ...message,
      content: message.content.map((block) => {
        if (block === null || typeof block !== 'object') return block
        if (block.type === 'text' || block.type === 'reasoning') return { ...block, text: capText(block.text, max) }
        if (block.type === 'tool-call') return { ...block, arguments: capText(block.arguments, max) }
        return block
      }),
    }
  })
}

/** 把一次响应的可读输出整理成日志字段。 */
function responseOutput(snapshot, max) {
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
export function createStreamCollector() {
  const textBlocks = new Map()
  const reasoningBlocks = new Map()
  const calls = new Map()
  let finish
  let usage
  return {
    push(chunk) {
      if (chunk === null || typeof chunk !== 'object') return
      switch (chunk.type) {
        case 'text-delta':
          textBlocks.set(chunk.index, (textBlocks.get(chunk.index) ?? '') + chunk.text)
          break
        case 'reasoning-delta':
          reasoningBlocks.set(chunk.index, (reasoningBlocks.get(chunk.index) ?? '') + chunk.text)
          break
        case 'tool-call-delta': {
          const call = calls.get(chunk.index) ?? { id: chunk.id, name: '', arguments: '' }
          call.id = chunk.id
          if (chunk.name) call.name = chunk.name
          call.arguments += chunk.argumentsDelta
          calls.set(chunk.index, call)
          break
        }
        case 'block-end': {
          const block = chunk.block
          if (block !== null && typeof block === 'object' && block.type === 'text') {
            textBlocks.set(chunk.index, block.text)
          } else if (block !== null && typeof block === 'object' && block.type === 'reasoning') {
            reasoningBlocks.set(chunk.index, block.text)
          } else if (block !== null && typeof block === 'object' && block.type === 'tool-call') {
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
    snapshot() {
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
export async function* createTeeStream(source, onChunk, onDone) {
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
  /**
   * @param settings - 由 {@link normalizeSettings} 规范化后的设置。
   * @param logger - 可选日志器，提供 `info`、`warn`、`error`。
   */
  constructor(settings, logger) {
    this.settings = settings
    this.logger = logger
    this.enabled = false
    /** 标记条目（当前与历史），按文件顺序排列。 */
    this.mappingEntries = []
    /** `真实内容 -> 映射条目`，用于脱敏。 */
    this.byValue = new Map()
    /** `小写 token -> 映射条目`，用于还原。 */
    this.byToken = new Map()
    this.regex = null
    /** 弱引用缓存：同一份历史在每个映射版本下只计算一次。 */
    this.messageCache = new WeakMap()
    this.reloadTimer = null
    this.watching = false
    /** 当前清单中的敏感字符串数量。 */
    this.entryCount = -1
    /** 上次日志写入失败的文本，用于避免重复刷屏。 */
    this.logFailure = ''
    this.maskMatch = (match) => this.byValue.get(match)?.marker ?? match
  }

  /** 加载两个文件、分配 token，并开始监听修改。 */
  start() {
    this.ensureSensitiveFile()
    this.reload()
    this.watch()
  }

  /** 停止监听文件并取消待执行的重载。 */
  stop() {
    if (this.reloadTimer !== null) {
      clearTimeout(this.reloadTimer)
      this.reloadTimer = null
    }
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
  rebind(next) {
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
  ensureSensitiveFile() {
    const file = this.settings.sensitiveListPath
    if (fs.existsSync(file)) return
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    fs.writeFileSync(file, SENSITIVE_TEMPLATE, { encoding: 'utf8', mode: 0o600 })
    fs.chmodSync(file, 0o600)
    this.report('info', `created an empty sensitive list at ${file}`)
  }

  /** 轮询监听两个配置文件；修改后无需重启即可重载。 */
  watch() {
    if (this.watching) return
    this.watching = true
    const interval = Math.max(200, this.settings.reloadIntervalMs)
    const onChange = () => this.scheduleReload()
    fs.watchFile(this.settings.sensitiveListPath, { interval, persistent: false }, onChange)
    fs.watchFile(this.settings.mappingPath, { interval, persistent: false }, onChange)
  }

  /** 对重载去抖，避免一次保存触发多次读取。 */
  scheduleReload() {
    if (this.reloadTimer !== null) return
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

  /** 重新读取两个文件并重建全部派生索引。 */
  reload() {
    const sensitiveText = fs.readFileSync(this.settings.sensitiveListPath, 'utf8')
    const { entries, warnings } = parseSensitiveList(sensitiveText, this.settings.defaultType)
    for (const warning of warnings) this.report('warn', warning)
    const mapping = this.readMapping()
    const byValue = new Map()
    const byToken = new Map()
    for (const entry of mapping.entries) {
      if (byValue.has(entry.value)) {
        this.report('warn', `mapping: duplicate value ignored for token ${entry.token}`)
        continue
      }
      byValue.set(entry.value, entry)
      byToken.set(entry.token.toLowerCase(), entry)
    }
    let dirty = false
    for (const secret of entries) {
      if (byValue.has(secret.value)) continue
      const entry = this.createEntry(secret.type, secret.value, byToken)
      mapping.entries.push(entry)
      byValue.set(entry.value, entry)
      byToken.set(entry.token.toLowerCase(), entry)
      dirty = true
    }
    if (dirty) this.writeMapping(mapping)
    this.mappingEntries = mapping.entries
    this.byValue = byValue
    this.byToken = byToken
    this.regex = this.buildRegex(entries)
    this.messageCache = new WeakMap()
    this.enabled = true
    const count = entries.length
    if (count !== this.entryCount) {
      this.entryCount = count
      if (count === 0) this.report('warn', 'sensitive list has no entries; nothing will be masked')
      else this.report('info', `loaded ${count} sensitive ${count === 1 ? 'literal' : 'literals'}`)
    }
  }

  /** 读取映射文件；已有文件无法读取时直接报错。 */
  readMapping() {
    const file = this.settings.mappingPath
    if (!fs.existsSync(file)) return { version: MAPPING_VERSION, entries: [] }
    let parsed
    try {
      parsed = JSON.parse(fs.readFileSync(file, 'utf8'))
    } catch (error) {
      throw new Error(
        `cannot parse mapping file ${file} (${String(error)}); fix or remove it, then reload the plugin`,
      )
    }
    if (parsed === null || typeof parsed !== 'object' || !Array.isArray(parsed.entries)) {
      throw new Error(`mapping file ${file} must be an object with an "entries" array`)
    }
    if (parsed.version !== undefined && parsed.version !== MAPPING_VERSION) {
      this.report('warn', `mapping file version ${String(parsed.version)} is not ${MAPPING_VERSION}; reading it anyway`)
    }
    const entries = []
    const tokens = new Set()
    for (const [index, raw] of parsed.entries.entries()) {
      if (raw === null || typeof raw !== 'object') {
        this.report('warn', `mapping entry ${index + 1} ignored: not an object`)
        continue
      }
      if (typeof raw.token !== 'string' || raw.token.length === 0) {
        this.report('warn', `mapping entry ${index + 1} ignored: missing "token"`)
        continue
      }
      if (typeof raw.value !== 'string' || raw.value.length === 0) {
        this.report('warn', `mapping entry ${index + 1} ignored: missing "value"`)
        continue
      }
      const token = raw.token
      if (tokens.has(token.toLowerCase())) {
        this.report('warn', `mapping entry ${index + 1} ignored: duplicate token ${token}`)
        continue
      }
      tokens.add(token.toLowerCase())
      const type = typeof raw.type === 'string' && raw.type.length > 0 ? raw.type : this.settings.defaultType
      entries.push({ type, token, value: raw.value, marker: this.renderMarker(type, token) })
    }
    return { version: MAPPING_VERSION, entries }
  }

  /** 原子写入映射文件，避免崩溃时留下半截文件。 */
  writeMapping(mapping) {
    const file = this.settings.mappingPath
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    const entries = mapping.entries.map(({ type, token, value }) => ({ type, token, value }))
    const body = JSON.stringify({ version: MAPPING_VERSION, entries }, null, 2) + '\n'
    const temporary = `${file}.${process.pid}.tmp`
    fs.writeFileSync(temporary, body, { encoding: 'utf8', mode: 0o600 })
    fs.renameSync(temporary, file)
    fs.chmodSync(file, 0o600)
  }

  /** 生成一个未被现有标记使用的 token。 */
  createEntry(type, value, byToken) {
    const { tokenAlphabet, tokenLength } = this.settings
    let token
    do {
      token = ''
      for (let i = 0; i < tokenLength; i += 1) token += tokenAlphabet[randomInt(tokenAlphabet.length)]
    } while (byToken.has(token.toLowerCase()))
    return { type, token, value, marker: this.renderMarker(type, token) }
  }

  /** 按类型与 token 渲染精确的标记文本。 */
  renderMarker(type, token) {
    return `${this.settings.prefix}${type}-${token}${this.settings.suffix}`
  }

  /** 用当前敏感清单构建“最长优先”的字面量正则。 */
  buildRegex(entries) {
    if (entries.length === 0) return null
    const values = [...entries]
      .map((entry) => entry.value)
      .sort((left, right) => right.length - left.length)
      .map((value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    return new RegExp(values.join('|'), 'g')
  }

  /**
   * 记录一次发往模型的请求：先写“过滤前”（原文），再写“过滤后”（标记）。
   * 两条日志共用同一个 `id`，用 `phase` / `tag` / `label` 区分。
   */
  logRequest(options, masked, id) {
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
  logResponse(meta, raw, restored) {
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
      `response #${meta?.id ?? '?'} BEFORE_RESPONSE chars=${(raw?.text ?? '').length} toolCalls=${(raw?.toolCalls ?? []).length}`,
    )
    this.report(
      'info',
      `response #${meta?.id ?? '?'} AFTER_RESPONSE chars=${(restored?.text ?? '').length} toolCalls=${(restored?.toolCalls ?? []).length}`,
    )
  }

  /** 追加一行 JSON 日志；失败只告警，不影响脱敏。 */
  writeLog(entry) {
    if (!this.settings.logging) return
    const file = this.settings.logPath
    try {
      ensureLogFile(file)
      let line = JSON.stringify(entry)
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
          const candidate = JSON.stringify({ ...envelope, preview: line.slice(0, previewLength) })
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
  report(level, message) {
    const line = `desensitize: ${message}`
    const logger = this.logger
    if (logger !== undefined && logger !== null && typeof logger[level] === 'function') {
      logger[level](line)
      return
    }
    if (level === 'error') console.error(line)
    else if (level === 'warn') console.warn(line)
    else console.info(line)
  }

  /** 对一个字符串脱敏；已处于标记内部的文本会跳过。 */
  maskText(text) {
    if (this.regex === null || typeof text !== 'string' || text.length === 0) return text
    const { prefix, suffix } = this.settings
    if (!text.includes(prefix)) return text.replace(this.regex, this.maskMatch)
    let out = ''
    let index = 0
    for (;;) {
      const start = text.indexOf(prefix, index)
      if (start < 0) return out + text.slice(index).replace(this.regex, this.maskMatch)
      out += text.slice(index, start).replace(this.regex, this.maskMatch)
      const end = text.indexOf(suffix, start + prefix.length)
      if (end < 0) return out + text.slice(start).replace(this.regex, this.maskMatch)
      out += text.slice(start, end + suffix.length)
      index = end + suffix.length
    }
  }

  /** 脱敏工具调用参数 JSON，不改变其结构。 */
  maskToolArguments(raw) {
    if (this.regex === null || typeof raw !== 'string' || (!raw.includes('{') && !raw.includes('['))) {
      return this.maskText(raw)
    }
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      return this.maskText(raw)
    }
    const masked = maskJsonValue(parsed, (value) => this.maskText(value), { changed: false })
    return masked === parsed ? raw : JSON.stringify(masked)
  }

  /** 脱敏一个内容块；没有变化时返回同一引用。 */
  maskBlock(block) {
    if (block === null || typeof block !== 'object') return block
    if (block.type === 'text') {
      const text = this.maskText(block.text)
      return text === block.text ? block : { ...block, text }
    }
    if (block.type === 'reasoning' && this.settings.maskReasoningText) {
      const text = this.maskText(block.text)
      return text === block.text ? block : { ...block, text }
    }
    if (block.type === 'tool-call' && this.settings.maskToolArguments) {
      const args = this.maskToolArguments(block.arguments)
      return args === block.arguments ? block : { ...block, arguments: args }
    }
    return block
  }

  /** 脱敏一条消息；对未变化的冻结消息复用缓存。 */
  maskMessage(message) {
    if (message === null || typeof message !== 'object' || !Array.isArray(message.content)) return message
    const cached = this.messageCache.get(message)
    if (cached !== undefined) return cached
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
  maskRequest(options) {
    if (!this.enabled || this.regex === null) return options
    if (options === null || typeof options !== 'object') return options
    let messages = options.messages
    if (Array.isArray(messages)) {
      let changed = false
      const masked = messages.map((message) => {
        const next = this.maskMessage(message)
        if (next !== message) changed = true
        return next
      })
      if (changed) messages = masked
    }
    let system = options.system
    if (typeof system === 'string') system = this.maskText(system)
    if (messages === options.messages && system === options.system) return options
    return { ...options, messages, ...(system === options.system ? {} : { system }) }
  }

  /** 把标记主体（`类型-token`）解析为真实内容。 */
  lookupToken(body) {
    const separator = body.lastIndexOf('-')
    if (separator < 0) return undefined
    const token = body.slice(separator + 1).trim().toLowerCase()
    return token.length === 0 ? undefined : this.byToken.get(token)?.value
  }

  /**
   * 还原一个完整字符串；未闭合或未知的标记保持原样。
   * @param text - 一整段消息文本。
   */
  restoreText(text) {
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
  restorePart(pending, delta, final) {
    const { prefix, suffix } = this.settings
    const text = pending + delta
    let out = ''
    let index = 0
    for (;;) {
      const start = text.indexOf(prefix, index)
      if (start < 0) {
        const keep = final ? 0 : this.partialPrefixLength(text, index)
        return { text: out + text.slice(index, text.length - keep), pending: keep === 0 ? '' : text.slice(text.length - keep) }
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
  partialPrefixLength(text, from) {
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
export async function* createRestoreStream(source, desensitizer, settings) {
  /** `索引 -> { text, kind, chunk }`，用于可能被分片截断的标记。 */
  const pending = new Map()
  const flush = (key) => {
    const entry = pending.get(key)
    if (entry === undefined) return undefined
    pending.delete(key)
    const text = desensitizer.restorePart(entry.text, '', true).text
    return text.length === 0 ? undefined : { ...entry, text }
  }
  const flushAsChunk = (entry) => {
    if (entry.kind === 'tool') {
      return { ...entry.chunk, argumentsDelta: entry.text }
    }
    return { type: entry.kind === 'reasoning' ? 'reasoning-delta' : 'text-delta', index: entry.index, text: entry.text }
  }
  for await (const chunk of source) {
    switch (chunk.type) {
      case 'text-delta':
      case 'reasoning-delta': {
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
        const flushed = flush(chunk.index) ?? flush(`tool:${chunk.index}`)
        if (flushed !== undefined) yield flushAsChunk(flushed)
        let block = chunk.block
        if (block !== null && typeof block === 'object') {
          if (block.type === 'text' && settings.restoreAssistantText) {
            const text = desensitizer.restoreText(block.text)
            if (text !== block.text) block = { ...block, text }
          } else if (block.type === 'reasoning' && settings.restoreReasoningText) {
            const text = desensitizer.restoreText(block.text)
            if (text !== block.text) block = { ...block, text }
          } else if (block.type === 'tool-call' && settings.restoreToolArguments) {
            const argumentsText = desensitizer.restoreText(block.arguments)
            if (argumentsText !== block.arguments) block = { ...block, arguments: argumentsText }
          }
        }
        yield block === chunk.block ? chunk : { ...chunk, block }
        break
      }
      case 'finish': {
        for (const [key, entry] of [...pending.entries()]) {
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

/** 每个 llm 实例当前安装的补丁，保证热重载不会叠加多层。 */
const dispatchPatches = new WeakMap()

/**
 * 在适配器边界脱敏每个请求。`adapterStream` 在 `llm/stream` waterfall
 * 之后运行，看到的是提供方将收到的精确请求；因此在这里脱敏既能保持
 * 请求对象（及其循环标识）对其他监听器不变，又能让模型只收到标记。
 * @param llm - 已挂载的 `LlmRuntime` 服务。
 * @param mask - 同步请求变换函数。
 * @returns 恢复原方法的清理函数。
 */
export function patchDispatch(llm, mask) {
  if (llm === null || typeof llm !== 'object') throw new Error('desensitize: the llm service is unavailable')
  // 热重载时可能残留旧版本的补丁（甚至没有标记属性的旧闭包）。
  // 这些补丁都是实例自有属性；先删掉它们，露出原型上的真实方法。
  const previous = dispatchPatches.get(llm)
  if (previous !== undefined) previous.dispose()
  const prototype = Object.getPrototypeOf(llm)
  for (const key of ['adapterStream', 'streamWithRegistration']) {
    if (typeof prototype?.[key] === 'function' && Object.prototype.hasOwnProperty.call(llm, key)) {
      delete llm[key]
    }
  }
  for (const key of ['adapterStream', 'streamWithRegistration']) {
    let base = typeof prototype?.[key] === 'function' ? prototype[key] : llm[key]
    if (typeof base !== 'function') continue
    // 实例自有的方法（测试替身等）继续沿标记链回溯，避免层层包裹。
    while (typeof base === 'function' && base.__desensitizeOriginal !== undefined) {
      base = base.__desensitizeOriginal
    }
    const own = typeof prototype?.[key] !== 'function'
    const patched = function patchedDispatch(options, prepared) {
      return base.call(this, mask(options), prepared)
    }
    patched.__desensitizeOriginal = base
    llm[key] = patched
    const entry = {
      dispose() {
        if (llm[key] !== patched) return
        if (own) llm[key] = base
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
