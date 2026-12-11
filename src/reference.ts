/**
 * `@file:` 引用的指纹规则：首尾行锚点、流式 hash 与候选匹配。
 *
 * 这里不保存文件全文：扫描文件时只保留开头若干非空行、末行和 hash；
 * 请求匹配时先用首尾行定位候选，再用区间 hash 确认是否为同一内容。
 * @module dsh-desensitize/reference
 */
import fs from 'node:fs'
import { createHash } from 'node:crypto'

/** 规则最多保存的开头非空行数。 */
export const MAX_PREFIX_LINES = 8
/** 每个文本片段对单条规则最多检查的候选数。 */
export const MAX_REFERENCE_CANDIDATES = 256

/** 引用文件的 stat 缓存。 */
export interface ReferencePathMeta {
  size: number
  mtimeMs: number
}

/** `references.json` 中的一条文件指纹规则。 */
export interface ReferenceRule {
  paths: string[]
  type: string
  token: string | null
  separator: string
  prefix: string[]
  prefixCount: number
  suffix: string[]
  fileHash: string
  rangeHash: string
  startOffset: number
  endOffset: number
  chars: number
  bytes: number
  pathMeta: Record<string, ReferencePathMeta>
  /** 文件使用了混合换行符；仅用于告警。 */
  mixedLineEndings?: boolean
}

/** 扫描结果：规则构造所需的全部指纹信息。 */
export interface ReferenceScan {
  separator: string
  prefix: string[]
  prefixOffsets: number[]
  prefixCharOffsets: number[]
  suffix: string[]
  endOffset: number
  endChar: number
  fileHash: string
  size: number
  mtimeMs: number
  mixedLineEndings: boolean
}

/** 从某个 prefixCount 起点到末行的区间信息。 */
export interface ReferenceRange {
  startOffset: number
  endOffset: number
  chars: number
  bytes: number
  rangeHash: string
}

/** 请求文本中已经过 hash 校验的候选区间。 */
export interface ReferenceSpan {
  start: number
  end: number
}

/** 候选区间内再截取时的保护上限（防止误读到超大文本）。 */
const CHUNK_SIZE = 64 * 1024

/** 计算字符串或 Buffer 的 SHA-256。 */
export function sha256(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex')
}

/**
 * 分块扫描引用文件。
 *
 * 不调用 `readFileSync`：第一遍计算整文件 hash、收集首尾非空行和字节偏移；
 * 第二遍由 {@link referenceRange} 只读取锚点区间计算区间 hash。
 * @param file - 已解析的绝对路径。
 * @returns 首尾行、偏移和整文件 hash。
 */
export function scanReferenceFile(file: string): ReferenceScan {
  const stat = fs.statSync(file)
  if (!stat.isFile()) throw new Error(`sensitive reference is not a file: ${file}`)
  const fd = fs.openSync(file, 'r')
  try {
    const buffer = Buffer.allocUnsafe(CHUNK_SIZE)
    const whole = createHash('sha256')
    let carry = Buffer.alloc(0)
    let readOffset = 0
    let charOffset = 0
    let separator: string | undefined
    let mixedLineEndings = false
    const prefix: string[] = []
    const prefixOffsets: number[] = []
    const prefixCharOffsets: number[] = []
    let suffix: string[] = []
    let endOffset = 0
    let endChar = 0
    let sawNonEmpty = false

    const processLine = (lineBytes: Buffer, lineStart: number, hasNewline: boolean): void => {
      let content = lineBytes
      let lineSeparator = ''
      if (hasNewline) {
        if (content.length > 0 && content[content.length - 1] === 13) {
          content = content.subarray(0, content.length - 1)
          lineSeparator = '\r\n'
        } else {
          lineSeparator = '\n'
        }
        if (separator === undefined) separator = lineSeparator
        else if (separator !== lineSeparator) mixedLineEndings = true
      }
      const text = content.toString('utf8')
      const lineStartChar = charOffset
      const lineEndChar = lineStartChar + text.length
      charOffset = lineEndChar + lineSeparator.length
      if (text.trim().length === 0) return
      sawNonEmpty = true
      if (prefix.length < MAX_PREFIX_LINES) {
        prefix.push(text)
        prefixOffsets.push(lineStart)
        prefixCharOffsets.push(lineStartChar)
      }
      suffix = [text]
      endOffset = lineStart + content.length
      endChar = lineEndChar
    }

    for (;;) {
      const read = fs.readSync(fd, buffer, 0, buffer.length, null)
      if (read === 0) break
      whole.update(buffer.subarray(0, read))
      const dataStart = readOffset - carry.length
      const data = carry.length === 0
        ? buffer.subarray(0, read)
        : Buffer.concat([carry, buffer.subarray(0, read)])
      let lineStartInData = 0
      let newline = -1
      while ((newline = data.indexOf(10, lineStartInData)) >= 0) {
        processLine(data.subarray(lineStartInData, newline), dataStart + lineStartInData, true)
        lineStartInData = newline + 1
      }
      carry = Buffer.from(data.subarray(lineStartInData))
      readOffset += read
    }
    if (carry.length > 0) processLine(carry, readOffset - carry.length, false)
    if (!sawNonEmpty) throw new Error(`sensitive reference has no non-empty lines: ${file}`)
    return {
      separator: separator ?? '\n',
      prefix,
      prefixOffsets,
      prefixCharOffsets,
      suffix,
      endOffset,
      endChar,
      fileHash: whole.digest('hex'),
      size: stat.size,
      mtimeMs: stat.mtimeMs,
      mixedLineEndings,
    }
  } finally {
    fs.closeSync(fd)
  }
}

/** 计算文件中 `[start, end)` 字节区间的 SHA-256。 */
export function hashFileRange(file: string, start: number, end: number): string {
  if (end <= start) return sha256(Buffer.alloc(0))
  const fd = fs.openSync(file, 'r')
  try {
    const buffer = Buffer.allocUnsafe(CHUNK_SIZE)
    const hash = createHash('sha256')
    let position = start
    while (position < end) {
      const length = Math.min(buffer.length, end - position)
      const read = fs.readSync(fd, buffer, 0, length, position)
      if (read === 0) throw new Error(`sensitive reference ended before its recorded range: ${file}`)
      hash.update(buffer.subarray(0, read))
      position += read
    }
    return hash.digest('hex')
  } finally {
    fs.closeSync(fd)
  }
}

/** 读取文件中 `[start, end)` 字节区间并计算 hash；仅还原时使用。 */
export function readFileRange(file: string, start: number, end: number): { text: string; hash: string } {
  if (end <= start) return { text: '', hash: sha256(Buffer.alloc(0)) }
  const fd = fs.openSync(file, 'r')
  try {
    const buffer = Buffer.allocUnsafe(end - start)
    let readTotal = 0
    while (readTotal < buffer.length) {
      const read = fs.readSync(fd, buffer, readTotal, buffer.length - readTotal, start + readTotal)
      if (read === 0) throw new Error(`sensitive reference ended before its recorded range: ${file}`)
      readTotal += read
    }
    return { text: buffer.toString('utf8'), hash: sha256(buffer) }
  } finally {
    fs.closeSync(fd)
  }
}

/**
 * 从扫描结果构造规则区间。
 *
 * 无论 prefixCount 增加到几行，候选区间始终从“第一个开头行”到“末行”：
 * 增加开头行只提高规则的特异性，不改变被替换的内容范围。
 */
export function referenceRange(file: string, scan: ReferenceScan): ReferenceRange {
  const startOffset = scan.prefixOffsets[0] ?? 0
  const startChar = scan.prefixCharOffsets[0] ?? 0
  return {
    startOffset,
    endOffset: scan.endOffset,
    chars: scan.endChar - startChar,
    bytes: scan.endOffset - startOffset,
    rangeHash: hashFileRange(file, startOffset, scan.endOffset),
  }
}

/** 规则签名：分隔符、当前开头行、末行共同决定一条规则。 */
export function referenceSignature(
  separator: string,
  prefix: readonly string[],
  suffix: readonly string[],
  count: number,
): string {
  return JSON.stringify([separator, prefix.slice(0, count), suffix])
}

/**
 * 在文本中寻找一条规则的、经过 hash 校验的候选区间。
 *
 * 候选长度由规则固定；找到开头锚点后直接截取该长度，再用末行、
 * 字节长度和区间 hash 共同确认。这样单行文件（首行即末行）也能匹配。
 * @param text - 未被标记占用的文本片段。
 * @param rule - 已注册的规则。
 * @param maxCandidates - 本片段最多检查的候选数。
 * @returns 非重叠候选区间，按出现位置排序。
 */
export function findReferenceMatches(
  text: string,
  rule: ReferenceRule,
  maxCandidates: number = MAX_REFERENCE_CANDIDATES,
): ReferenceSpan[] {
  const count = Math.max(1, Math.min(rule.prefixCount, rule.prefix.length))
  const prefix = rule.prefix.slice(0, count).join(rule.separator)
  const suffix = rule.suffix.join(rule.separator)
  if (prefix.length === 0 || suffix.length === 0 || rule.chars <= 0) return []
  const spans: ReferenceSpan[] = []
  let from = 0
  let checked = 0
  while (checked < maxCandidates) {
    const start = text.indexOf(prefix, from)
    if (start < 0) break
    checked += 1
    const end = start + rule.chars
    const candidate = text.slice(start, end)
    if (
      candidate.length === rule.chars &&
      candidate.endsWith(suffix) &&
      Buffer.byteLength(candidate) === rule.bytes &&
      sha256(candidate) === rule.rangeHash
    ) {
      spans.push({ start, end })
      from = end
      continue
    }
    from = start + 1
  }
  return spans
}
