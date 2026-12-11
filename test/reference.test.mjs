import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import {
  findReferenceMatches,
  hashFileRange,
  readFileRange,
  referenceRange,
  referenceSignature,
  scanReferenceFile,
  sha256,
} from '../dist/reference.js'
import { makeFixture } from './helpers.mjs'

/** 用扫描结果构造一条规则，供匹配测试使用。 */
function ruleFor(file, scan, overrides = {}) {
  const range = referenceRange(file, scan)
  return {
    paths: [file],
    type: '密码',
    token: null,
    separator: scan.separator,
    prefix: scan.prefix,
    prefixCount: 1,
    suffix: scan.suffix,
    fileHash: scan.fileHash,
    ...range,
    pathMeta: {},
    ...overrides,
  }
}

test('scanReferenceFile: 首尾非空行、偏移与整文件 hash', (t) => {
  const fixture = makeFixture(t, { files: { 'secret.txt': 'first\n\nsecond\n' } })
  const file = fixture.path('secret.txt')
  const scan = scanReferenceFile(file)
  const text = fs.readFileSync(file, 'utf8')
  assert.deepEqual(scan.prefix, ['first', 'second'])
  assert.deepEqual(scan.suffix, ['second'])
  assert.equal(scan.separator, '\n')
  assert.equal(scan.endOffset, text.indexOf('second') + 'second'.length)
  assert.equal(scan.endChar, text.indexOf('second') + 'second'.length)
  assert.equal(scan.fileHash, sha256(text))
  assert.equal(scan.mixedLineEndings, false)

  const range = referenceRange(file, scan)
  assert.equal(range.startOffset, 0)
  assert.equal(range.endOffset, scan.endOffset)
  assert.equal(range.chars, 'first\n\nsecond'.length)
  assert.equal(range.bytes, Buffer.byteLength('first\n\nsecond'))
  assert.equal(range.rangeHash, sha256('first\n\nsecond'))
})

test('scanReferenceFile: CRLF 不把 \\r 留在锚点里', (t) => {
  const fixture = makeFixture(t, { files: { 'crlf.txt': 'first\r\nsecond\r\n' } })
  const file = fixture.path('crlf.txt')
  const scan = scanReferenceFile(file)
  assert.deepEqual(scan.prefix, ['first', 'second'])
  assert.deepEqual(scan.suffix, ['second'])
  assert.equal(scan.separator, '\r\n')
  assert.equal(scan.mixedLineEndings, false)
  const range = referenceRange(file, scan)
  assert.equal(range.rangeHash, sha256('first\r\nsecond'))
})

test('referenceRange: 首尾空行不进入匹配区间', (t) => {
  const content = '\n \nfirst\nsecond\n\n'
  const fixture = makeFixture(t, { files: { f: content } })
  const file = fixture.path('f')
  const scan = scanReferenceFile(file)
  const range = referenceRange(file, scan)
  assert.deepEqual(scan.prefix, ['first', 'second'])
  assert.deepEqual(scan.suffix, ['second'])
  assert.equal(range.startOffset, content.indexOf('first'))
  assert.equal(range.endOffset, content.indexOf('second') + 'second'.length)
  assert.equal(range.chars, 'first\nsecond'.length)
  assert.equal(range.bytes, Buffer.byteLength('first\nsecond'))
  assert.equal(range.rangeHash, sha256('first\nsecond'))
  assert.equal(readFileRange(file, range.startOffset, range.endOffset).text, 'first\nsecond')
})

test('scanReferenceFile: 单行文件与无结尾换行', (t) => {
  const fixture = makeFixture(t, { files: { 'one.txt': 'only-line' } })
  const file = fixture.path('one.txt')
  const scan = scanReferenceFile(file)
  assert.deepEqual(scan.prefix, ['only-line'])
  assert.deepEqual(scan.suffix, ['only-line'])
  assert.equal(scan.endOffset, 'only-line'.length)
  const range = referenceRange(file, scan)
  assert.equal(range.chars, 'only-line'.length)
  assert.equal(range.rangeHash, sha256('only-line'))
})

test('scanReferenceFile: 空文件/纯空白文件报错', (t) => {
  const fixture = makeFixture(t, { files: { empty: '', blank: '\n \n\t\n' } })
  assert.throws(() => scanReferenceFile(fixture.path('empty')), /no non-empty lines/)
  assert.throws(() => scanReferenceFile(fixture.path('blank')), /no non-empty lines/)
})

test('scanReferenceFile: 混合换行符被标记', (t) => {
  const fixture = makeFixture(t, { files: { mixed: 'a\r\nb\nc' } })
  const scan = scanReferenceFile(fixture.path('mixed'))
  assert.equal(scan.mixedLineEndings, true)
})

test('scanReferenceFile: 大文件仍只保存首尾行', (t) => {
  const lines = ['BEGIN']
  for (let index = 0; index < 2000; index += 1) lines.push(`L${index}-${'x'.repeat(80)}`)
  lines.push('END')
  const content = lines.join('\n') + '\n'
  const fixture = makeFixture(t, { files: { big: content } })
  const file = fixture.path('big')
  const scan = scanReferenceFile(file)
  assert.equal(scan.prefix.length, 8)
  assert.equal(scan.prefix[0], 'BEGIN')
  assert.deepEqual(scan.suffix, ['END'])
  assert.equal(scan.fileHash, sha256(content))
  assert.equal(scan.size, Buffer.byteLength(content))
})

test('referenceSignature: 开头行数不同则签名不同', () => {
  const prefix = ['A', 'B', 'C']
  const suffix = ['Z']
  const one = referenceSignature('\n', prefix, suffix, 1)
  const two = referenceSignature('\n', prefix, suffix, 2)
  assert.notEqual(one, two)
  assert.equal(two, referenceSignature('\n', prefix, suffix, 2))
})

test('findReferenceMatches: 多个出现位置、hash 不一致不匹配', (t) => {
  const body = 'BEGIN\nX\nEND'
  const fixture = makeFixture(t, { files: { key: body + '\n' } })
  const file = fixture.path('key')
  const rule = ruleFor(file, scanReferenceFile(file))
  const text = `a ${body} b ${body} c`
  const spans = findReferenceMatches(text, rule)
  assert.equal(spans.length, 2)
  assert.equal(text.slice(spans[0].start, spans[0].end), body)
  assert.equal(text.slice(spans[1].start, spans[1].end), body)

  const similar = 'BEGIN\nY\nEND'
  assert.deepEqual(findReferenceMatches(`a ${similar} b`, rule), [])
})

test('findReferenceMatches: 单行文件首尾行相同也能匹配', (t) => {
  const body = 'single-line-secret'
  const fixture = makeFixture(t, { files: { key: body } })
  const file = fixture.path('key')
  const rule = ruleFor(file, scanReferenceFile(file))
  const spans = findReferenceMatches(`a ${body} b ${body}`, rule)
  assert.equal(spans.length, 2)
  assert.equal(`a ${body} b ${body}`.slice(spans[0].start, spans[0].end), body)
})

test('findReferenceMatches: 规则 prefixCount 提升后使用更多开头行', (t) => {
  const body = 'BEGIN\nSAME\nAAA\nEND'
  const fixture = makeFixture(t, { files: { a: body + '\n' } })
  const file = fixture.path('a')
  const scan = scanReferenceFile(file)
  const one = ruleFor(file, scan, { prefixCount: 1 })
  const two = ruleFor(file, scan, { prefixCount: 2 })
  assert.equal(findReferenceMatches(`x ${body} y`, one).length, 1)
  assert.equal(findReferenceMatches(`x ${body} y`, two).length, 1)
  assert.equal(findReferenceMatches('x BEGIN\nNOPE\nEND y', two).length, 0)
})

test('hashFileRange/readFileRange: 与文件字节一致', (t) => {
  const content = 'alpha\nbeta\ngamma'
  const fixture = makeFixture(t, { files: { f: content } })
  const file = fixture.path('f')
  const range = { start: 6, end: 15 }
  const expected = content.slice(6, 15)
  assert.equal(hashFileRange(file, range.start, range.end), sha256(expected))
  const read = readFileRange(file, range.start, range.end)
  assert.equal(read.text, expected)
  assert.equal(read.hash, sha256(expected))
})
