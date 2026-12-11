import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { Desensitizer, normalizeSettings, parseSensitiveList, patchDispatch } from '../dist/core.js'
import { createEngine, makeFixture, quietLogger, readJson, request, textOf } from './helpers.mjs'

const MARKER = /#脱敏#/

test('parseSensitiveList: 注释、类型、去重与 @file 引用', () => {
  const parsed = parseSensitiveList(
    '# comment\n  alpha  \n密码\tbeta\nalpha\n@file:key.pem\n密码\t@file:/abs/other.pem\n@@file:literal\n',
  )
  assert.deepEqual(parsed.entries, [
    { type: '敏感', value: 'alpha' },
    { type: '密码', value: 'beta' },
    { type: '', value: '', file: 'key.pem' },
    { type: '密码', value: '', file: '/abs/other.pem' },
    { type: '密码', value: '@file:literal' },
  ])
  assert.ok(parsed.warnings.some((warning) => warning.includes('duplicate value')))
})

test('parseSensitiveList: 重复/空的 @file 引用被忽略', () => {
  const parsed = parseSensitiveList('@file:a\n@file:a\n@file:   \n')
  assert.equal(parsed.entries.length, 1)
  assert.equal(parsed.entries[0].file, 'a')
  assert.equal(parsed.warnings.some((warning) => warning.includes('duplicate file reference')), true)
  assert.equal(parsed.warnings.some((warning) => warning.includes('empty @file reference')), true)
})

test('普通值：首次命中才写 mapping，之后复用 token', (t) => {
  const fixture = makeFixture(t, { list: '密码\thunter2\n' })
  const engine = createEngine(fixture, t)
  assert.equal(fs.existsSync(fixture.mappingPath), false)

  const first = textOf(engine.maskRequest(request('pw hunter2')))
  assert.match(first, MARKER)
  assert.equal(fs.existsSync(fixture.mappingPath), true)
  const entries = readJson(fixture.mappingPath).entries
  assert.equal(entries.length, 1)
  assert.equal(entries[0].value, 'hunter2')
  assert.equal(entries[0].type, '密码')

  const second = textOf(engine.maskRequest(request('again hunter2')))
  assert.equal(second, `again #脱敏#密码-${entries[0].token}-#脱敏#`)
  assert.equal(readJson(fixture.mappingPath).entries.length, 1)
  assert.equal(engine.restoreText(first), 'pw hunter2')
})

test('普通值：输入过程中的中间内容不写 mapping', (t) => {
  const fixture = makeFixture(t, { list: '' })
  const engine = createEngine(fixture, t)
  for (const value of ['i', 'iu', 'iuad', 'iuadasd', 'iuadasdsad']) {
    fs.writeFileSync(fixture.sensitiveListPath, `${value}\n`)
    engine.reload()
  }
  assert.equal(fs.existsSync(fixture.mappingPath), false)
  assert.equal(engine.byToken.size, 0)

  const masked = textOf(engine.maskRequest(request('pw iuadasdsad')))
  assert.match(masked, MARKER)
  assert.deepEqual(readJson(fixture.mappingPath).entries.map((entry) => entry.value), ['iuadasdsad'])
})

test('普通值：标记区域内的文本不会被再次替换', (t) => {
  const fixture = makeFixture(t, { list: 'secret\n' })
  const engine = createEngine(fixture, t)
  const text = 'x #脱敏#密码-existing-#脱敏# y secret z'
  const masked = textOf(engine.maskRequest(request(text)))
  assert.match(masked, /#脱敏#密码-existing-#脱敏#/)
  assert.doesNotMatch(masked, /secret/)
  assert.equal(engine.restoreText(masked), `x #脱敏#密码-existing-#脱敏# y secret z`)
})

test('普通值：40K 单行字面量可脱敏/还原（分块正则）', (t) => {
  const secret = 'Z'.repeat(40000)
  const fixture = makeFixture(t, { list: `${secret}\n` })
  const engine = createEngine(fixture, t)
  const masked = textOf(engine.maskRequest(request(`before ${secret} after`)))
  assert.match(masked, MARKER)
  assert.equal(masked.includes('ZZZZZ'), false)
  assert.equal(engine.restoreText(masked), `before ${secret} after`)
})

test('引用文件：注册、首尾行规则、单标记替换与还原', (t) => {
  const body = ['BEGIN KEY', ...Array.from({ length: 20 }, (_, i) => `L${i}-${'x'.repeat(30)}`), 'END KEY'].join('\n')
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body + '\n' } })
  const engine = createEngine(fixture, t)
  assert.equal(fs.existsSync(fixture.referencesPath), true)
  assert.equal(fs.statSync(fixture.referencesPath).mode & 0o777, 0o600)
  const refs = readJson(fixture.referencesPath).references
  assert.equal(refs.length, 1)
  assert.equal(refs[0].prefixCount, 1)
  assert.deepEqual(refs[0].paths, [fixture.path('key.pem')])
  assert.equal(JSON.stringify(refs).includes('L10-'), false)

  const text = `before\n${body}\nafter`
  const masked = textOf(engine.maskRequest(request(text)))
  assert.equal((masked.match(/#脱敏#/g) ?? []).length, 2)
  assert.equal(masked.includes('L10-'), false)
  assert.equal(engine.restoreText(masked), text)
  assert.equal(typeof readJson(fixture.referencesPath).references[0].token, 'string')
})

test('引用文件：首尾行相同但 hash 不同时不脱敏，且不修改 sidecar', (t) => {
  const body = 'BEGIN\nAAA\nEND'
  const similar = 'BEGIN\nBBB\nEND'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body + '\n' } })
  const engine = createEngine(fixture, t)
  engine.maskRequest(request(body))
  const before = fs.readFileSync(fixture.referencesPath, 'utf8')
  const text = `x ${similar} y`
  assert.equal(textOf(engine.maskRequest(request(text))), text)
  assert.equal(fs.readFileSync(fixture.referencesPath, 'utf8'), before)
})

test('引用文件：注册碰撞时增加开头行数并持久化', (t) => {
  const a = 'BEGIN\nSAME\nAAA\nEND'
  const b = 'BEGIN\nSAME\nBBB\nEND'
  const c = 'BEGIN\nSAME\nCCC\nEND'
  const fixture = makeFixture(t, {
    list: '@file:a.pem\n@file:b.pem\n@file:c.pem\n',
    files: { 'a.pem': a + '\n', 'b.pem': b + '\n', 'c.pem': c + '\n' },
  })
  const engine = createEngine(fixture, t)
  const refs = readJson(fixture.referencesPath).references
  assert.equal(refs.length, 3)
  assert.deepEqual(refs.map((rule) => rule.prefixCount).sort(), [1, 2, 3])
  for (const body of [a, b, c]) {
    const masked = textOf(engine.maskRequest(request(`x ${body} y`)))
    assert.match(masked, MARKER)
    assert.equal(engine.restoreText(masked), `x ${body} y`)
  }
})

test('引用文件：相同内容合并 paths 与 token，删除一个路径后仍可还原', (t) => {
  const body = 'BEGIN\nSAME-CONTENT\nEND'
  const fixture = makeFixture(t, {
    list: '@file:a.pem\n@file:b.pem\n',
    files: { 'a.pem': body + '\n', 'b.pem': body + '\n' },
  })
  const engine = createEngine(fixture, t)
  let refs = readJson(fixture.referencesPath).references
  assert.equal(refs.length, 1)
  assert.equal(refs[0].paths.length, 2)

  const masked = textOf(engine.maskRequest(request(`x ${body} y`)))
  refs = readJson(fixture.referencesPath).references
  assert.equal(typeof refs[0].token, 'string')
  fs.rmSync(fixture.path('a.pem'))
  assert.equal(engine.restoreText(masked), `x ${body} y`)
})

test('引用文件：重启后规则与 token 保持', (t) => {
  const body = 'BEGIN\nRESTART\nEND'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body + '\n' } })
  const first = createEngine(fixture, t)
  const masked = textOf(first.maskRequest(request(`x ${body} y`)))
  const token = readJson(fixture.referencesPath).references[0].token
  first.stop()

  const second = createEngine(fixture, t)
  const refs = readJson(fixture.referencesPath).references
  assert.equal(refs[0].token, token)
  assert.equal(second.restoreText(masked), `x ${body} y`)
})

test('引用文件：文件变化后旧标记保留，新内容重新脱敏', (t) => {
  const oldBody = 'BEGIN\nOLD\nEND'
  const newBody = 'BEGIN\nNEW\nEND'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': oldBody + '\n' } })
  const engine = createEngine(fixture, t)
  const oldMasked = textOf(engine.maskRequest(request(`x ${oldBody} y`)))
  fs.writeFileSync(fixture.path('key.pem'), newBody + '\n')
  engine.reload()

  assert.match(engine.restoreText(oldMasked), MARKER)
  const newMasked = textOf(engine.maskRequest(request(`x ${newBody} y`)))
  assert.match(newMasked, MARKER)
  assert.equal(engine.restoreText(newMasked), `x ${newBody} y`)
})

test('引用文件：sidecar 损坏后重建', (t) => {
  const body = 'BEGIN\nCORRUPT\nEND'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body + '\n' } })
  fs.writeFileSync(fixture.referencesPath, '{not json')
  const engine = createEngine(fixture, t)
  const refs = readJson(fixture.referencesPath).references
  assert.equal(refs.length, 1)
  assert.match(textOf(engine.maskRequest(request(body))), MARKER)
})

test('引用文件：@@file 是字面量，不生成 sidecar', (t) => {
  const fixture = makeFixture(t, { list: '@@file:/tmp/not-a-file\n' })
  const engine = createEngine(fixture, t)
  const text = 'path @file:/tmp/not-a-file end'
  const masked = textOf(engine.maskRequest(request(text)))
  assert.match(masked, MARKER)
  assert.equal(fs.existsSync(fixture.referencesPath), false)
  assert.equal(engine.restoreText(masked), text)
})

test('patchDispatch: 优先 streamWithRegistration，可恢复，缺省回退 adapterStream', () => {
  class Probe {
    constructor() { this.calls = [] }
    streamWithRegistration(options) { this.calls.push(['swr', options]); return options }
    adapterStream(options) { this.calls.push(['adapter', options]); return options }
  }
  const probe = new Probe()
  const dispose = patchDispatch(probe, (options) => ({ ...options, masked: true }))
  probe.streamWithRegistration({ value: 1 })
  assert.deepEqual(probe.calls, [['swr', { value: 1, masked: true }]])
  assert.equal(Object.prototype.hasOwnProperty.call(probe, 'streamWithRegistration'), true)
  dispose()
  assert.equal(Object.prototype.hasOwnProperty.call(probe, 'streamWithRegistration'), false)
  probe.streamWithRegistration({ value: 2 })
  assert.deepEqual(probe.calls.at(-1), ['swr', { value: 2 }])

  class AdapterOnly {
    constructor() { this.calls = [] }
    adapterStream(options) { this.calls.push(options); return options }
  }
  const adapterOnly = new AdapterOnly()
  const disposeFallback = patchDispatch(adapterOnly, (options) => ({ ...options, masked: true }))
  adapterOnly.adapterStream({ value: 3 })
  assert.deepEqual(adapterOnly.calls, [{ value: 3, masked: true }])
  disposeFallback()

  assert.throws(() => patchDispatch(null, () => undefined), /llm service is unavailable/)
})

test('引用文件：相对路径与子目录解析', (t) => {
  const fixture = makeFixture(t, {
    list: '@file:secrets/key.pem\n',
    files: {},
  })
  fs.mkdirSync(fixture.path('secrets'))
  fs.writeFileSync(fixture.path('secrets/key.pem'), 'BEGIN\nNESTED\nEND\n')
  const engine = createEngine(fixture, t)
  const masked = textOf(engine.maskRequest(request('BEGIN\nNESTED\nEND')))
  assert.match(masked, MARKER)
  assert.equal(engine.restoreText(masked), 'BEGIN\nNESTED\nEND')
})
