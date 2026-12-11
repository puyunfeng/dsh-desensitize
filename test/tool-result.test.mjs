import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { createEngine, makeFixture, readJson, request, textOf } from './helpers.mjs'

const MARKER = /#脱敏#/

/** 生成和 DSH `read` 工具一致的文件信封（含行号与 footer）。 */
function readEnvelope(file, lines, footer) {
  const body = lines.map((line, index) => `${index + 1}: ${line}`).join('\n')
  return `<path>${file}</path>\n<type>file</type>\n<content>\n${body}\n\n${footer}\n</content>`
}

function toolMessage(text, id = 'call-1') {
  return {
    role: 'tool',
    toolCallId: id,
    source: { kind: 'tool', callId: id },
    content: [{ type: 'text', text }],
  }
}

test('read 工具结果：按路径整体替换为标记，原消息不变', (t) => {
  const body = 'first line\nsecond line\nthird line'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const engine = createEngine(fixture, t)
  const envelope = readEnvelope(fixture.path('key.pem'), body.split('\n'), '(End of file - total 3 lines)')
  const message = toolMessage(envelope)
  const input = { ...request('ignored'), messages: [message] }

  const masked = engine.maskRequest(input)
  const block = masked.messages[0].content[0]
  assert.equal(block.type, 'text')
  assert.match(block.text, MARKER)
  assert.equal(block.text.includes('first line'), false)

  assert.equal(message.content[0].text, envelope)
  assert.equal(engine.restoreText(block.text), body)
  const refs = readJson(fixture.referencesPath).references
  assert.equal(typeof refs[0].token, 'string')
})

test('read 工具结果：部分读取（offset/limit）同样整体替换', (t) => {
  const body = 'line-one\nline-two\nline-three'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const engine = createEngine(fixture, t)
  const envelope = readEnvelope(
    fixture.path('key.pem'),
    ['line-two', 'line-three'],
    '(Showing lines 2-3 of 3. Use offset=4 to continue.)',
  )
  const masked = engine.maskRequest({ ...request('x'), messages: [toolMessage(envelope)] })
  const text = textOf(masked)
  assert.match(text, MARKER)
  assert.equal(text.includes('line-two'), false)
  assert.equal(engine.restoreText(text), body)
})

test('read 工具结果：其他路径/目录/普通消息不误替换', (t) => {
  const body = 'secret-body'
  const other = 'other-body'
  const fixture = makeFixture(t, {
    list: '@file:key.pem\n',
    files: { 'key.pem': body, 'other.pem': other },
  })
  const engine = createEngine(fixture, t)

  const otherEnvelope = readEnvelope(fixture.path('other.pem'), [other], '(End of file - total 1 lines)')
  const otherMessage = toolMessage(otherEnvelope, 'call-other')
  const otherInput = { ...request('x'), messages: [otherMessage] }
  assert.equal(engine.maskRequest(otherInput), otherInput)

  const dirEnvelope = `<path>${fixture.dir}</path>\n<type>dir</type>\n<content>\nkey.pem\n</content>`
  const dirMessage = toolMessage(dirEnvelope, 'call-dir')
  const dirInput = { ...request('x'), messages: [dirMessage] }
  assert.equal(engine.maskRequest(dirInput), dirInput)

  // 用户消息即使长得像信封也不应按路径替换；多行内容也不会被普通引用规则
  // 误命中（行号前缀破坏了连续区间）。
  const userFixture = makeFixture(t, {
    list: '@file:multi.pem\n',
    files: { 'multi.pem': 'alpha\nbeta' },
  })
  const userEngine = createEngine(userFixture, t)
  const userEnvelope = readEnvelope(
    userFixture.path('multi.pem'),
    ['alpha', 'beta'],
    '(End of file - total 2 lines)',
  )
  const userInput = { ...request(userEnvelope), messages: [request(userEnvelope).messages[0]] }
  assert.equal(textOf(userEngine.maskRequest(userInput)), userEnvelope)
})

test('read 工具结果：符号链接按 realpath 匹配', (t) => {
  const body = 'linked-body'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const link = fixture.path('key-link.pem')
  fs.symlinkSync(fixture.path('key.pem'), link)
  const engine = createEngine(fixture, t)
  const envelope = readEnvelope(link, [body], '(End of file - total 1 lines)')
  const masked = engine.maskRequest({ ...request('x'), messages: [toolMessage(envelope)] })
  assert.match(textOf(masked), MARKER)
  assert.equal(engine.restoreText(textOf(masked)), body)
})

test('read 工具结果：截断信封只要仍带受保护路径也整体替换', (t) => {
  const body = 'alpha\nbeta'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const engine = createEngine(fixture, t)
  const truncated = `<path>${fixture.path('key.pem')}</path>\n<type>file</type>\n<content>\n1: alpha\n2: beta\n\n(End of file)`
  const input = { ...request('x'), messages: [toolMessage(truncated)] }
  const masked = engine.maskRequest(input)
  assert.match(textOf(masked), MARKER)
  assert.equal(engine.restoreText(textOf(masked)), body)
})

test('bash 工具结果：调用参数含受保护路径时整条结果替换', (t) => {
  const body = 'alpha\nbeta\ngamma'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const engine = createEngine(fixture, t)
  const file = fixture.path('key.pem')
  const command = `wc -l -c ${file}; echo "---"; od -c ${file} | head -5`
  const call = {
    role: 'assistant',
    content: [{
      type: 'tool-call',
      id: 'call-bash',
      name: 'bash',
      arguments: JSON.stringify({ command, description: 'Inspect file structure' }),
    }],
  }
  const rawOutput = `      3      17 ${file}\n---\n0000000   a   l   p   h   a  \\n   b   e   t   a`
  const result = toolMessage(rawOutput, 'call-bash')
  const input = { ...request('x'), messages: [call, result] }

  const masked = engine.maskRequest(input)
  assert.equal(masked.messages[1].content.length, 1)
  assert.match(masked.messages[1].content[0].text, MARKER)
  assert.equal(masked.messages[1].content[0].text.includes('alpha'), false)
  assert.equal(result.content[0].text, rawOutput)
  assert.equal(engine.restoreText(masked.messages[1].content[0].text), body)
})

test('bash 工具结果：结果文本含受保护路径时兜底替换', (t) => {
  const body = 'alpha\nbeta'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const engine = createEngine(fixture, t)
  const rawOutput = `      2      11 ${fixture.path('key.pem')}\n---\n0000000   a   l   p   h   a`
  const result = toolMessage(rawOutput, 'call-without-call-record')
  const input = { ...request('x'), messages: [result] }
  const masked = engine.maskRequest(input)
  assert.match(masked.messages[0].content[0].text, MARKER)
  assert.equal(masked.messages[0].content[0].text.includes('alpha'), false)
  assert.equal(engine.restoreText(masked.messages[0].content[0].text), body)
})

test('bash 工具结果：无关路径/相似路径不误伤', (t) => {
  const body = 'alpha'
  const fixture = makeFixture(t, {
    list: '@file:key.pem\n',
    files: { 'key.pem': body, 'key.pem2': 'other' },
  })
  const engine = createEngine(fixture, t)
  const rawOutput = `      1       1 ${fixture.path('key.pem2')}\n---\nnot protected`
  const result = toolMessage(rawOutput, 'call-other')
  const input = { ...request('x'), messages: [result] }
  assert.equal(engine.maskRequest(input), input)
})
