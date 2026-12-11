import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { apply } from '../dist/index.js'
import { makeFixture, quietLogger, readJson, request, textOf } from './helpers.mjs'

/** 模拟 LlmRuntime 的 llm/stream waterfall，并记录适配器收到的请求。 */
class FakeLlm {
  constructor() {
    this.listeners = []
    this.adapterSeen = []
  }

  streamWithRegistration(options, prepared) {
    const callbacks = [...this.listeners]
    const inner = () => this.adapterStream(options, prepared)
    const dispatch = () => {
      const callback = callbacks.shift()
      return callback === undefined ? inner() : callback(options, dispatch)
    }
    return dispatch()
  }

  adapterStream(options) {
    this.adapterSeen.push(options)
    return (async function* () {
      yield { type: 'text-delta', index: 0, text: 'echo #脱敏#密码-tok1abc-#脱敏#!' }
      yield { type: 'block-end', index: 0, block: { type: 'text', text: 'echo #脱敏#密码-tok1abc-#脱敏#!' } }
      yield { type: 'finish', reason: 'stop' }
    })()
  }
}

test('apply: 脱敏先于其他 llm/stream 监听器，还原在最外层', async (t) => {
  const fixture = makeFixture(t, { list: '密码\thunter2\n' })
  fs.writeFileSync(
    fixture.mappingPath,
    JSON.stringify({ version: 1, entries: [{ type: '密码', token: 'tok1abc', value: 'hunter2' }] }),
  )
  const logPath = fixture.path('desensitize.log')

  const llm = new FakeLlm()
  const observed = []
  // 模拟另一个先注册（非 prepend）的插件。
  llm.listeners.push((options, next) => {
    observed.push(options)
    return next()
  })

  const effects = []
  const sections = []
  const ctx = {
    logger: quietLogger,
    llm,
    systemPrompt: {
      section(section) {
        sections.push(section)
        return () => {}
      },
    },
    effect(callback) {
      const dispose = callback()
      effects.push(dispose)
    },
    on(event, listener, options) {
      if (event !== 'llm/stream') return
      if (options?.prepend === true) llm.listeners.unshift(listener)
      else llm.listeners.push(listener)
    },
    inject() {},
    get() {
      return undefined
    },
    fiber: { entry: {} },
  }
  t.after(() => {
    for (const dispose of effects.reverse()) {
      if (typeof dispose === 'function') dispose()
    }
  })

  apply(ctx, {
    sensitiveListPath: fixture.sensitiveListPath,
    mappingPath: fixture.mappingPath,
    logging: true,
    logPath,
  })

  assert.equal(sections.length, 1)
  assert.equal(sections[0].name, 'desensitize:sensitive-markers')
  assert.equal(sections[0].order, 550)
  assert.equal(sections[0].interpolate, false)
  assert.match(sections[0].text, /Do not guess, decode, reconstruct/)
  assert.match(sections[0].text, /A marker may replace an entire file/)
  assert.match(sections[0].text, /Do not use bash, cat, wc, od/)
  assert.match(sections[0].text, /open the file locally/)
  assert.match(sections[0].text, /#脱敏#/)

  const source = Object.freeze(request('pw hunter2'))
  const stream = llm.streamWithRegistration(source)
  assert.equal(textOf(observed[0]), 'pw #脱敏#密码-tok1abc-#脱敏#')
  assert.equal(textOf(llm.adapterSeen[0]), 'pw #脱敏#密码-tok1abc-#脱敏#')
  assert.equal(textOf(source), 'pw hunter2')

  const chunks = []
  for await (const chunk of stream) chunks.push(chunk)
  assert.equal(chunks[0].text, 'echo hunter2!')

  const lines = fs.readFileSync(logPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line))
  assert.deepEqual(lines.map((line) => line.tag), [
    'BEFORE_REQUEST',
    'AFTER_REQUEST',
    'BEFORE_RESPONSE',
    'AFTER_RESPONSE',
  ])
  assert.equal(lines[0].messages[0].content[0].text, 'pw hunter2')
  assert.equal(lines[1].messages[0].content[0].text, 'pw #脱敏#密码-tok1abc-#脱敏#')
  assert.equal(lines[3].output.text, 'echo hunter2!')
  assert.equal(new Set(lines.map((line) => line.id)).size, 1)
  assert.equal(readJson(fixture.mappingPath).entries.length, 1)
})


test('apply: read 工具信封在 AFTER_REQUEST 日志中已被替换', async (t) => {
  const body = 'alpha\nbeta'
  const fixture = makeFixture(t, { list: '@file:key.pem\n', files: { 'key.pem': body } })
  const logPath = fixture.path('desensitize.log')
  const envelope = `<path>${fixture.path('key.pem')}</path>\n<type>file</type>\n<content>\n1: alpha\n2: beta\n\n(End of file - total 2 lines)\n</content>`

  const llm = new FakeLlm()
  const effects = []
  const sections = []
  const ctx = {
    logger: quietLogger,
    llm,
    systemPrompt: {
      section(section) {
        sections.push(section)
        return () => {}
      },
    },
    effect(callback) {
      const dispose = callback()
      effects.push(dispose)
    },
    on(event, listener, options) {
      if (event !== 'llm/stream') return
      if (options?.prepend === true) llm.listeners.unshift(listener)
      else llm.listeners.push(listener)
    },
    inject() {},
    get() {
      return undefined
    },
    fiber: { entry: {} },
  }
  t.after(() => {
    for (const dispose of effects.reverse()) {
      if (typeof dispose === 'function') dispose()
    }
  })

  apply(ctx, {
    sensitiveListPath: fixture.sensitiveListPath,
    mappingPath: fixture.mappingPath,
    logging: true,
    logPath,
  })

  const toolMessage = {
    role: 'tool',
    toolCallId: 'call-read',
    source: { kind: 'tool', callId: 'call-read' },
    content: [{ type: 'text', text: envelope }],
  }
  const stream = llm.streamWithRegistration({ ...request('ignored'), messages: [toolMessage] })
  for await (const _chunk of stream) {
    // 消费到结束，触发响应日志。
  }

  const adapterText = llm.adapterSeen[0].messages[0].content[0].text
  assert.match(adapterText, /#脱敏#/)

  const lines = fs.readFileSync(logPath, 'utf8').trim().split('\n').map((line) => JSON.parse(line))
  assert.deepEqual(lines.map((line) => line.tag), [
    'BEFORE_REQUEST',
    'AFTER_REQUEST',
    'BEFORE_RESPONSE',
    'AFTER_RESPONSE',
  ])
  assert.equal(lines[0].messages[0].content[0].text, envelope)
  assert.match(lines[1].messages[0].content[0].text, /#脱敏#/)
})
