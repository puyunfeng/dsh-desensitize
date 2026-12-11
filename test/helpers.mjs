/**
 * 测试夹具：每个用例使用独立的临时目录，避免触碰真实的
 * `$DSH_HOME/desensitize` 与当前 profile 的配置。
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { Desensitizer, normalizeSettings } from '../dist/core.js'

export const quietLogger = { info() {}, warn() {}, error() {} }

/**
 * @param {import('node:test').TestContext} t
 * @param {{ list?: string, files?: Record<string, string> }} [options]
 */
export function makeFixture(t, options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-desensitize-test-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const sensitiveListPath = path.join(dir, 'sensitive.txt')
  const mappingPath = path.join(dir, 'mapping.json')
  fs.writeFileSync(sensitiveListPath, options.list ?? '')
  for (const [name, content] of Object.entries(options.files ?? {})) {
    fs.writeFileSync(path.join(dir, name), content)
  }
  return {
    dir,
    sensitiveListPath,
    mappingPath,
    referencesPath: path.join(dir, 'references.json'),
    path: (name) => path.join(dir, name),
  }
}

/**
 * @param {ReturnType<typeof makeFixture>} fixture
 * @param {import('node:test').TestContext} t
 * @param {Record<string, unknown>} [overrides]
 */
export function createEngine(fixture, t, overrides = {}) {
  const engine = new Desensitizer(
    normalizeSettings({
      sensitiveListPath: fixture.sensitiveListPath,
      mappingPath: fixture.mappingPath,
      reloadIntervalMs: 1000,
      ...overrides,
    }),
    quietLogger,
  )
  engine.start()
  t.after(() => engine.stop())
  return engine
}

/** 构造一条用户消息请求。 */
export function request(text) {
  return {
    provider: 'test-provider',
    model: 'test-model',
    sessionId: 'test-session',
    messages: [{ role: 'user', content: [{ type: 'text', text }] }],
  }
}

/** 取出请求中唯一文本块的文本。 */
export function textOf(masked) {
  return masked.messages[0].content[0].text
}

/** 读取 JSON 文件。 */
export function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'))
}
