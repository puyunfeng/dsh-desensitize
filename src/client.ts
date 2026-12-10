/**
 * dsh-desensitize 浏览器端：Plugins > 本插件 > desensitize > Configure 下的配置页。
 *
 * 页面渲染两个文件路径、日志开关与日志路径，并通过 Plugins 页提供的设置表单
 * （`form.state` / `form.mutate`）写回。相关字段都是 volatile，
 * 因此保存后无需重启插件即可生效。
 *
 * 这是普通的模块加载器模块：只引入 React，运行时不依赖 Harness Client 包。
 * DSH 以 classic script 加载该文件，因此除 `__ModuleLoader__.load` 外的所有
 * 代码都放在 factory 内，避免与其他插件的全局绑定冲突。
 */

/** 浏览器模块加载器注入的全局；DSH Web 外壳在启动时创建它。 */
interface ModuleLoader {
  load(definition: { id: string; factory(require: (id: string) => unknown): unknown }): void
}

interface Window {
  __ModuleLoader__: ModuleLoader
}

/** `require('react')` 在运行时返回的模块形状。 */
type ReactRuntime = ClientReactRuntime

type Translate = (key: string) => string
type ChangeEvent<T> = ClientChangeEvent<T>
type ComponentType<P> = ClientComponentType<P>
type CSSProperties = ClientCSSProperties
type ReactElement = ClientReactElement

type Field = 'sensitiveListPath' | 'mappingPath' | 'logPath'

interface ConfigDraft {
  sensitiveListPath: string
  mappingPath: string
  logPath: string
  logging: boolean
}

type Notice = 'saved' | 'rejected' | 'failed'

type ConfigOperation =
  | { op: 'set'; path: string[]; value: unknown }
  | { op: 'unset'; path: string[] }

interface FormSnapshot {
  status?: string
  value?: Record<string, unknown>
  base?: Record<string, unknown>
  user?: Record<string, unknown>
  revision?: number
  writable?: boolean
}

/** Plugins 页传入的设置表单服务。 */
interface ConfigFormApi {
  state: FormSnapshot
  mutate(operations: ConfigOperation[], revision?: number): Promise<boolean>
}

interface ConfigFormProps {
  t: Translate
  form: ConfigFormApi
}

interface PluginConfigProps {
  view?: string
  t: Translate
  form?: ConfigFormApi
}

interface BundleSubject {
  kind?: string
  pkg?: { name?: string }
}

interface LogToggleProps {
  t: Translate
  subject?: BundleSubject
}

interface LocaleService {
  register(namespace: string, dictionaries: { zh: Record<string, string>; en: Record<string, string> }): unknown
}

interface SlotsService {
  inject(slot: string, callback: () => unknown): void
  register(options: Record<string, unknown>, component: ComponentType<any>): unknown
}

/** 浏览器端插件上下文（Cordis 的 Client 侧）。 */
interface ClientContext {
  effect(callback: () => unknown, label?: string): void
  locale: LocaleService
  slots: SlotsService
}

window.__ModuleLoader__.load({
  id: '@local/dsh-desensitize',
  factory(require) {
    const React = require('react') as ReactRuntime
    const h = React.createElement

    const NS = 'desensitize'
    const ROW_KEY = '@local/dsh-desensitize#desensitize'
    const FIELDS: readonly Field[] = ['sensitiveListPath', 'mappingPath', 'logPath']

    const zh: Record<string, string> = {
      summary: '配置脱敏清单、标记映射与日志',
      sensitiveListPath: '敏感清单文件',
      mappingPath: '标记映射文件',
      logPath: '日志文件',
      logging: '启用输入/输出日志',
      logOn: '日志：开',
      logOff: '日志：关',
      logUnavailable: '日志：不可用',
      logToggleFailed: '日志：切换失败',
      logLoading: '日志：…',
      logToggleHint: '快捷开启或关闭输入/输出日志',
      hint: '清单每行一个必须替换的字符串；标记映射由插件自动维护。修改清单后约 1 秒生效。',
      clearHint: '清空某一项并保存会恢复为默认路径；路径变更后立即重新加载。',
      logHint:
        '开启后，每次模型调用会按顺序写四行 JSONL：BEFORE_REQUEST（过滤前请求）、AFTER_REQUEST（过滤后请求）、BEFORE_RESPONSE（过滤前响应）、AFTER_RESPONSE（过滤后响应）。日志含真实内容，请勿分享。',
      defaults: '默认目录：$DSH_HOME/desensitize（通常为 ~/.dsh/desensitize）。',
      save: '保存',
      saving: '保存中…',
      reset: '恢复默认',
      saved: '已保存',
      rejected: '保存被拒绝：配置可能已在别处修改，请重试。',
      failed: '保存失败，请查看 Host 日志。',
      loading: '正在读取配置…',
      unavailable: '当前 profile 无法读取该插件的配置。',
      readonly: '当前 profile 不允许写入配置。',
    }

    const en: Record<string, string> = {
      summary: 'Configure the sensitive list, marker mapping, and log',
      sensitiveListPath: 'Sensitive list file',
      mappingPath: 'Marker mapping file',
      logPath: 'Log file',
      logging: 'Enable request/response logging',
      logOn: 'Logging: on',
      logOff: 'Logging: off',
      logUnavailable: 'Logging: unavailable',
      logToggleFailed: 'Logging: toggle failed',
      logLoading: 'Logging: …',
      logToggleHint: 'Quickly turn request/response logging on or off',
      hint: 'One literal string per line; the marker mapping is maintained by the plugin. List edits apply in about a second.',
      clearHint: 'Clearing a field restores the default path; a changed path reloads immediately.',
      logHint:
        'When enabled, every model call appends four JSONL lines: BEFORE_REQUEST, AFTER_REQUEST, BEFORE_RESPONSE, AFTER_RESPONSE. The log contains real content; do not share it.',
      defaults: 'Default directory: $DSH_HOME/desensitize (usually ~/.dsh/desensitize).',
      save: 'Save',
      saving: 'Saving…',
      reset: 'Restore defaults',
      saved: 'Saved',
      rejected: 'Save refused: the configuration changed elsewhere. Try again.',
      failed: 'Save failed. Check the Host log.',
      loading: 'Reading configuration…',
      unavailable: 'This profile cannot read the plugin configuration.',
      readonly: 'This profile does not allow configuration writes.',
    }

    const styles = {
      page: { display: 'grid', gap: '14px', padding: '2px 0 10px' },
      field: { display: 'grid', gap: '5px' },
      label: { fontSize: '12px', fontWeight: 600, color: 'var(--dsw-alias-label-primary, inherit)' },
      input: {
        width: '100%',
        boxSizing: 'border-box',
        padding: '8px 10px',
        borderRadius: '8px',
        border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.35))',
        background: 'var(--dsw-alias-bg-layer-2, transparent)',
        color: 'var(--dsw-alias-label-primary, inherit)',
        font: 'inherit',
        fontSize: '13px',
      },
      check: {
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        fontSize: '13px',
        color: 'var(--dsw-alias-label-primary, inherit)',
        cursor: 'pointer',
      },
      hint: {
        fontSize: '11px',
        lineHeight: 1.5,
        color: 'var(--dsw-alias-label-tertiary, rgba(128,128,128,0.85))',
      },
      actions: { display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' },
      primary: {
        border: 0,
        borderRadius: '8px',
        padding: '7px 14px',
        fontSize: '13px',
        cursor: 'pointer',
        background: 'var(--dsw-alias-button-primary-fill, #5b7cfa)',
        color: 'var(--dsw-alias-label-primary-foreground, #fff)',
      },
      secondary: {
        borderRadius: '8px',
        padding: '7px 12px',
        fontSize: '13px',
        cursor: 'pointer',
        background: 'transparent',
        border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.35))',
        color: 'var(--dsw-alias-label-secondary, inherit)',
      },
      notice: { fontSize: '12px' },
      note: { fontSize: '12px', margin: 0, color: 'var(--dsw-alias-label-tertiary, rgba(128,128,128,0.85))' },
      toggle: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        height: '28px',
        padding: '0 10px',
        borderRadius: '8px',
        border: '1px solid var(--dsw-alias-border-l2, rgba(128,128,128,0.35))',
        background: 'transparent',
        color: 'var(--dsw-alias-label-secondary, inherit)',
        font: 'inherit',
        fontSize: '12px',
        cursor: 'pointer',
        whiteSpace: 'nowrap',
      },
      dotOn: {
        width: '7px',
        height: '7px',
        borderRadius: '50%',
        background: 'var(--dsw-alias-state-success-primary, #2f9e63)',
      },
      dotOff: {
        width: '7px',
        height: '7px',
        borderRadius: '50%',
        background: 'var(--dsw-alias-label-tertiary, rgba(128,128,128,0.6))',
      },
    } satisfies Record<string, CSSProperties>

    function textValue(value: unknown): string {
      return typeof value === 'string' ? value : ''
    }

    function currentValues(value: Record<string, unknown>): ConfigDraft {
      return {
        sensitiveListPath: textValue(value.sensitiveListPath),
        mappingPath: textValue(value.mappingPath),
        logPath: textValue(value.logPath),
        logging: value.logging === true,
      }
    }

    function isRecord(value: unknown): value is Record<string, unknown> {
      return value !== null && typeof value === 'object'
    }

    /**
     * 详情页头部的快捷日志开关。只在 bundle 详情页、且只对 @local/dsh-desensitize
     * 渲染。读写走宿主注册的 /desensitize/logging 路由，不依赖 Settings 远程通道。
     */
    const LOG_ENDPOINT = 'desensitize/logging'

    function logUrl(): string {
      const base = typeof document === 'undefined' ? 'http://localhost/' : document.baseURI
      return new URL(LOG_ENDPOINT, base).href
    }

    function DesensitizeConfig(props: PluginConfigProps): ReactElement {
      if (props.view === 'summary') return h('span', null, props.t('summary'))
      if (props.form === undefined) return h('p', { style: styles.note }, props.t('unavailable'))
      return h(ConfigForm, { t: props.t, form: props.form })
    }

    function ConfigForm(props: ConfigFormProps): ReactElement {
      const { t, form } = props
      const snapshot = form.state
      const value = snapshot.value ?? {}
      const base = snapshot.base ?? {}
      const user = snapshot.user ?? {}
      const revision = snapshot.revision
      const current = currentValues(value)
      const [draft, setDraft] = React.useState<ConfigDraft>(current)
      const [busy, setBusy] = React.useState(false)
      const [notice, setNotice] = React.useState<Notice | null>(null)
      const listId = React.useId()
      const mappingId = React.useId()
      const logId = React.useId()
      const loggingId = React.useId()
      const hintId = React.useId()
      const logHintId = React.useId()

      React.useEffect(() => {
        setDraft(currentValues(snapshot.value ?? {}))
        setNotice(null)
        // 每次 Host 接受写入后 revision 都会推进。
      }, [revision])

      if (snapshot.status === 'loading') return h('p', { style: styles.note }, t('loading'))
      if (snapshot.status === 'unavailable') return h('p', { style: styles.note }, t('unavailable'))

      const writable = snapshot.writable !== false
      const changed =
        FIELDS.some((field) => draft[field].trim() !== current[field]) || draft.logging !== current.logging
      const overridden = FIELDS.some((field) => user[field] !== undefined) || user.logging !== undefined

      const edit = (field: Field) => (event: ChangeEvent<HTMLInputElement>): void => {
        const next = event.currentTarget.value
        setNotice(null)
        setDraft((previous) => ({ ...previous, [field]: next }))
      }

      const save = async (): Promise<void> => {
        if (busy || !writable) return
        const ops: ConfigOperation[] = []
        for (const field of FIELDS) {
          const next = draft[field].trim()
          if (next === current[field]) continue
          ops.push(next.length === 0 ? { op: 'unset', path: [field] } : { op: 'set', path: [field], value: next })
        }
        if (draft.logging !== current.logging) ops.push({ op: 'set', path: ['logging'], value: draft.logging })
        if (ops.length === 0) return
        setBusy(true)
        setNotice(null)
        try {
          const accepted = await form.mutate(ops, revision)
          setNotice(accepted ? 'saved' : 'rejected')
        } catch {
          setNotice('failed')
        } finally {
          setBusy(false)
        }
      }

      const reset = async (): Promise<void> => {
        if (busy || !writable) return
        setBusy(true)
        setNotice(null)
        try {
          const accepted = await form.mutate(
            [...FIELDS, 'logging'].map((field) => ({ op: 'unset' as const, path: [field] })),
            revision,
          )
          setNotice(accepted ? 'saved' : 'rejected')
        } catch {
          setNotice('failed')
        } finally {
          setBusy(false)
        }
      }

      return h(
        'div',
        { style: styles.page, 'data-desensitize-config': true },
        h(
          'div',
          { style: styles.field },
          h('label', { htmlFor: listId, style: styles.label }, t('sensitiveListPath')),
          h('input', {
            id: listId,
            type: 'text',
            style: styles.input,
            value: draft.sensitiveListPath,
            disabled: busy || !writable,
            spellCheck: false,
            autoComplete: 'off',
            'aria-describedby': hintId,
            placeholder: textValue(base.sensitiveListPath),
            onChange: edit('sensitiveListPath'),
          }),
        ),
        h(
          'div',
          { style: styles.field },
          h('label', { htmlFor: mappingId, style: styles.label }, t('mappingPath')),
          h('input', {
            id: mappingId,
            type: 'text',
            style: styles.input,
            value: draft.mappingPath,
            disabled: busy || !writable,
            spellCheck: false,
            autoComplete: 'off',
            'aria-describedby': hintId,
            placeholder: textValue(base.mappingPath),
            onChange: edit('mappingPath'),
          }),
        ),
        h(
          'div',
          { style: styles.field },
          h(
            'label',
            { htmlFor: loggingId, style: styles.check },
            h('input', {
              id: loggingId,
              type: 'checkbox',
              checked: draft.logging,
              disabled: busy || !writable,
              'aria-describedby': logHintId,
              onChange: (event: ChangeEvent<HTMLInputElement>) => {
                const next = event.currentTarget.checked
                setNotice(null)
                setDraft((previous) => ({ ...previous, logging: next }))
              },
            }),
            h('span', null, t('logging')),
          ),
          h('label', { htmlFor: logId, style: styles.label }, t('logPath')),
          h('input', {
            id: logId,
            type: 'text',
            style: styles.input,
            value: draft.logPath,
            disabled: busy || !writable,
            spellCheck: false,
            autoComplete: 'off',
            'aria-describedby': logHintId,
            placeholder: textValue(base.logPath),
            onChange: edit('logPath'),
          }),
          h('p', { id: logHintId, style: styles.hint }, t('logHint')),
        ),
        h('p', { id: hintId, style: styles.hint }, t('hint'), ' ', t('clearHint'), ' ', t('defaults')),
        h(
          'div',
          { style: styles.actions },
          h(
            'button',
            {
              type: 'button',
              style: styles.primary,
              disabled: busy || !writable || !changed,
              onClick: save,
            },
            busy ? t('saving') : t('save'),
          ),
          h(
            'button',
            {
              type: 'button',
              style: styles.secondary,
              disabled: busy || !writable || !overridden,
              onClick: reset,
            },
            t('reset'),
          ),
          notice === null
            ? null
            : h(
                'span',
                {
                  role: 'status',
                  style: {
                    ...styles.notice,
                    color:
                      notice === 'saved'
                        ? 'var(--dsw-alias-state-success-primary, #2f9e63)'
                        : 'var(--dsw-alias-state-error-primary, #d64545)',
                  },
                },
                t(notice),
              ),
        ),
        writable ? null : h('p', { style: styles.note }, t('readonly')),
      )
    }

    function LogToggle(props: LogToggleProps): ReactElement | null {
      const { t, subject } = props
      const match =
        subject !== undefined &&
        subject !== null &&
        subject.kind === 'bundle' &&
        subject.pkg !== undefined &&
        subject.pkg.name === '@local/dsh-desensitize'
      const [enabled, setEnabled] = React.useState<boolean | undefined>(undefined)
      const [busy, setBusy] = React.useState(false)
      const [failed, setFailed] = React.useState(false)
      const [errorText, setErrorText] = React.useState('')

      React.useEffect(() => {
        let alive = true
        fetch(logUrl(), { credentials: 'same-origin' })
          .then((response) => (response.ok ? response.json() : undefined))
          .then((body: unknown) => {
            if (alive && isRecord(body) && typeof body.enabled === 'boolean') setEnabled(body.enabled)
          })
          .catch(() => {})
        return () => {
          alive = false
        }
      }, [])

      if (!match) return null

      const toggle = async (): Promise<void> => {
        if (busy) return
        const next = enabled !== true
        setBusy(true)
        setFailed(false)
        setErrorText('')
        try {
          const response = await fetch(logUrl(), {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ enabled: next }),
          })
          const body: unknown = await response.json().catch(() => undefined)
          if (response.ok && isRecord(body) && body.ok === true) {
            setEnabled(body.enabled === true)
          } else {
            setFailed(true)
            setErrorText(
              isRecord(body) && typeof body.error === 'string'
                ? body.error.slice(0, 200)
                : `HTTP ${response.status}`,
            )
          }
        } catch (error) {
          setFailed(true)
          setErrorText(String(error).slice(0, 200))
        } finally {
          setBusy(false)
        }
      }

      const label = enabled === undefined ? 'logLoading' : failed ? 'logToggleFailed' : enabled ? 'logOn' : 'logOff'

      return h(
        'button',
        {
          type: 'button',
          'aria-pressed': enabled === true,
          'aria-label': t('logToggleHint'),
          title: t('logToggleHint'),
          disabled: busy,
          onClick: toggle,
          style: styles.toggle,
        },
        h('span', { style: enabled === true ? styles.dotOn : styles.dotOff, 'aria-hidden': true }),
        t(label),
        failed && errorText.length > 0
          ? h(
              'span',
              {
                role: 'status',
                style: {
                  marginLeft: '6px',
                  maxWidth: '260px',
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                  fontSize: '11px',
                  color: 'var(--dsw-alias-state-error-primary, #d64545)',
                },
              },
              errorText,
            )
          : null,
      )
    }

    const inject = ['slots', 'locale']

    function apply(ctx: ClientContext): void {
      ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'desensitize: dictionaries')
      ctx.slots.inject('plugins.row.config', () =>
        ctx.slots.register(
          {
            name: 'plugins.row.config',
            key: ROW_KEY,
            locale: NS,
          },
          DesensitizeConfig,
        ),
      )

      // 详情页头部的快捷日志开关；读写由宿主 /desensitize/logging 路由完成。
      ctx.slots.inject('plugins.detail.actions', () =>
        ctx.slots.register(
          {
            name: 'plugins.detail.actions',
            id: 'desensitize-log-toggle',
            order: 20,
            locale: NS,
          },
          (ownerProps: { t: Translate; subject?: BundleSubject }) =>
            h(LogToggle, { t: ownerProps.t, subject: ownerProps.subject }),
        ),
      )
    }

    return { inject, apply }
  },
})
