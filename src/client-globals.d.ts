/**
 * Client 端需要的 React 类型。
 *
 * DSH 以 classic script 加载 `client` 入口，而带 import/export 的源文件会被
 * 编译成 ESM；这里用 `declare global` 把 React 的类型暴露成全局别名，
 * 让 `client.ts` 自身保持无 import 的脚本形态，同时仍然使用官方 React 类型。
 */
import type * as React from 'react'

declare global {
  type ClientReactRuntime = typeof import('react')
  type ClientChangeEvent<T> = React.ChangeEvent<T>
  type ClientComponentType<P> = React.ComponentType<P>
  type ClientCSSProperties = React.CSSProperties
  type ClientReactElement = React.ReactElement
}
