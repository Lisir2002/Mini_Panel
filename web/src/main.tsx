import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './styles.css'

// 服务端直出的首屏数据，React 直接复用，避免重复请求
declare global {
  interface Window { __BOOT__?: { hosts: any[]; summaries: Record<string, any>; ts: number } }
}

const root = document.getElementById('root')!
ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)

// React 挂载出真实内容后才移除 SSR 直出层，避免中间闪空白
const removeSSR = () => {
  if (root.childElementCount > 0) {
    document.getElementById('ssr-home-wrap')?.remove()
  } else {
    requestAnimationFrame(removeSSR)
  }
}
requestAnimationFrame(removeSSR)
