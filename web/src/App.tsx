import React, { Suspense, lazy, useState } from 'react'
import { HostProvider, useHosts } from './context'
import Dashboard from './pages/Dashboard'
import { IconBook, IconChart, IconGear, IconFolder, IconBell, IconSite, IconPin, IconBack, IconSpark } from './Icons'

// 详情页按需加载：首屏纯列表不背监控/服务/文件/告警/站点的代码
const Monitor = lazy(() => import('./pages/Monitor'))
const Services = lazy(() => import('./pages/Services'))
const FileManager = lazy(() => import('./pages/FileManager'))
const Alerts = lazy(() => import('./pages/Alerts'))
const Sites = lazy(() => import('./pages/Sites'))
const PageFallback = () => <div className="panel"><div className="empty">正在翻开这一页…</div></div>

export type Page = 'monitor' | 'services' | 'files' | 'alerts' | 'sites'
type View = 'list' | 'detail'

const navItems: { key: Page; Icon: React.FC<{ size?: number }>; label: string }[] = [
  { key: 'monitor', Icon: IconChart, label: '总览监控' },
  { key: 'services', Icon: IconGear, label: '服务进程' },
  { key: 'files', Icon: IconFolder, label: '文件管理' },
  { key: 'alerts', Icon: IconBell, label: '告警中心' },
  { key: 'sites', Icon: IconSite, label: '站点管理' },
]

const titles: Record<Page, string> = {
  monitor: '总览监控',
  services: '服务与进程',
  files: '文件管理',
  alerts: '告警中心',
  sites: '站点管理',
}

function AppInner() {
  const { currentHost, currentId } = useHosts()
  const [view, setView] = useState<View>(() => (window as any).__PENDING_HOST__ ? 'detail' : 'list')
  const [page, setPage] = useState<Page>('monitor')
  // SSR 首屏点击卡片后，React 挂载即进入对应详情
  React.useEffect(() => {
    const pending = (window as any).__PENDING_HOST__
    if (pending) {
      setView('detail')
      ;(window as any).__PENDING_HOST__ = undefined
    }
  }, [currentId])

  const openHost = () => { setPage('monitor'); setView('detail') }
  const backToList = () => setView('list')
  const inDetail = view === 'detail'

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand" onClick={backToList} style={{ cursor: 'pointer' }}>Cloud<span>Panel</span></div>
        <div className="brand-sub"><IconSpark size={11} /> 我的云服务器手帐 <IconSpark size={11} /></div>

        {inDetail ? (
          <>
            <button className="back-list" onClick={backToList}><IconBack size={16} /> 返回服务器列表</button>
            <div className="side-current">
              <span><IconPin size={13} /> 当前</span>
              <strong>{currentHost?.hostname || '未选择'}</strong>
            </div>
            <ul className="nav">
              {navItems.map(n => (
                <li key={n.key} className={page === n.key ? 'active' : ''} onClick={() => setPage(n.key)}>
                  <span className="ico"><n.Icon size={19} /></span> {n.label}
                </li>
              ))}
            </ul>
          </>
        ) : (
          <ul className="nav">
            <li className="active"><span className="ico"><IconBook size={19} /></span> 服务器列表</li>
          </ul>
        )}
        <div className="side-foot">v0.1.0 · 手帐贴纸版</div>
      </aside>

      <main className="main">
        <div className="mobile-top">
          <div className="brand" onClick={backToList}>Cloud<span>Panel</span></div>
          {inDetail && (
            <button className="back-list compact" onClick={backToList}><IconBack size={15} /> 列表</button>
          )}
          <span className="muted mobile-title">
            <IconSpark size={12} /> {inDetail ? (currentHost?.hostname || titles[page]) : '我的服务器'} <IconSpark size={12} />
          </span>
        </div>

        {!inDetail ? (
          <Dashboard onOpen={openHost} />
        ) : (
          <Suspense fallback={<PageFallback />}>
            {page === 'monitor' && <Monitor onSwitch={backToList} />}
            {page === 'services' && <Services onSwitch={backToList} />}
            {page === 'files' && <FileManager onSwitch={backToList} />}
            {page === 'alerts' && <Alerts onSwitch={backToList} />}
            {page === 'sites' && <Sites onSwitch={backToList} />}
          </Suspense>
        )}
      </main>

      {inDetail && (
        <nav className="mobile-nav">
          {navItems.map(n => (
            <button key={n.key} className={page === n.key ? 'active' : ''} onClick={() => setPage(n.key)}>
              <span className="ico"><n.Icon size={21} /></span>
              <span>{n.label}</span>
            </button>
          ))}
        </nav>
      )}
    </div>
  )
}

export default function App() {
  return (
    <HostProvider>
      <AppInner />
    </HostProvider>
  )
}
