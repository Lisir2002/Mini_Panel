import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { useHosts } from '../context'
import { Toast, HostBar } from '../components'
import { IconGear } from '../Icons'

interface Svc { name: string; load: string; active: string; sub: string; desc: string }

export default function Services({ onSwitch }: { onSwitch: () => void }) {
  const { currentHost, currentId } = useHosts()
  const [services, setServices] = useState<Svc[]>([])
  const [processes, setProcesses] = useState('')
  const [toast, setToast] = useState('')
  const [tab, setTab] = useState<'services' | 'processes'>('services')

  const flash = (m: string) => { setToast(m); setTimeout(() => setToast(''), 2500) }

  const loadServices = () => {
    if (!currentId) return
    api.command(currentId, 'list_services').then(res => {
      if (res.ok && Array.isArray(res.data)) setServices(res.data)
      else flash('加载失败: ' + res.message)
    })
  }
  const loadProcesses = () => {
    if (!currentId) return
    api.command(currentId, 'list_processes').then(res => {
      if (res.ok) setProcesses(typeof res.data === 'string' ? res.data : JSON.stringify(res.data, null, 2))
      else flash('加载失败: ' + res.message)
    })
  }

  useEffect(() => { if (currentId && tab === 'services') loadServices(); if (currentId && tab === 'processes') loadProcesses() }, [currentId, tab])

  const action = (name: string, act: string) => {
    api.command(currentId, 'service_action', { service: name, action: act }).then(res => {
      flash(`${act} ${name}: ${res.ok ? '成功' : res.message}`)
      setTimeout(loadServices, 800)
    })
  }

  return (
    <div>
      <div className="page-title"><IconGear size={23} /> 服务与进程</div>
      <HostBar host={currentHost} onChange={onSwitch} />

      {!currentId ? <div className="panel"><div className="empty">请先在首页点选一台服务器</div></div> : (
        <>
          <div className="toolbar">
            <button className={`btn ${tab === 'services' ? '' : 'ghost'}`} onClick={() => setTab('services')}>系统服务</button>
            <button className={`btn ${tab === 'processes' ? '' : 'ghost'}`} onClick={() => setTab('processes')}>进程列表</button>
            <button className="btn ghost" onClick={tab === 'services' ? loadServices : loadProcesses}>刷新</button>
          </div>

          {tab === 'services' ? (
            <div className="panel">
              <h3>systemd 服务 (共 {services.length})</h3>
              {services.length === 0 ? <div className="empty">暂无数据</div> : (
                <div className="table-scroll"><table>
                  <thead><tr><th>服务名</th><th>状态</th><th>子状态</th><th>描述</th><th>操作</th></tr></thead>
                  <tbody>
                    {services.filter(s => s.name && s.name.endsWith('.service')).slice(0, 100).map(s => (
                      <tr key={s.name}>
                        <td style={{ fontWeight: 600 }}>{s.name.replace('.service', '')}</td>
                        <td><span className={`badge ${s.active === 'active' ? 'online' : 'offline'}`}>{s.active}</span></td>
                        <td className="muted">{s.sub}</td>
                        <td className="muted">{s.desc}</td>
                        <td>
                          <div className="toolbar" style={{ margin: 0 }}>
                            {s.active === 'active'
                              ? <button className="btn sm ghost" onClick={() => action(s.name, 'restart')}>重启</button>
                              : <button className="btn sm" onClick={() => action(s.name, 'start')}>启动</button>}
                            <button className="btn sm danger" onClick={() => action(s.name, 'stop')}>停止</button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table></div>
              )}
            </div>
          ) : (
            <div className="panel">
              <h3>进程列表 (按 CPU 排序)</h3>
              {processes ? <pre className="log">{processes}</pre> : <div className="empty">暂无数据</div>}
            </div>
          )}
        </>
      )}
      <Toast msg={toast} />
    </div>
  )
}
