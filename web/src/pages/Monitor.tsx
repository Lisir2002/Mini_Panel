import React, { useEffect, useState, useRef } from 'react'
import { api, MetricPoint } from '../api'
import { useHosts } from '../context'
import { LineChart, MetricBar, HostBar, THEME } from '../components'
import { IconChart, IconArrow } from '../Icons'

export default function Monitor({ onSwitch }: { onSwitch: () => void }) {
  const { currentHost, currentId } = useHosts()
  const [points, setPoints] = useState<MetricPoint[]>([])
  const [latest, setLatest] = useState<MetricPoint | null>(null)

  // 当前服务器的详细指标
  useEffect(() => {
    if (!currentId) { setPoints([]); setLatest(null); return }
    const load = () => api.metrics(currentId).then((d: MetricPoint[]) => {
      setPoints(d)
      if (d.length) setLatest(d[d.length - 1])
    })
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [currentId])

  // WebSocket 实时追加最新点
  const currentRef = useRef(currentId)
  currentRef.current = currentId
  useEffect(() => {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    const ws = new WebSocket(`${proto}://${location.host}/api/ws`)
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data)
      if (m.type !== 'metric' || m.host_id !== currentRef.current) return
      const pt = { ts: m.ts, cpu: m.cpu, mem: m.mem, disk: m.disk, net_rx: m.net_rx, net_tx: m.net_tx }
      setPoints(prev => [...prev.slice(-119), pt])
      setLatest(pt)
    }
    return () => ws.close()
  }, [])

  return (
    <div>
      <div className="page-title"><IconChart size={23} /> 总览监控</div>
      <HostBar host={currentHost} onChange={onSwitch} />
      {!currentHost ? (
        <div className="panel"><div className="empty"><IconArrow size={15} /> 尚未选择服务器，请先回列表选一台</div></div>
      ) : (
        <div style={{ marginTop: 22 }}>
          <div className="page-title" style={{ fontSize: 23 }}><IconChart size={21} /> {currentHost.hostname} 的实时脉搏</div>
          {latest && (
            <div className="cards">
              <div className="card"><div className="label">CPU 使用率</div><MetricBar label="CPU" value={latest.cpu} /></div>
              <div className="card"><div className="label">内存使用率</div><MetricBar label="内存" value={latest.mem} /></div>
              <div className="card"><div className="label">磁盘使用率</div><MetricBar label="磁盘" value={latest.disk} /></div>
              <div className="card"><div className="label">网络速率</div>
                <div className="value" style={{ fontSize: 20 }}>↓ {(latest.net_rx / 1024).toFixed(1)} KB/s</div>
                <div className="muted">↑ {(latest.net_tx / 1024).toFixed(1)} KB/s</div>
              </div>
            </div>
          )}
          <div className="grid-2">
            <div className="panel"><LineChart data={points} title="CPU / 内存 (%)" fields={[{ key: 'cpu', name: 'CPU' }, { key: 'mem', name: '内存' }]} colors={[THEME.accent, THEME.accent2]} /></div>
            <div className="panel"><LineChart data={points} title="磁盘使用率 (%)" fields={[{ key: 'disk', name: '磁盘' }]} colors={[THEME.sage]} /></div>
            <div className="panel"><LineChart data={points} title="网络接收 (B/s)" fields={[{ key: 'net_rx', name: '接收' }]} colors={[THEME.mustard]} /></div>
            <div className="panel"><LineChart data={points} title="网络发送 (B/s)" fields={[{ key: 'net_tx', name: '发送' }]} colors={[THEME.rose]} /></div>
          </div>
        </div>
      )}
    </div>
  )
}
