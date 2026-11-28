import React, { useEffect, useState } from 'react'
import { api, MetricPoint } from '../api'
import { useHosts } from '../context'
import { fmtTime, THEME } from '../components'
import { IconBook, IconServer, IconScissors, IconArrow } from '../Icons'

export default function Dashboard({ onOpen }: { onOpen: (id: string) => void }) {
  const { hosts, loading, currentId, setCurrentId } = useHosts()
  const [summaries, setSummaries] = useState<Record<string, MetricPoint>>(
    () => (window.__BOOT__?.summaries || {}) as Record<string, MetricPoint>
  )

  // 每台服务器抓一条最新指标做卡片摘要
  useEffect(() => {
    if (!hosts.length) return
    hosts.forEach(h => {
      api.metrics(h.host_id, undefined, 1).then((d: MetricPoint[]) => {
        if (d.length) setSummaries(prev => ({ ...prev, [h.host_id]: d[d.length - 1] }))
      }).catch(() => {})
    })
  }, [hosts])

  // WebSocket 实时刷新卡片摘要
  useEffect(() => {
    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    const ws = new WebSocket(`${proto}://${location.host}/api/ws`)
    ws.onmessage = (e) => {
      try {
        const m = JSON.parse(e.data)
        if (m.type === 'metric') {
          setSummaries(prev => ({ ...prev, [m.host_id]: { ts: m.ts, cpu: m.cpu, mem: m.mem, disk: m.disk, net_rx: m.net_rx, net_tx: m.net_tx } }))
        }
      } catch (_) {}
    }
    return () => ws.close()
  }, [])

  const online = hosts.filter(h => h.status === 'online').length

  // 点卡片：设为当前服务器并进入它的详情页
  const openHost = (id: string) => {
    setCurrentId(id)
    onOpen(id)
  }

  return (
    <div>
      <div className="page-title"><IconBook size={23} /> 我的服务器</div>
      <div className="cards">
        <div className="card"><div className="label">主机总数</div><div className="value accent">{hosts.length}</div></div>
        <div className="card"><div className="label">在线主机</div><div className="value ok">{online}</div></div>
        <div className="card"><div className="label">离线主机</div><div className="value">{hosts.length - online}</div></div>
        <div className="card"><div className="label">客户端版本</div><div className="value" style={{ fontSize: 20 }}>v0.1.0</div></div>
      </div>

      <div style={{ margin: '6px 0 14px' }}>
        <h3 style={{ fontFamily: 'var(--font-hand)', fontSize: 19, color: THEME.inkSoft }}>
          <IconScissors size={17} /> 点开一台服务器，进入它的专属手帐页（监控 / 服务 / 文件 / 告警）
        </h3>
      </div>

      {loading ? (
        <div className="empty">正在翻开手帐...</div>
      ) : hosts.length === 0 ? (
        <div className="panel"><div className="empty">暂无服务器，等待 Agent 接入...</div></div>
      ) : (
        <div className="server-grid">
          {hosts.map(h => {
            const s = summaries[h.host_id]
            const isCur = h.host_id === currentId
            return (
              <div key={h.host_id}
                className={`server-card ${isCur ? 'selected' : ''}`}
                onClick={() => openHost(h.host_id)}>
                <h4><IconServer size={19} /> {h.hostname}</h4>
                <div className="srv-meta">{h.ip} · {h.os} · {fmtTime(h.last_seen)}</div>
                <div className="srv-mini">
                  <div className="srv-mini-item"><div className="k">CPU</div>
                    <div className="v" style={{ color: s ? (s.cpu > 80 ? THEME.accent2 : THEME.accent) : THEME.inkSoft }}>
                      {s ? s.cpu.toFixed(0) + '%' : '-'}</div></div>
                  <div className="srv-mini-item"><div className="k">内存</div>
                    <div className="v" style={{ color: s ? (s.mem > 80 ? THEME.accent2 : THEME.mustard) : THEME.inkSoft }}>
                      {s ? s.mem.toFixed(0) + '%' : '-'}</div></div>
                  <div className="srv-mini-item"><div className="k">磁盘</div>
                    <div className="v" style={{ color: s ? THEME.sage : THEME.inkSoft }}>
                      {s ? s.disk.toFixed(0) + '%' : '-'}</div></div>
                  <div className="srv-mini-item"><div className="k">状态</div>
                    <div className="v" style={{ fontSize: 13 }}><span className={`badge ${h.status}`}>{h.status === 'online' ? '在线' : '离线'}</span></div></div>
                </div>
                <div style={{ marginTop: 14, display: 'flex', justifyContent: 'flex-end' }}>
                  <button className="btn sm" onClick={(e) => { e.stopPropagation(); openHost(h.host_id) }}>
                    <IconArrow size={14} /> 进入管理
                  </button>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
