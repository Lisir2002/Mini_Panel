import React, { useEffect, useId, useRef, useState } from 'react'
import { IconPin, IconSpark, IconArrow, IconSwitch } from './Icons'

// 手帐暖色调主题常量
export const THEME = {
  ink: '#4f4a44',
  inkSoft: '#8e8880',
  line: '#e6e0d5',
  paper: '#fffefa',
  paper2: '#faf6ef',
  accent: '#d08a68',
  accent2: '#b96a58',
  mustard: '#c7a56b',
  sage: '#8aa382',
  rose: '#cf9d95',
}

// 自绘 SVG 折线图：零依赖、体积小、响应式，手帐暖色风格
export function LineChart({ data, title, fields, colors }: {
  data: any[]
  title: string
  fields: { key: string; name: string }[]
  colors: string[]
}) {
  const uid = useId().replace(/:/g, '')
  const wrapRef = useRef<HTMLDivElement>(null)
  const [w, setW] = useState(560)
  const [hover, setHover] = useState<number | null>(null)

  useEffect(() => {
    if (!wrapRef.current) return
    const ro = new ResizeObserver(entries => {
      const cw = entries[0]?.contentRect.width
      if (cw) setW(Math.max(220, cw))
    })
    ro.observe(wrapRef.current)
    return () => ro.disconnect()
  }, [])

  const H = 190, padL = 38, padR = 12, padT = 30, padB = 24
  const plotW = Math.max(10, w - padL - padR), plotH = H - padT - padB
  const pts = data || []
  let maxV = 1
  pts.forEach(d => fields.forEach(f => {
    const v = Number(d[f.key]) || 0
    if (v > maxV) maxV = v
  }))
  // 取整齐上界
  const magnitude = Math.pow(10, Math.floor(Math.log10(maxV)))
  maxV = Math.ceil(maxV / magnitude) * magnitude
  const xAt = (i: number) => padL + (pts.length <= 1 ? plotW / 2 : (i / (pts.length - 1)) * plotW)
  const yAt = (v: number) => padT + plotH - (Math.min(Math.max(v, 0), maxV) / maxV) * plotH
  const fmt = (v: number) => v >= 1048576 ? (v / 1048576).toFixed(1) + 'M' : v >= 1024 ? (v / 1024).toFixed(1) + 'K' : v.toFixed(0)
  const tLabel = (ts: number) => new Date(ts * 1000).toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })

  return (
    <div className="chart" ref={wrapRef}>
      <svg viewBox={`0 0 ${w} ${H}`} width="100%" height={H} role="img" aria-label={title}>
        <defs>
          {fields.map((_, i) => (
            <linearGradient key={i} id={`grad-${uid}-${i}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={colors[i]} stopOpacity="0.28" />
              <stop offset="100%" stopColor={colors[i]} stopOpacity="0.01" />
            </linearGradient>
          ))}
        </defs>
        {/* 网格 + y 轴刻度 */}
        {[0, 0.25, 0.5, 0.75, 1].map(p => {
          const y = padT + plotH * p
          return (
            <g key={p}>
              <line x1={padL} y1={y} x2={w - padR} y2={y} stroke={THEME.line} strokeDasharray="4 4" strokeWidth="1" />
              <text x={padL - 6} y={y + 4} textAnchor="end" fontSize="10" fill={THEME.inkSoft}>{fmt(maxV * (1 - p))}</text>
            </g>
          )
        })}
        {/* x 轴时间（首/中/尾三个） */}
        {pts.length > 0 && [0, Math.floor((pts.length - 1) / 2), pts.length - 1]
          .filter((v, i, a) => a.indexOf(v) === i).map(i => (
            <text key={i} x={xAt(i)} y={H - 6} textAnchor="middle" fontSize="10" fill={THEME.inkSoft}>{tLabel(pts[i].ts)}</text>
          ))}
        {/* 面积 + 折线 */}
        {fields.map((f, fi) => {
          const coords = pts.map((d, i) => [xAt(i), yAt(Number(d[f.key]) || 0)] as const)
          const line = coords.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ')
          const area = pts.length > 1
            ? `${line} L${coords[coords.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)} L${coords[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} Z`
            : ''
          return (
            <g key={f.key}>
              {area && <path d={area} fill={`url(#grad-${uid}-${fi})`} />}
              {pts.length > 1 && <path d={line} fill="none" stroke={colors[fi]} strokeWidth="2.5" strokeLinejoin="round" strokeLinecap="round" />}
            </g>
          )
        })}
        {/* 悬停竖线与数值 */}
        {hover !== null && pts[hover] && (
          <g>
            <line x1={xAt(hover)} y1={padT} x2={xAt(hover)} y2={padT + plotH} stroke={THEME.inkSoft} strokeDasharray="3 3" />
            {fields.map((f, fi) => (
              <circle key={f.key} cx={xAt(hover)} cy={yAt(Number(pts[hover][f.key]) || 0)} r="4" fill={THEME.paper} stroke={colors[fi]} strokeWidth="2.5" />
            ))}
          </g>
        )}
        {/* 透明交互层 */}
        {pts.map((_, i) => (
          <rect key={i} x={xAt(i) - plotW / Math.max(1, pts.length - 1) / 2} y={padT}
            width={plotW / Math.max(1, pts.length - 1)} height={plotH} fill="transparent"
            onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} />
        ))}
      </svg>
      <div className="chart-legend">
        {fields.map((f, i) => <span key={f.key}><i style={{ background: colors[i] }} />{f.name}</span>)}
        {hover !== null && pts[hover] && <span className="chart-tip">{tLabel(pts[hover].ts)} · {fields.map((f, i) => `${f.name} ${fmt(Number(pts[hover][f.key]) || 0)}`).join(' / ')}</span>}
      </div>
    </div>
  )
}

// 暖色渐变条：绿(良好) → 黄(注意) → 红(告警)
function warmColor(v: number, invert: boolean) {
  const good = THEME.sage, mid = THEME.mustard, bad = THEME.accent2
  if (invert) return v < 30 ? bad : v < 70 ? mid : good
  return v > 80 ? bad : v > 60 ? mid : good
}

export function MetricBar({ label, value, suffix = '%', invert = false }: {
  label: string; value: number; suffix?: string; invert?: boolean
}) {
  const v = Math.min(100, Math.max(0, value || 0))
  const color = warmColor(v, invert)
  return (
    <div style={{ marginBottom: 14 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 14 }}>
        <span style={{ color: THEME.inkSoft, fontFamily: 'var(--font-hand)' }}>{label}</span>
        <span style={{ fontWeight: 700, color }}>{(value || 0).toFixed(1)}{suffix}</span>
      </div>
      <div className="metric-bar"><div style={{ width: `${v}%`, background: color }} /></div>
    </div>
  )
}

export function Toast({ msg }: { msg: string }) {
  if (!msg) return null
  return <div className="toast"><IconSpark size={15} /> {msg}</div>
}

// 全局当前服务器横条：各页面共用，点击可回首页切换
export function HostBar({ host, onChange }: {
  host: { hostname: string; ip: string; status: string } | null
  onChange: () => void
}) {
  if (!host) {
    return (
      <div className="hostbar hostbar-empty">
        <span><IconPin size={16} /> 尚未选择服务器</span>
        <button className="btn sm ghost" onClick={onChange}>去首页选择 <IconArrow size={13} /></button>
      </div>
    )
  }
  return (
    <div className="hostbar">
      <span className="hostbar-pin"><IconPin size={18} /></span>
      <span className="hostbar-label">当前服务器</span>
      <strong className="hostbar-name">{host.hostname}</strong>
      <span className="hostbar-ip">({host.ip})</span>
      <span className={`badge ${host.status}`}>{host.status === 'online' ? '在线' : '离线'}</span>
      <button className="btn sm ghost" onClick={onChange} style={{ marginLeft: 'auto' }}>切换服务器 <IconSwitch size={14} /></button>
    </div>
  )
}

export function fmtTime(ts: number) {
  if (!ts) return '-'
  return new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false })
}
