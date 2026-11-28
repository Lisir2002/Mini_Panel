import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { useHosts } from '../context'
import { Toast, HostBar, fmtTime } from '../components'
import { IconBell } from '../Icons'

export default function Alerts({ onSwitch }: { onSwitch: () => void }) {
  const { currentHost, currentId } = useHosts()
  const [rules, setRules] = useState<any[]>([])
  const [records, setRecords] = useState<any[]>([])
  const [toast, setToast] = useState('')
  const [form, setForm] = useState({ name: '', host_id: '', metric: 'cpu', op: 'gt', threshold: 80, duration: 60, channel: 'webhook', enabled: true })

  // 新建规则默认作用于当前服务器
  useEffect(() => { setForm(f => ({ ...f, host_id: currentId })) }, [currentId])

  const flash = (m: string) => { setToast(m); setTimeout(() => setToast(''), 2500) }
  const load = () => {
    api.rules().then(setRules)
    api.alertRecords().then(setRecords)
  }
  useEffect(() => {
    load()
    const t = setInterval(load, 15000)
    return () => clearInterval(t)
  }, [])

  const add = () => {
    if (!form.name) { flash('请填写规则名称'); return }
    api.addRule(form).then(() => { flash('规则已添加'); setForm({ ...form, name: '' }); load() })
  }

  return (
    <div>
      <div className="page-title"><IconBell size={23} /> 告警中心</div>
      <HostBar host={currentHost} onChange={onSwitch} />

      <div className="panel">
        <h3>新建告警规则</h3>
        <div className="form-row">
          <label>名称</label>
          <input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} placeholder="如: CPU 过高" />
          <label>作用主机</label>
          <select value={form.host_id} onChange={e => setForm({ ...form, host_id: e.target.value })}>
            {currentHost && <option value={currentHost.host_id}>{currentHost.hostname}（当前）</option>}
            <option value="">全部主机</option>
          </select>
        </div>
        <div className="form-row">
          <label>指标</label>
          <select value={form.metric} onChange={e => setForm({ ...form, metric: e.target.value })}>
            <option value="cpu">CPU 使用率</option>
            <option value="mem">内存使用率</option>
            <option value="disk">磁盘使用率</option>
            <option value="load1">负载 (1min)</option>
          </select>
          <label>条件</label>
          <select value={form.op} onChange={e => setForm({ ...form, op: e.target.value })}>
            <option value="gt">大于</option>
            <option value="lt">小于</option>
          </select>
          <label>阈值</label>
          <input type="number" style={{ width: 90 }} value={form.threshold} onChange={e => setForm({ ...form, threshold: +e.target.value })} />
          <label>持续(秒)</label>
          <input type="number" style={{ width: 90 }} value={form.duration} onChange={e => setForm({ ...form, duration: +e.target.value })} />
          <label>通道</label>
          <select value={form.channel} onChange={e => setForm({ ...form, channel: e.target.value })}>
            <option value="webhook">Webhook</option>
            <option value="wecom">企业微信</option>
            <option value="dingtalk">钉钉</option>
          </select>
          <button className="btn" onClick={add}>添加规则</button>
        </div>
        <div className="muted">规则会在指标持续越界指定时长后触发，5 分钟冷却期内不重复通知。新建规则默认作用于当前服务器。</div>
      </div>

      <div className="panel">
        <h3>现有规则 (共 {rules.length})</h3>
        {rules.length === 0 ? <div className="empty">暂无规则</div> : (
          <div className="table-scroll"><table>
            <thead><tr><th>名称</th><th>主机</th><th>条件</th><th>持续</th><th>通道</th><th>状态</th><th>操作</th></tr></thead>
            <tbody>
              {rules.map(r => (
                <tr key={r.id}>
                  <td style={{ fontWeight: 600 }}>{r.name}</td>
                  <td className="muted">{r.host_id || '全部'}</td>
                  <td>{r.metric} {r.op === 'gt' ? '>' : '<'} {r.threshold}</td>
                  <td className="muted">{r.duration}s</td>
                  <td className="muted">{r.channel}</td>
                  <td><span className={`badge ${r.enabled ? 'online' : 'offline'}`}>{r.enabled ? '启用' : '停用'}</span></td>
                  <td>
                    <div className="toolbar" style={{ margin: 0 }}>
                      <button className="btn sm ghost" onClick={() => { api.toggleRule(r.id, !r.enabled).then(load) }}>{r.enabled ? '停用' : '启用'}</button>
                      <button className="btn sm danger" onClick={() => { api.deleteRule(r.id).then(load) }}>删除</button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>

      <div className="panel">
        <h3>告警记录</h3>
        {records.length === 0 ? <div className="empty">暂无告警记录</div> : (
          <div className="table-scroll"><table>
            <thead><tr><th>时间</th><th>级别</th><th>主机</th><th>内容</th></tr></thead>
            <tbody>
              {records.map(r => (
                <tr key={r.id}>
                  <td className="muted">{fmtTime(r.created)}</td>
                  <td><span className="badge offline">{r.level}</span></td>
                  <td className="muted">{r.host_id}</td>
                  <td>{r.message}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
      <Toast msg={toast} />
    </div>
  )
}
