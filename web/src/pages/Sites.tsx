import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { useHosts } from '../context'
import { Toast, HostBar, fmtTime } from '../components'
import { IconSite, IconRefresh, IconUpload, IconLock, IconArrow, IconSpark } from '../Icons'

type Kind = 'static' | 'app' | 'docker' | 'classic'
const KIND_LABEL: Record<Kind, string> = { static: '静态站', app: '后端应用', docker: '容器', classic: '传统栈' }
const KIND_COLOR: Record<Kind, string> = { static: '#8aa382', app: '#d08a68', docker: '#7d8fa8', classic: '#c7a56b' }

interface Discovered {
  id: number; kind: Kind; identity: string; name: string; domain: string; ports: string
  root_path: string; detail: any; first_seen: number; last_seen: number; adopted: boolean; stale: boolean
}

interface Site {
  id: string; host_id: string; name: string; kind: Kind; source: string; domain: string
  ports: string; root_path: string; unit_name: string; container: string; config_path: string
  probe_url: string; identity?: string; enabled: boolean; last_check?: { healthy: boolean; http_code: number; cert_days_left: number; ts: number }
}

type SubTab = 'overview' | 'config' | 'upload' | 'deploy'

export default function Sites({ onSwitch }: { onSwitch: () => void }) {
  const { currentHost, currentId } = useHosts()
  const [sites, setSites] = useState<Site[]>([])
  const [discovered, setDiscovered] = useState<Discovered[]>([])
  const [toast, setToast] = useState('')
  const [busy, setBusy] = useState(false)
  const [showDiscovered, setShowDiscovered] = useState(false)
  const [selected, setSelected] = useState<Site | null>(null)
  const [subTab, setSubTab] = useState<SubTab>('overview')

  const flash = (m: string) => { setToast(m); setTimeout(() => setToast(''), 3000) }

  const load = () => {
    if (!currentId) return
    api.sites(currentId).then(setSites).catch(() => flash('加载站点失败'))
    api.discovered(currentId).then(setDiscovered).catch(() => {})
  }

  useEffect(() => { setSelected(null); load() }, [currentId])

  const doDiscover = () => {
    if (!currentId) return
    setBusy(true)
    api.discover(currentId).then(res => {
      flash(res.ok ? `扫描完成，发现 ${res.count ?? 0} 个候选` : '扫描失败: ' + res.message)
      api.discovered(currentId).then(setDiscovered)
    }).finally(() => setBusy(false))
  }

  const healthyCount = sites.filter(s => s.last_check?.healthy).length

  return (
    <div>
      <div className="page-title"><IconSite size={23} /> 站点管理</div>
      <HostBar host={currentHost} onChange={onSwitch} />

      {!currentId ? <div className="panel"><div className="empty">请先在首页点选一台服务器</div></div> : (
        <>
          <div className="toolbar">
            <button className="btn" onClick={doDiscover} disabled={busy}>
              <IconRefresh size={15} /> {busy ? '扫描中…' : '重新扫描站点'}
            </button>
            <button className="btn ghost" onClick={load}>刷新</button>
            <span className="muted" style={{ marginLeft: 'auto', fontSize: 13 }}>
              共 {sites.length} 个站点 · {healthyCount} 个正常
            </span>
          </div>

          {/* 发现候选提示条 */}
          {discovered.filter(d => !d.adopted).length > 0 && (
            <div className="discover-banner" onClick={() => setShowDiscovered(v => !v)}>
              <IconSpark size={16} />
              <span>发现 <b>{discovered.filter(d => !d.adopted).length}</b> 个待纳管站点，点击{showDiscovered ? '收起' : '确认'}</span>
              <IconArrow size={15} />
            </div>
          )}
          {showDiscovered && (
            <div className="panel">
              <h3>发现候选 · 确认纳管</h3>
              <p className="muted" style={{ fontSize: 12, marginBottom: 12 }}>
                自动发现靠扫描配置与端口推断，可能有误报。未纳管的站点只读，无法执行写操作。
              </p>
              {discovered.filter(d => !d.adopted).length === 0 ? (
                <div className="empty">暂无待纳管候选</div>
              ) : (
                <div className="discover-list">
                  {discovered.filter(d => !d.adopted).map(d => (
                    <AdoptCard key={d.id} d={d} hostId={currentId} onDone={(msg) => { flash(msg); load() }} />
                  ))}
                </div>
              )}
            </div>
          )}

          {/* 已纳管站点 */}
          {sites.length === 0 ? (
            <div className="panel"><div className="empty">暂无站点。点「重新扫描站点」自动发现，或手动新建。</div></div>
          ) : (
            <div className="server-grid">
              {sites.map(s => (
                <div key={s.id} className="server-card site-card" onClick={() => { setSelected(s); setSubTab('overview') }}>
                  <div className="site-card-top">
                    <span className="site-kind" style={{ background: KIND_COLOR[s.kind] }}>{KIND_LABEL[s.kind] || s.kind}</span>
                    <HealthBadge check={s.last_check} />
                  </div>
                  <div className="site-card-name">{s.name}</div>
                  <div className="site-card-domain">{s.domain || s.probe_url || s.identity || s.id}</div>
                  <div className="site-card-meta">
                    <span>端口 {s.ports || '-'}</span>
                    {s.last_check?.cert_days_left != null && s.last_check.cert_days_left >= 0 && (
                      <span className={s.last_check.cert_days_left < 30 ? 'warn' : ''}>证书剩 {s.last_check.cert_days_left} 天</span>
                    )}
                  </div>
                  <div className="site-card-action"><IconArrow size={13} /> 管理</div>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {/* 站点详情抽屉 */}
      {selected && (
        <div className="drawer-mask" onClick={() => setSelected(null)}>
          <div className="drawer" onClick={e => e.stopPropagation()}>
            <div className="drawer-head">
              <div>
                <div className="drawer-title">{selected.name}</div>
                <div className="muted" style={{ fontSize: 12 }}>{KIND_LABEL[selected.kind]} · {selected.domain || selected.id}</div>
              </div>
              <button className="btn sm ghost" onClick={() => setSelected(null)}>关闭</button>
            </div>
            <div className="drawer-tabs">
              {([['overview', '概览'], ['config', '配置'], ['upload', '上传部署'], ['deploy', '部署记录']] as [SubTab, string][]).map(([k, label]) => (
                <button key={k} className={subTab === k ? 'active' : ''} onClick={() => setSubTab(k)}>{label}</button>
              ))}
            </div>
            <div className="drawer-body">
              {subTab === 'overview' && <OverviewTab site={selected} flash={flash} onReload={load} onUpdated={(s) => setSelected(s)} />}
              {subTab === 'config' && <ConfigTab site={selected} flash={flash} />}
              {subTab === 'upload' && <UploadTab site={selected} flash={flash} />}
              {subTab === 'deploy' && <DeployTab site={selected} flash={flash} />}
            </div>
          </div>
        </div>
      )}
      <Toast msg={toast} />
    </div>
  )
}

function HealthBadge({ check }: { check?: Site['last_check'] }) {
  if (!check || !check.ts) return <span className="badge">未检测</span>
  if (check.healthy) return <span className="badge online">正常 {check.http_code}</span>
  return <span className="badge offline">异常 {check.http_code || '—'}</span>
}

// —— 纳管卡片 ——
function AdoptCard({ d, hostId, onDone }: { d: Discovered; hostId: string; onDone: (msg: string) => void }) {
  const [name, setName] = useState(d.name || d.identity)
  const [domain, setDomain] = useState(d.domain)
  const [root, setRoot] = useState(d.root_path)
  const [busy, setBusy] = useState(false)
  const adopt = () => {
    setBusy(true)
    api.adopt(d.id, hostId, { name, domain, root_path: root, probe_url: domain ? 'http://' + domain : '' })
      .then(res => onDone(res.ok ? `已纳管: ${name}` : '纳管失败: ' + res.message))
      .finally(() => setBusy(false))
  }
  return (
    <div className="adopt-card">
      <div className="adopt-head">
        <span className="site-kind" style={{ background: KIND_COLOR[d.kind] }}>{KIND_LABEL[d.kind] || d.kind}</span>
        <b>{d.identity}</b>
        {d.stale && <span className="badge offline">可能已下线</span>}
      </div>
      <div className="adopt-fields">
        <label>名称<input value={name} onChange={e => setName(e.target.value)} /></label>
        <label>域名<input value={domain} placeholder="example.com" onChange={e => setDomain(e.target.value)} /></label>
        <label>根目录<input value={root} placeholder="/var/www/xxx" onChange={e => setRoot(e.target.value)} /></label>
      </div>
      <div className="adopt-detail">{typeof d.detail === 'string' ? d.detail : JSON.stringify(d.detail)}</div>
      <div className="adopt-actions">
        <button className="btn sm" onClick={adopt} disabled={busy}>{busy ? '纳管中…' : '确认纳管'}</button>
        <button className="btn sm ghost" onClick={() => api.ignoreDiscovered(d.id).then(() => onDone('已忽略'))}>忽略</button>
      </div>
    </div>
  )
}

// —— 概览 tab ——
function OverviewTab({ site, flash, onReload, onUpdated }: { site: Site; flash: (m: string) => void; onReload: () => void; onUpdated: (s: Site) => void }) {
  const [checks, setChecks] = useState<any[]>([])
  const [busy, setBusy] = useState(false)
  useEffect(() => { api.siteChecks(site.id, 60).then(setChecks) }, [site.id])
  const action = (op: string) => {
    setBusy(true)
    api.siteAction(site.id, op).then(res => flash(`${op} ${site.name}: ${res.ok ? '成功' : res.message}`)).finally(() => setBusy(false))
  }
  const doProbe = () => {
    setBusy(true)
    api.probeSite(site.id).then(res => {
      const r = res.result || {}
      flash(r.healthy ? `探测正常 · HTTP ${r.http_code} · ${r.latency_ms}ms` : `探测异常: ${r.note || 'HTTP ' + (r.http_code || '—')}`)
      api.siteChecks(site.id, 60).then(setChecks)
    }).finally(() => setBusy(false))
  }
  const toggle = () => {
    const enabled = !site.enabled
    api.updateSite(site.id, { ...site, enabled }).then(() => { onUpdated({ ...site, enabled }); flash(enabled ? '已启用' : '已停用'); onReload() })
  }
  return (
    <div>
      <div className="toolbar" style={{ marginTop: 0 }}>
        <button className="btn sm" onClick={() => action('restart')} disabled={busy}>重启</button>
        <button className="btn sm ghost" onClick={() => action('start')} disabled={busy}>启动</button>
        <button className="btn sm danger" onClick={() => action('stop')} disabled={busy}>停止</button>
        {site.kind === 'static' && <button className="btn sm ghost" onClick={() => action('reload')} disabled={busy}>Reload</button>}
        <button className="btn sm ghost" onClick={toggle}>{site.enabled ? '停用监控' : '启用监控'}</button>
        <button className="btn sm ghost" onClick={doProbe} disabled={busy}>立即检测</button>
      </div>
      <div className="info-grid">
        <Info label="类型" value={KIND_LABEL[site.kind] || site.kind} />
        <Info label="来源" value={site.source === 'discovered' ? '自动发现' : '手动添加'} />
        <Info label="域名" value={site.domain || '-'} />
        <Info label="端口" value={site.ports || '-'} />
        <Info label="根目录" value={site.root_path || '-'} />
        <Info label="探针地址" value={site.probe_url || '-'} />
        {site.unit_name && <Info label="服务名" value={site.unit_name} />}
        {site.container && <Info label="容器" value={site.container} />}
        {site.config_path && <Info label="配置路径" value={site.config_path} />}
      </div>
      <h3 style={{ marginTop: 18 }}>最近探测</h3>
      {checks.length === 0 ? <div className="empty">暂无探测记录（每 60 秒一次）</div> : (
        <div className="table-scroll"><table>
          <thead><tr><th>时间</th><th>状态</th><th>耗时</th><th>证书</th></tr></thead>
          <tbody>
            {checks.slice(0, 20).map((c, i) => (
              <tr key={i}>
                <td>{fmtTime(c.ts)}</td>
                <td><span className={`badge ${c.healthy ? 'online' : 'offline'}`}>{c.healthy ? '正常 ' + c.http_code : '异常 ' + (c.http_code || '—')}</span></td>
                <td>{c.latency_ms}ms</td>
                <td>{c.cert_days_left >= 0 ? c.cert_days_left + ' 天' : '-'}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
    </div>
  )
}
function Info({ label, value }: { label: string; value: string }) {
  return <div className="info-item"><span>{label}</span><b>{value}</b></div>
}

// —— 配置 tab ——
function ConfigTab({ site, flash }: { site: Site; flash: (m: string) => void }) {
  const [content, setContent] = useState('')
  const [orig, setOrig] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    setLoading(true)
    api.siteConfig(site.id).then(res => {
      if (res.ok && res.data) { setContent(res.data.content || ''); setOrig(res.data.content || '') }
      setLoading(false)
    }).catch(() => setLoading(false))
  }, [site.id])
  const save = () => {
    setBusy(true)
    api.saveSiteConfig(site.id, content).then(res => { flash(res.ok ? '已保存（写前已自动备份）' : '保存失败: ' + res.message) }).finally(() => setBusy(false))
  }
  if (!site.config_path) return <div className="empty">该站点未配置配置文件路径。请在概览里补充后重试。</div>
  if (loading) return <div className="empty">加载配置中…</div>
  return (
    <div>
      <div className="toolbar" style={{ marginTop: 0 }}>
        <span className="muted" style={{ fontSize: 12 }}>{site.config_path}</span>
        <button className="btn sm" onClick={save} disabled={busy || content === orig}>{busy ? '保存中…' : '保存'}</button>
      </div>
      <textarea className="code-editor" value={content} onChange={e => setContent(e.target.value)} spellCheck={false} />
      <p className="muted" style={{ fontSize: 11 }}>写入前 Agent 会自动备份为 .bak.&lt;时间戳&gt;，可在「部署记录」回滚。</p>
    </div>
  )
}

// —— 上传 tab ——
function UploadTab({ site, flash }: { site: Site; flash: (m: string) => void }) {
  const [file, setFile] = useState<File | null>(null)
  const [rel, setRel] = useState('')
  const [reload, setReload] = useState(false)
  const [busy, setBusy] = useState(false)
  const pick = (f: File | null) => { setFile(f); if (f && !rel) setRel(f.name) }
  const upload = () => {
    if (!file) { flash('请先选择文件'); return }
    if (!rel) { flash('请填写站点内相对路径'); return }
    setBusy(true)
    const reader = new FileReader()
    reader.onload = () => {
      const b64 = (reader.result as string).split(',')[1] || ''
      api.uploadFile(site.id, rel, b64, reload).then(res => {
        flash(res.ok ? `上传成功${res.data?.reloaded ? '（已重载）' : ''}` : '上传失败: ' + res.message)
      }).finally(() => setBusy(false))
    }
    reader.readAsDataURL(file)
  }
  return (
    <div>
      <p className="muted" style={{ fontSize: 12, marginBottom: 12 }}>
        文件将写入站点根目录 <code>{site.root_path || '(未设置)'}</code> 下的相对路径。单文件上限 2MB，写入前自动备份。
      </p>
      <div className="upload-zone">
        <IconUpload size={30} />
        <div>{file ? file.name : '点击选择文件'}</div>
        <input type="file" onChange={e => pick(e.target.files?.[0] || null)} />
      </div>
      <label className="field-label">站点内相对路径
        <input value={rel} placeholder="例如 index.html 或 assets/app.js" onChange={e => setRel(e.target.value)} />
      </label>
      <label className="check-line"><input type="checkbox" checked={reload} onChange={e => setReload(e.target.checked)} /> 上传后重载服务</label>
      <button className="btn" onClick={upload} disabled={busy}>{busy ? '上传中…' : '上传部署'}</button>
    </div>
  )
}

// —— 部署记录 tab ——
function DeployTab({ site, flash }: { site: Site; flash: (m: string) => void }) {
  const [list, setList] = useState<any[]>([])
  useEffect(() => { api.siteDeployments(site.id).then(setList) }, [site.id])
  const rollback = (target: string) => {
    api.rollback(site.id, target).then(res => { flash(res.ok ? '已回滚' : '回滚失败: ' + res.message); api.siteDeployments(site.id).then(setList) })
  }
  if (list.length === 0) return <div className="empty">暂无部署记录</div>
  return (
    <div className="table-scroll"><table>
      <thead><tr><th>时间</th><th>文件</th><th>大小</th><th>结果</th><th>操作</th></tr></thead>
      <tbody>
        {list.map(d => (
          <tr key={d.id}>
            <td>{fmtTime(d.ts)}</td>
            <td>{d.filename}</td>
            <td>{d.size} B</td>
            <td><span className={`badge ${d.result ? 'online' : 'offline'}`}>{d.result ? '成功' : '失败'}</span>{d.rolled_back ? ' 已回滚' : ''}</td>
            <td><button className="btn sm ghost" onClick={() => rollback(d.filename)}>回滚</button></td>
          </tr>
        ))}
      </tbody>
    </table></div>
  )
}
