import React, { useEffect, useState } from 'react'
import { api } from '../api'
import { useHosts } from '../context'
import { Toast, HostBar } from '../components'
import { IconFolder, IconFile } from '../Icons'

interface Item { name: string; is_dir: boolean; size: number; mode: string }

export default function FileManager({ onSwitch }: { onSwitch: () => void }) {
  const { currentHost, currentId } = useHosts()
  const [path, setPath] = useState('/etc')
  const [items, setItems] = useState<Item[]>([])
  const [currentPath, setCurrentPath] = useState('')
  const [editor, setEditor] = useState<{ path: string; content: string } | null>(null)
  const [toast, setToast] = useState('')
  const [clipboard, setClipboard] = useState<{ path: string; name: string; isDir: boolean } | null>(null)

  const flash = (m: string) => { setToast(m); setTimeout(() => setToast(''), 2500) }

  const listDir = (p: string) => {
    if (!currentId) return
    api.command(currentId, 'list_dir', { path: p }).then(res => {
      if (res.ok && res.data) {
        setItems(res.data.items || [])
        setCurrentPath(res.data.path || p)
        setPath(p)
      } else flash('列目录失败: ' + res.message)
    })
  }
  useEffect(() => { setEditor(null); setClipboard(null); if (currentId) listDir(path) }, [currentId])

  const openFile = (p: string) => {
    api.command(currentId, 'read_file', { path: p }).then(res => {
      if (res.ok && res.data) setEditor({ path: res.data.path, content: res.data.content || '' })
      else flash('读取失败: ' + res.message)
    })
  }
  const saveFile = () => {
    if (!editor) return
    api.command(currentId, 'write_file', { path: editor.path, content: editor.content }).then(res => {
      flash(res.ok ? '保存成功' : '保存失败: ' + res.message)
    })
  }
  const paste = () => {
    if (!clipboard || clipboard.isDir) return
    const target = currentPath.replace(/\/$/, '') + '/' + clipboard.name
    api.command(currentId, 'write_file', { path: target, content: '' }).then(res => {
      flash(res.ok ? '已创建文件（内容需在编辑器中填写）' : '失败: ' + res.message)
      listDir(currentPath)
    })
  }

  const goUp = () => {
    if (!currentPath || currentPath === '/') return
    const parent = currentPath.replace(/\/$/, '').split('/').slice(0, -1).join('/') || '/'
    listDir(parent)
  }

  return (
    <div>
      <div className="page-title"><IconFolder size={23} /> 文件管理</div>
      <HostBar host={currentHost} onChange={onSwitch} />

      {!currentId ? <div className="panel"><div className="empty">请先在首页点选一台服务器</div></div> : (
        <>
          <div className="panel">
            <div className="path-box">
              <input value={path} onChange={e => setPath(e.target.value)} onKeyDown={e => e.key === 'Enter' && listDir(path)} placeholder="输入绝对路径" />
              <button className="btn" onClick={() => listDir(path)}>前往</button>
              <button className="btn ghost" onClick={goUp}>上级</button>
              <button className="btn ghost" onClick={() => listDir(currentPath)}>刷新</button>
            </div>
            <div className="muted" style={{ marginBottom: 12 }}>当前目录: {currentPath || '-'} · 共 {items.length} 项 · 白名单: /etc, /var/log, /home, /root, /opt, /tmp</div>
            {items.length === 0 ? <div className="empty">该目录为空或无法访问</div> : (
              <div className="table-scroll"><table>
                <thead><tr><th>名称</th><th>类型</th><th>大小</th><th>操作</th></tr></thead>
                <tbody>
                  {items.map(it => {
                    const full = (currentPath.replace(/\/$/, '') || '') + '/' + it.name
                    return (
                      <tr key={it.name}>
                        <td className="file-name">{it.is_dir ? <IconFolder size={16} /> : <IconFile size={16} />} {it.name}</td>
                        <td className="muted">{it.is_dir ? '目录' : it.mode}</td>
                        <td className="muted">{it.is_dir ? '-' : `${(it.size / 1024).toFixed(1)} KB`}</td>
                        <td>
                          <div className="toolbar" style={{ margin: 0 }}>
                            {it.is_dir
                              ? <button className="btn sm ghost" onClick={() => listDir(full)}>打开</button>
                              : <button className="btn sm" onClick={() => openFile(full)}>编辑</button>}
                            <button className="btn sm ghost" onClick={() => setClipboard({ path: full, name: it.name, isDir: it.is_dir })}>复制</button>
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table></div>
            )}
            {clipboard && <button className="btn ghost" style={{ marginTop: 12 }} onClick={paste}>粘贴 "{clipboard.name}" 到当前目录</button>}
          </div>

          {editor && (
            <div className="panel">
              <h3>编辑文件: <span className="muted">{editor.path}</span></h3>
              <textarea className="editor" value={editor.content} onChange={e => setEditor({ ...editor, content: e.target.value })} spellCheck={false} />
              <div className="toolbar" style={{ marginTop: 12 }}>
                <button className="btn" onClick={saveFile}>保存</button>
                <button className="btn ghost" onClick={() => setEditor(null)}>关闭</button>
                <span className="muted">仅允许在白名单目录内写入；敏感文件(ssh密钥/.env/shadow)已被服务端拒绝</span>
              </div>
            </div>
          )}
        </>
      )}
      <Toast msg={toast} />
    </div>
  )
}
