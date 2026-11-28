import React, { createContext, useContext, useEffect, useRef, useState } from 'react'
import { api, Host } from './api'

interface HostCtx {
  hosts: Host[]
  currentHost: Host | null
  currentId: string
  setCurrentId: (id: string) => void
  loading: boolean
  refreshHosts: () => void
}

const Ctx = createContext<HostCtx>(null as any)
export const useHosts = () => useContext(Ctx)

export function HostProvider({ children }: { children: React.ReactNode }) {
  const bootHosts = (typeof window !== 'undefined' && window.__BOOT__?.hosts) || null
  const [hosts, setHosts] = useState<Host[]>((bootHosts as Host[]) || [])
  const [currentId, setCurrentId] = useState<string>(() =>
    (window as any).__PENDING_HOST__ || localStorage.getItem('cp_host') || ''
  )
  const [loading, setLoading] = useState(!bootHosts)
  const currentRef = useRef(currentId)
  currentRef.current = currentId

  const refreshHosts = () => {
    api.hosts().then((hs: Host[]) => {
      setHosts(hs)
      setLoading(false)
      // 当前选中的主机已失效则回退到第一台
      if (!hs.find(h => h.host_id === currentRef.current) && hs.length) {
        setCurrentId(hs[0].host_id)
      }
    }).catch(() => setLoading(false))
  }

  useEffect(() => {
    refreshHosts()
    const t = setInterval(refreshHosts, 10000)
    return () => clearInterval(t)
  }, [])

  useEffect(() => {
    if (currentId) localStorage.setItem('cp_host', currentId)
  }, [currentId])

  const currentHost = hosts.find(h => h.host_id === currentId) || null
  return (
    <Ctx.Provider value={{ hosts, currentHost, currentId, setCurrentId, loading, refreshHosts }}>
      {children}
    </Ctx.Provider>
  )
}
