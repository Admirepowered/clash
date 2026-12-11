import React, { useCallback, useEffect, useRef, useState } from 'react'
import { apiFetch, buildWsUrl, formatSpeed, getSecret, setSecret } from './api'
import Overview from './components/Overview.jsx'
import Proxies from './components/Proxies.jsx'
import Subscribe from './components/Subscribe.jsx'
import Connections from './components/Connections.jsx'
import Rules from './components/Rules.jsx'
import Logs from './components/Logs.jsx'
import Settings from './components/Settings.jsx'

const TABS = [
  { id: 'overview', label: '概览' },
  { id: 'proxies', label: '代理' },
  { id: 'subscribe', label: '订阅' },
  { id: 'connections', label: '连接' },
  { id: 'rules', label: '规则' },
  { id: 'logs', label: '日志' },
  { id: 'settings', label: '配置' },
]

export default function App() {
  const [tab, setTab] = useState('overview')
  const [online, setOnline] = useState(false)
  const [version, setVersion] = useState('')
  const [config, setConfig] = useState(null)
  const [proxies, setProxies] = useState({})
  const [providers, setProviders] = useState({})
  const [rules, setRules] = useState([])
  const [traffic, setTraffic] = useState({ up: 0, down: 0 })
  const [trafficHistory, setTrafficHistory] = useState(() =>
    Array.from({ length: 60 }, () => ({ up: 0, down: 0 }))
  )
  const [connections, setConnections] = useState([])
  const [connStats, setConnStats] = useState({ active: 0, uploadTotal: 0, downloadTotal: 0 })
  const [connPaused, setConnPaused] = useState(false)
  const [logs, setLogs] = useState([])
  const [logLevel, setLogLevel] = useState('info')
  const [logPaused, setLogPaused] = useState(false)
  const [authNeeded, setAuthNeeded] = useState(false)
  const [secretDraft, setSecretDraft] = useState(getSecret())
  const [authRev, setAuthRev] = useState(0)
  const [toast, setToast] = useState('')

  const connPausedRef = useRef(connPaused)
  connPausedRef.current = connPaused
  const logPausedRef = useRef(logPaused)
  logPausedRef.current = logPaused
  const logSeqRef = useRef(0)

  const notify = useCallback((msg) => {
    setToast(msg)
    setTimeout(() => setToast((cur) => (cur === msg ? '' : cur)), 2800)
  }, [])

  const loadAll = useCallback(async () => {
    try {
      const [ver, cfg, px, pv, rl] = await Promise.all([
        apiFetch('/version'),
        apiFetch('/configs'),
        apiFetch('/proxies'),
        apiFetch('/providers/proxies').catch(() => ({ providers: {} })),
        apiFetch('/rules'),
      ])
      setVersion(ver?.version || '')
      setConfig(cfg)
      setProxies(px?.proxies || {})
      setProviders(pv?.providers || {})
      setRules(rl?.rules || [])
      setOnline(true)
      setAuthNeeded(false)
    } catch (e) {
      setOnline(false)
      if (e.status === 401) {
        setAuthNeeded(true)
      }
    }
  }, [])

  useEffect(() => {
    loadAll()
  }, [loadAll, authRev])

  // Live traffic WS
  useEffect(() => {
    if (authNeeded) return
    let ws
    let closed = false
    let timer
    const connect = () => {
      ws = new WebSocket(buildWsUrl('/traffic'))
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data)
          const pt = { up: data.up || 0, down: data.down || 0 }
          setTraffic(pt)
          setTrafficHistory((prev) => [...prev.slice(-59), pt])
          setOnline(true)
        } catch {}
      }
      ws.onclose = () => {
        if (!closed) timer = setTimeout(connect, 2500)
      }
    }
    connect()
    return () => {
      closed = true
      clearTimeout(timer)
      ws?.close()
    }
  }, [authNeeded, authRev])

  // Live connections WS
  useEffect(() => {
    if (authNeeded) return
    let ws
    let closed = false
    let timer
    const connect = () => {
      ws = new WebSocket(buildWsUrl('/connections', { interval: 1000 }))
      ws.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data)
          const list = data.connections || []
          setConnStats({
            active: list.length,
            uploadTotal: data.uploadTotal || 0,
            downloadTotal: data.downloadTotal || 0,
          })
          if (!connPausedRef.current) {
            setConnections(list)
          }
        } catch {}
      }
      ws.onclose = () => {
        if (!closed) timer = setTimeout(connect, 2500)
      }
    }
    connect()
    return () => {
      closed = true
      clearTimeout(timer)
      ws?.close()
    }
  }, [authNeeded, authRev])

  // Live logs WS (only active when viewing logs tab to save memory/CPU)
  useEffect(() => {
    if (authNeeded || tab !== 'logs') return
    let ws
    let closed = false
    let timer
    const connect = () => {
      ws = new WebSocket(buildWsUrl('/logs', { level: logLevel }))
      ws.onmessage = (ev) => {
        if (logPausedRef.current) return
        try {
          const data = JSON.parse(ev.data)
          const entry = {
            id: ++logSeqRef.current,
            time: new Date().toLocaleTimeString(),
            type: data.type || 'info',
            payload: data.payload || '',
          }
          setLogs((prev) => {
            const next = [...prev, entry]
            return next.length > 500 ? next.slice(next.length - 500) : next
          })
        } catch {}
      }
      ws.onclose = () => {
        if (!closed) timer = setTimeout(connect, 2500)
      }
    }
    connect()
    return () => {
      closed = true
      clearTimeout(timer)
      ws?.close()
    }
  }, [authNeeded, authRev, tab, logLevel])

  const handleChangeMode = async (mode) => {
    try {
      await apiFetch('/configs', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode }),
      })
      setConfig((c) => (c ? { ...c, mode } : c))
      notify(`已切换到 ${mode.toUpperCase()} 模式`)
    } catch (e) {
      notify(`切换模式失败: ${e.message}`)
    }
  }

  const submitSecret = (e) => {
    e.preventDefault()
    setSecret(secretDraft.trim())
    setAuthNeeded(false)
    setAuthRev((r) => r + 1)
  }

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className={`brand-dot ${online ? '' : 'offline'}`} />
          <div>
            <div className="brand-title">Clash Control</div>
            <div className="brand-ver">{version || (online ? 'Connected' : 'Disconnected')}</div>
          </div>
        </div>

        <nav className="nav">
          {TABS.map((t) => (
            <button
              key={t.id}
              className={`nav-btn ${tab === t.id ? 'active' : ''}`}
              onClick={() => setTab(t.id)}
            >
              <span>{t.label}</span>
              {t.id === 'connections' && <span className="badge">{connStats.active}</span>}
              {t.id === 'rules' && <span className="badge">{rules.length}</span>}
            </button>
          ))}
        </nav>

        <div className="sidebar-stats">
          <div className="stat-mini">
            <div className="stat-mini-label">↓ 下载</div>
            <div className="stat-mini-val" style={{ color: '#60a5fa' }}>{formatSpeed(traffic.down)}</div>
          </div>
          <div className="stat-mini">
            <div className="stat-mini-label">↑ 上传</div>
            <div className="stat-mini-val" style={{ color: '#4ade80' }}>{formatSpeed(traffic.up)}</div>
          </div>
        </div>
      </aside>

      <main className="main">
        {tab === 'overview' && (
          <Overview
            trafficHistory={trafficHistory}
            traffic={traffic}
            connStats={connStats}
            config={config}
            onChangeMode={handleChangeMode}
          />
        )}
        {tab === 'proxies' && (
          <Proxies
            proxies={proxies}
            providers={providers}
            onRefresh={loadAll}
            notify={notify}
          />
        )}
        {tab === 'subscribe' && (
          <Subscribe
            onImported={loadAll}
            notify={notify}
          />
        )}
        {tab === 'connections' && (
          <Connections
            connections={connections}
            paused={connPaused}
            onTogglePause={() => setConnPaused((p) => !p)}
            notify={notify}
          />
        )}
        {tab === 'rules' && <Rules rules={rules} onRefresh={loadAll} />}
        {tab === 'logs' && (
          <Logs
            logs={logs}
            level={logLevel}
            onChangeLevel={setLogLevel}
            paused={logPaused}
            onTogglePause={() => setLogPaused((p) => !p)}
            onClear={() => setLogs([])}
          />
        )}
        {tab === 'settings' && (
          <Settings
            config={config}
            onRefresh={loadAll}
            notify={notify}
            onSecretUpdated={() => setAuthRev((r) => r + 1)}
          />
        )}
      </main>

      {authNeeded && (
        <div className="modal-backdrop">
          <form className="modal" onSubmit={submitSecret}>
            <h3 style={{ marginTop: 0 }}>需要 API Secret</h3>
            <p style={{ color: 'var(--text-muted)', fontSize: 13 }}>
              当前 Clash 控制端口启用了认证，请输入配置文件中的 <code>secret</code>。
            </p>
            <div className="field" style={{ marginBottom: 14 }}>
              <input
                className="input"
                type="password"
                autoFocus
                placeholder="输入 Secret..."
                value={secretDraft}
                onChange={(e) => setSecretDraft(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary" style={{ width: '100%' }}>
              连接控制端口
            </button>
          </form>
        </div>
      )}

      {toast && <div className="toast">{toast}</div>}
    </div>
  )
}
