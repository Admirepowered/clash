import React, { useMemo, useState } from 'react'
import { apiFetch } from '../api'

const GROUP_TYPES = new Set(['Selector', 'URLTest', 'Fallback', 'LoadBalance', 'Relay'])
const DELAY_CACHE_KEY = 'clash_ui_proxy_delays'

function loadSavedDelays() {
  try {
    const raw = localStorage.getItem(DELAY_CACHE_KEY)
    const parsed = raw ? JSON.parse(raw) : {}
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function saveDelays(map) {
  try {
    localStorage.setItem(DELAY_CACHE_KEY, JSON.stringify(map))
  } catch {}
}

function getBackendLastDelay(proxy) {
  if (!proxy?.history?.length) return null
  const last = proxy.history[proxy.history.length - 1]
  if (!last) return null
  const ts = last.time ? Date.parse(last.time) : 0
  return { delay: last.delay || 0, time: Number.isFinite(ts) ? ts : 0 }
}

function resolveDelayEntry(name, node, savedMap) {
  const saved = savedMap[name]
  const backend = getBackendLastDelay(node)
  if (saved && backend && backend.delay > 0 && backend.time > (saved.time || 0)) {
    return backend
  }
  if (saved) return saved
  if (backend && backend.delay > 0) return backend
  return null
}

function delayClass(delay) {
  if (!delay) return ''
  if (delay < 150) return 'delay-fast'
  if (delay < 500) return 'delay-mid'
  return 'delay-slow'
}

export default function Proxies({ proxies, providers, onRefresh, notify }) {
  const [testing, setTesting] = useState({})
  const [delays, setDelays] = useState(loadSavedDelays)
  const [testUrl, setTestUrl] = useState('http://www.gstatic.com/generate_204')
  const [keyword, setKeyword] = useState('')

  const { groups, standalone } = useMemo(() => {
    const entries = Object.values(proxies || {})
    const grps = entries.filter((p) => GROUP_TYPES.has(p.type) && Array.isArray(p.all))
    // Keep GLOBAL at the end if present
    grps.sort((a, b) => {
      if (a.name === 'GLOBAL') return 1
      if (b.name === 'GLOBAL') return -1
      return a.name.localeCompare(b.name)
    })
    const nodes = entries.filter((p) => !GROUP_TYPES.has(p.type) && p.name !== 'DIRECT' && p.name !== 'REJECT')
    return { groups: grps, standalone: nodes }
  }, [proxies])

  const selectProxy = async (groupName, proxyName) => {
    try {
      await apiFetch(`/proxies/${encodeURIComponent(groupName)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: proxyName }),
      })
      notify(`已切换 ${groupName} → ${proxyName}`)
      onRefresh()
    } catch (e) {
      notify(`切换失败: ${e.message}`)
    }
  }

  const updateDelayCache = (name, delayVal) => {
    setDelays((prev) => {
      const next = { ...prev, [name]: { delay: delayVal, time: Date.now() } }
      saveDelays(next)
      return next
    })
  }

  const clearDelays = () => {
    setDelays({})
    saveDelays({})
    notify('已清空本地测速记录')
  }

  const testDelay = async (name) => {
    setTesting((s) => ({ ...s, [name]: true }))
    try {
      const qs = new URLSearchParams({ timeout: '5000', url: testUrl }).toString()
      const res = await apiFetch(`/proxies/${encodeURIComponent(name)}/delay?${qs}`)
      updateDelayCache(name, res?.delay || -1)
    } catch {
      updateDelayCache(name, -1)
    } finally {
      setTesting((s) => ({ ...s, [name]: false }))
    }
  }

  const testGroup = async (group) => {
    const targets = (group.all || []).filter((n) => n !== 'DIRECT' && n !== 'REJECT')
    const concurrency = 6
    let idx = 0
    const workers = Array.from({ length: Math.min(concurrency, targets.length) }, async () => {
      while (idx < targets.length) {
        const name = targets[idx++]
        await testDelay(name)
      }
    })
    await Promise.all(workers)
    onRefresh()
  }

  const updateProvider = async (name) => {
    try {
      await apiFetch(`/providers/proxies/${encodeURIComponent(name)}`, { method: 'PUT' })
      notify(`Provider ${name} 更新成功`)
      onRefresh()
    } catch (e) {
      notify(`更新失败: ${e.message}`)
    }
  }

  const healthcheckProvider = async (name) => {
    try {
      await apiFetch(`/providers/proxies/${encodeURIComponent(name)}/healthcheck`)
      notify(`Provider ${name} 健康检查已触发`)
      setTimeout(onRefresh, 1200)
    } catch (e) {
      notify(`检查失败: ${e.message}`)
    }
  }

  const kw = keyword.trim().toLowerCase()

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">代理策略组与节点</h2>
        <div className="toolbar">
          <input
            className="input"
            style={{ width: 200 }}
            placeholder="过滤节点名称或协议..."
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <input
            className="input"
            style={{ width: 250 }}
            title="测速 URL"
            value={testUrl}
            onChange={(e) => setTestUrl(e.target.value)}
          />
          <button className="btn" onClick={clearDelays}>清空测速</button>
          <button className="btn" onClick={onRefresh}>刷新</button>
        </div>
      </div>

      {groups.map((g) => {
        const items = (g.all || []).filter((name) => {
          if (!kw) return true
          const node = proxies[name]
          return name.toLowerCase().includes(kw) || (node?.type || '').toLowerCase().includes(kw)
        })
        if (kw && items.length === 0) return null

        return (
          <div className="card" key={g.name}>
            <div className="card-header">
              <div className="card-title">
                <span>{g.name}</span>
                <span className="badge badge-blue">{g.type}</span>
                {g.now && <span className="badge badge-green">当前: {g.now}</span>}
                <span className="badge">{items.length}</span>
              </div>
              <button className="btn btn-sm" onClick={() => testGroup(g)}>
                全部测速
              </button>
            </div>
            <div className="proxy-grid">
              {items.map((name) => {
                const node = proxies[name]
                const isSelected = g.now === name
                const entry = resolveDelayEntry(name, node, delays)
                const d = entry ? entry.delay : 0
                const testedTip = entry?.time ? `上次测速: ${new Date(entry.time).toLocaleString()}（点击重新测速）` : '点击测速'
                return (
                  <div
                    key={name}
                    className={`proxy-item ${isSelected ? 'selected' : ''}`}
                    onClick={() => g.type === 'Selector' && selectProxy(g.name, name)}
                    title={g.type === 'Selector' ? `点击切换到 ${name}` : name}
                  >
                    <div className="proxy-name">{name}</div>
                    <div className="proxy-meta">
                      <span>
                        <span className="badge badge-purple">{node?.type || 'Proxy'}</span>
                        {node?.udp && <span className="badge" style={{ marginLeft: 4 }}>UDP</span>}
                      </span>
                      <button
                        className="btn btn-sm"
                        style={{ padding: '2px 7px' }}
                        title={testedTip}
                        disabled={testing[name]}
                        onClick={(e) => {
                          e.stopPropagation()
                          testDelay(name)
                        }}
                      >
                        {testing[name] ? '...' : d < 0 ? <span className="delay-slow">超时</span> : d > 0 ? <span className={delayClass(d)}>{d}ms</span> : '测速'}
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        )
      })}

      {Object.keys(providers || {}).length > 0 && (
        <div className="card">
          <div className="card-header">
            <div className="card-title">代理集合 (Proxy Providers)</div>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>名称</th>
                  <th>类型</th>
                  <th>节点数</th>
                  <th>更新时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody>
                {Object.values(providers).map((p) => (
                  <tr key={p.name}>
                    <td>{p.name}</td>
                    <td><span className="badge badge-blue">{p.vehicleType}</span></td>
                    <td>{p.proxies?.length || 0}</td>
                    <td>{p.updatedAt ? new Date(p.updatedAt).toLocaleString() : '-'}</td>
                    <td>
                      <div className="toolbar">
                        <button className="btn btn-sm" onClick={() => updateProvider(p.name)}>更新</button>
                        <button className="btn btn-sm" onClick={() => healthcheckProvider(p.name)}>健康检查</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {groups.length === 0 && standalone.length > 0 && (
        <div className="card">
          <div className="card-header">
            <div className="card-title">所有节点 ({standalone.length})</div>
          </div>
          <div className="proxy-grid">
            {standalone.map((node) => {
              const entry = resolveDelayEntry(node.name, node, delays)
              const d = entry ? entry.delay : 0
              const testedTip = entry?.time ? `上次测速: ${new Date(entry.time).toLocaleString()}（点击重新测速）` : '点击测速'
              return (
                <div key={node.name} className="proxy-item">
                  <div className="proxy-name">{node.name}</div>
                  <div className="proxy-meta">
                    <span className="badge badge-purple">{node.type}</span>
                    <button
                      className="btn btn-sm"
                      title={testedTip}
                      disabled={testing[node.name]}
                      onClick={() => testDelay(node.name)}
                    >
                      {testing[node.name] ? '...' : d < 0 ? <span className="delay-slow">超时</span> : d > 0 ? <span className={delayClass(d)}>{d}ms</span> : '测速'}
                    </button>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
