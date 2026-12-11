import React, { useCallback, useEffect, useState } from 'react'
import { apiFetch, formatBytes } from '../api'

export default function Subscribe({ onImported, notify }) {
  const [profiles, setProfiles] = useState([])
  const [activeId, setActiveId] = useState('')
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [ua, setUa] = useState('clash-verge')
  const [insecure, setInsecure] = useState(false)
  const [busyId, setBusyId] = useState('')

  const loadProfiles = useCallback(async () => {
    try {
      const res = await apiFetch('/configs/profiles')
      setProfiles(res?.profiles || [])
      setActiveId(res?.active || '')
    } catch (e) {
      notify(`加载订阅列表失败: ${e.message}`)
    }
  }, [notify])

  useEffect(() => {
    loadProfiles()
  }, [loadProfiles])

  const doImport = async () => {
    const cleanUrl = url.trim()
    if (!cleanUrl) {
      notify('请输入订阅链接')
      return
    }
    setBusyId('__import__')
    try {
      const res = await apiFetch('/configs/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: name.trim(),
          url: cleanUrl,
          ua: ua.trim() || 'clash-verge',
          insecure,
          save: true,
          force: true,
        }),
      })
      setName('')
      setUrl('')
      notify(`订阅已导入并启用：${res?.filename || ''}（${res?.proxies || 0} 个代理/组，${res?.rules || 0} 条规则）`)
      await loadProfiles()
      onImported()
    } catch (e) {
      notify(`导入失败: ${e.message}`)
    } finally {
      setBusyId('')
    }
  }

  const doActivate = async (profile) => {
    setBusyId(profile.id)
    try {
      const res = await apiFetch(`/configs/profiles/${encodeURIComponent(profile.id)}/activate`, {
        method: 'PUT',
      })
      setActiveId(profile.id)
      notify(`已切换订阅 → ${profile.name}（${res?.proxies || 0} 个代理/组，${res?.rules || 0} 条规则）`)
      await loadProfiles()
      onImported()
    } catch (e) {
      notify(`切换失败: ${e.message}`)
    } finally {
      setBusyId('')
    }
  }

  const doUpdate = async (profile) => {
    setBusyId(profile.id)
    try {
      const res = await apiFetch(`/configs/profiles/${encodeURIComponent(profile.id)}/update`, {
        method: 'POST',
      })
      notify(
        res?.active
          ? `已更新并重载当前订阅：${profile.name}（${res?.proxies || 0} 个代理/组）`
          : `已更新本地缓存：${profile.name}（${res?.proxies || 0} 个代理/组）`
      )
      await loadProfiles()
      if (res?.active) {
        onImported()
      }
    } catch (e) {
      notify(`更新失败: ${e.message}`)
    } finally {
      setBusyId('')
    }
  }

  const doDelete = async (profile) => {
    setBusyId(profile.id)
    try {
      await apiFetch(`/configs/profiles/${encodeURIComponent(profile.id)}`, {
        method: 'DELETE',
      })
      notify(`已删除订阅：${profile.name}`)
      await loadProfiles()
    } catch (e) {
      notify(`删除失败: ${e.message}`)
    } finally {
      setBusyId('')
    }
  }

  const renderUserInfo = (info) => {
    if (!info) return null
    const used = (info.upload || 0) + (info.download || 0)
    const total = info.total || 0
    const pct = total > 0 ? Math.min(100, (used / total) * 100) : 0
    const expireText = info.expire > 0 ? new Date(info.expire * 1000).toLocaleDateString() : '长期有效 / 未提供'
    return (
      <div style={{ marginTop: 8, fontSize: 12, color: 'var(--text-muted)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
          <span>
            已用 {formatBytes(used)} {total > 0 ? `/ ${formatBytes(total)} (${pct.toFixed(1)}%)` : ''}
          </span>
          <span>到期: {expireText}</span>
        </div>
        {total > 0 && (
          <div style={{ height: 6, background: 'var(--bg)', borderRadius: 999, overflow: 'hidden', border: '1px solid var(--border)' }}>
            <div style={{ width: `${pct}%`, height: '100%', background: pct > 85 ? 'var(--red)' : 'var(--accent)' }} />
          </div>
        )}
      </div>
    )
  }

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">订阅管理与切换</h2>
        <button className="btn" onClick={loadProfiles} disabled={!!busyId}>刷新列表</button>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title">导入新订阅</div>
        </div>
        <div className="field" style={{ marginBottom: 12 }}>
          <label>订阅地址 (URL)</label>
          <input
            className="input"
            placeholder="https://example.com/api/v1/client/subscribe?token=..."
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </div>

        <div className="form-grid" style={{ marginBottom: 14 }}>
          <div className="field">
            <label>备注名称（可选，留空自动获取）</label>
            <input
              className="input"
              placeholder="例如：主力机场 / 备用订阅"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="field">
            <label>User-Agent</label>
            <input
              className="input"
              placeholder="clash-verge"
              value={ua}
              onChange={(e) => setUa(e.target.value)}
            />
          </div>
          <div className="field" style={{ justifyContent: 'flex-end' }}>
            <div className="toolbar" style={{ paddingTop: 18 }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, cursor: 'pointer', color: 'var(--text)' }}>
                <input
                  type="checkbox"
                  checked={insecure}
                  onChange={(e) => setInsecure(e.target.checked)}
                />
                跳过 HTTPS 证书校验
              </label>
            </div>
          </div>
        </div>

        <button
          className="btn btn-primary"
          disabled={!!busyId || !url.trim()}
          onClick={doImport}
        >
          {busyId === '__import__' ? '正在拉取并应用...' : '导入并启用订阅'}
        </button>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title">已导入订阅 ({profiles.length})</div>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            点击「切换使用」直接从本地缓存秒切，无需重新下载
          </span>
        </div>

        {profiles.length === 0 ? (
          <div style={{ color: 'var(--text-muted)', padding: '16px 4px', fontSize: 13 }}>
            暂无已保存的订阅，请先在上方导入。
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {profiles.map((item) => {
              const isActive = item.id === activeId
              const isBusy = busyId === item.id
              return (
                <div
                  key={item.id}
                  style={{
                    background: isActive ? 'rgba(34, 197, 94, 0.08)' : 'var(--bg-elev)',
                    border: `1px solid ${isActive ? 'var(--green)' : 'var(--border)'}`,
                    borderRadius: 8,
                    padding: 12,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                    <div style={{ minWidth: 220, flex: 1 }}>
                      <div style={{ fontWeight: 600, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span>{item.name}</span>
                        {isActive && <span className="badge badge-green">当前使用</span>}
                        <span className="badge badge-blue">UA: {item.ua}</span>
                        <span className="badge">代理/组 {item.proxies}</span>
                        <span className="badge">规则 {item.rules}</span>
                        {item.updatedAt > 0 && (
                          <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                            更新于 {new Date(item.updatedAt).toLocaleString()}
                          </span>
                        )}
                      </div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 4, wordBreak: 'break-all' }}>
                        {item.url}
                      </div>
                    </div>

                    <div className="toolbar">
                      {!isActive && (
                        <button
                          className="btn btn-primary btn-sm"
                          disabled={!!busyId}
                          onClick={() => doActivate(item)}
                        >
                          {isBusy ? '切换中...' : '切换使用'}
                        </button>
                      )}
                      <button
                        className="btn btn-sm"
                        disabled={!!busyId}
                        onClick={() => doUpdate(item)}
                      >
                        {isBusy ? '更新中...' : '更新'}
                      </button>
                      <button
                        className="btn btn-danger btn-sm"
                        disabled={!!busyId}
                        onClick={() => doDelete(item)}
                      >
                        删除
                      </button>
                    </div>
                  </div>
                  {renderUserInfo(item.userinfo)}
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
