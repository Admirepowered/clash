import React, { useMemo, useState } from 'react'
import { apiFetch, formatBytes } from '../api'

export default function Connections({ connections, paused, onTogglePause, notify }) {
  const [keyword, setKeyword] = useState('')

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    const list = connections || []
    if (!kw) return list
    return list.filter((c) => {
      const m = c.metadata || {}
      const target = `${m.host || m.destinationIP || ''}:${m.destinationPort || ''}`.toLowerCase()
      const chains = (c.chains || []).join(' ').toLowerCase()
      const rule = `${c.rule || ''} ${c.rulePayload || ''}`.toLowerCase()
      return target.includes(kw) || chains.includes(kw) || rule.includes(kw) || (m.sourceIP || '').includes(kw)
    })
  }, [connections, keyword])

  const closeOne = async (id) => {
    try {
      await apiFetch(`/connections/${encodeURIComponent(id)}`, { method: 'DELETE' })
      notify('连接已断开')
    } catch (e) {
      notify(`断开失败: ${e.message}`)
    }
  }

  const closeAll = async () => {
    try {
      await apiFetch('/connections', { method: 'DELETE' })
      notify('已断开全部连接')
    } catch (e) {
      notify(`操作失败: ${e.message}`)
    }
  }

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">连接监控 ({filtered.length})</h2>
        <div className="toolbar">
          <input
            className="input"
            style={{ width: 240 }}
            placeholder="过滤域名 / IP / 规则 / 链路..."
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <button className="btn" onClick={onTogglePause}>
            {paused ? '继续刷新' : '暂停刷新'}
          </button>
          <button className="btn btn-danger" onClick={closeAll}>
            全部断开
          </button>
        </div>
      </div>

      <div className="card" style={{ padding: 0 }}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>目标地址</th>
                <th>类型</th>
                <th>链路</th>
                <th>规则</th>
                <th>下载</th>
                <th>上传</th>
                <th>来源</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 28 }}>
                    暂无活跃连接
                  </td>
                </tr>
              ) : (
                filtered.slice(0, 200).map((c) => {
                  const m = c.metadata || {}
                  const host = m.host || m.destinationIP || '-'
                  return (
                    <tr key={c.id}>
                      <td className="wrap">{host}:{m.destinationPort}</td>
                      <td>
                        <span className="badge badge-blue">{m.network}</span>{' '}
                        <span className="badge">{m.type}</span>
                      </td>
                      <td className="wrap">{(c.chains || []).slice().reverse().join(' → ')}</td>
                      <td className="wrap">
                        {c.rule}{c.rulePayload ? `(${c.rulePayload})` : ''}
                      </td>
                      <td>{formatBytes(c.download)}</td>
                      <td>{formatBytes(c.upload)}</td>
                      <td>{m.sourceIP}:{m.sourcePort}</td>
                      <td>
                        <button className="btn btn-danger btn-sm" onClick={() => closeOne(c.id)}>
                          断开
                        </button>
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
