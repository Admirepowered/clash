import React, { useMemo, useState } from 'react'

export default function Rules({ rules, onRefresh }) {
  const [keyword, setKeyword] = useState('')
  const [limit, setLimit] = useState(150)

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    if (!kw) return rules || []
    return (rules || []).filter(
      (r) =>
        (r.type || '').toLowerCase().includes(kw) ||
        (r.payload || '').toLowerCase().includes(kw) ||
        (r.proxy || '').toLowerCase().includes(kw)
    )
  }, [rules, keyword])

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">路由规则 ({filtered.length})</h2>
        <div className="toolbar">
          <input
            className="input"
            style={{ width: 240 }}
            placeholder="搜索规则类型 / 内容 / 策略..."
            value={keyword}
            onChange={(e) => {
              setKeyword(e.target.value)
              setLimit(150)
            }}
          />
          <button className="btn" onClick={onRefresh}>刷新</button>
        </div>
      </div>

      <div className="card" style={{ padding: 0 }}>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th style={{ width: 60 }}>#</th>
                <th style={{ width: 160 }}>类型</th>
                <th>匹配内容</th>
                <th style={{ width: 180 }}>目标策略</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, limit).map((r, i) => (
                <tr key={`${r.type}-${r.payload}-${i}`}>
                  <td style={{ color: 'var(--text-muted)' }}>{i + 1}</td>
                  <td><span className="badge badge-blue">{r.type}</span></td>
                  <td className="wrap">{r.payload || '-'}</td>
                  <td><span className="badge badge-green">{r.proxy}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {filtered.length > limit && (
          <div style={{ padding: 12, textAlign: 'center' }}>
            <button className="btn" onClick={() => setLimit((l) => l + 200)}>
              加载更多（剩余 {filtered.length - limit} 条）
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
