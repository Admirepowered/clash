import React, { useMemo, useState } from 'react'

export default function Logs({ logs, level, onChangeLevel, paused, onTogglePause, onClear }) {
  const [keyword, setKeyword] = useState('')

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase()
    if (!kw) return logs
    return logs.filter((l) => (l.payload || '').toLowerCase().includes(kw) || (l.type || '').toLowerCase().includes(kw))
  }, [logs, keyword])

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">实时日志 ({filtered.length})</h2>
        <div className="toolbar">
          <select className="select" value={level} onChange={(e) => onChangeLevel(e.target.value)}>
            <option value="debug">debug</option>
            <option value="info">info</option>
            <option value="warning">warning</option>
            <option value="error">error</option>
          </select>
          <input
            className="input"
            style={{ width: 220 }}
            placeholder="过滤日志内容..."
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
          />
          <button className="btn" onClick={onTogglePause}>{paused ? '继续' : '暂停'}</button>
          <button className="btn btn-danger" onClick={onClear}>清空</button>
        </div>
      </div>

      <div className="log-box">
        {filtered.length === 0 ? (
          <div style={{ color: 'var(--text-muted)' }}>等待日志输出...</div>
        ) : (
          filtered.map((item) => (
            <div className="log-line" key={item.id}>
              <span style={{ color: 'var(--text-muted)', flexShrink: 0 }}>{item.time}</span>
              <span className={`log-${item.type}`} style={{ width: 62, flexShrink: 0, textTransform: 'uppercase' }}>
                [{item.type}]
              </span>
              <span style={{ wordBreak: 'break-all' }}>{item.payload}</span>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
