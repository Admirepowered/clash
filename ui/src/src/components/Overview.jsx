import React, { useEffect, useRef } from 'react'
import { formatBytes, formatSpeed } from '../api'

export default function Overview({ trafficHistory, traffic, connStats, config, onChangeMode }) {
  const canvasRef = useRef(null)

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    const dpr = window.devicePixelRatio || 1
    const rect = canvas.getBoundingClientRect()
    canvas.width = Math.max(rect.width * dpr, 1)
    canvas.height = Math.max(rect.height * dpr, 1)
    ctx.scale(dpr, dpr)

    const w = rect.width
    const h = rect.height
    ctx.clearRect(0, 0, w, h)

    const data = trafficHistory
    const maxVal = Math.max(1024, ...data.map((d) => Math.max(d.up, d.down)))

    // Grid lines
    ctx.strokeStyle = 'rgba(37, 51, 86, 0.6)'
    ctx.lineWidth = 1
    for (let i = 1; i <= 3; i++) {
      const y = (h / 4) * i
      ctx.beginPath()
      ctx.moveTo(0, y)
      ctx.lineTo(w, y)
      ctx.stroke()
    }

    const drawSeries = (key, stroke, fill) => {
      if (data.length < 2) return
      const step = w / (data.length - 1)
      ctx.beginPath()
      data.forEach((pt, idx) => {
        const x = idx * step
        const y = h - 6 - ((pt[key] || 0) / maxVal) * (h - 14)
        if (idx === 0) ctx.moveTo(x, y)
        else ctx.lineTo(x, y)
      })
      ctx.strokeStyle = stroke
      ctx.lineWidth = 2
      ctx.stroke()

      ctx.lineTo(w, h)
      ctx.lineTo(0, h)
      ctx.closePath()
      ctx.fillStyle = fill
      ctx.fill()
    }

    drawSeries('down', '#3b82f6', 'rgba(59, 130, 246, 0.16)')
    drawSeries('up', '#22c55e', 'rgba(34, 197, 94, 0.14)')
  }, [trafficHistory])

  const modes = [
    { id: 'rule', label: '规则 Rule' },
    { id: 'global', label: '全局 Global' },
    { id: 'direct', label: '直连 Direct' },
  ]

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">概览</h2>
        <div className="mode-group">
          {modes.map((m) => (
            <button
              key={m.id}
              className={`mode-btn ${(config?.mode || '').toLowerCase() === m.id ? 'active' : ''}`}
              onClick={() => onChangeMode(m.id)}
            >
              {m.label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid-4">
        <div className="metric-card">
          <div className="metric-label">下载速率</div>
          <div className="metric-value" style={{ color: '#60a5fa' }}>{formatSpeed(traffic.down)}</div>
        </div>
        <div className="metric-card">
          <div className="metric-label">上传速率</div>
          <div className="metric-value" style={{ color: '#4ade80' }}>{formatSpeed(traffic.up)}</div>
        </div>
        <div className="metric-card">
          <div className="metric-label">活跃连接</div>
          <div className="metric-value">{connStats.active}</div>
        </div>
        <div className="metric-card">
          <div className="metric-label">累计流量 (↓ / ↑)</div>
          <div className="metric-value" style={{ fontSize: 16 }}>
            {formatBytes(connStats.downloadTotal)} / {formatBytes(connStats.uploadTotal)}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title">实时速率趋势（最近 60 秒）</div>
          <div className="toolbar" style={{ fontSize: 12 }}>
            <span className="badge badge-blue">下载 ↓</span>
            <span className="badge badge-green">上传 ↑</span>
          </div>
        </div>
        <canvas ref={canvasRef} style={{ width: '100%', height: 220, display: 'block' }} />
      </div>

      {config && (
        <div className="card">
          <div className="card-header">
            <div className="card-title">当前运行状态</div>
          </div>
          <div className="grid-4" style={{ marginBottom: 0 }}>
            <div className="stat-mini">
              <div className="stat-mini-label">Mixed 端口</div>
              <div className="stat-mini-val">{config['mixed-port'] || '-'}</div>
            </div>
            <div className="stat-mini">
              <div className="stat-mini-label">HTTP / SOCKS 端口</div>
              <div className="stat-mini-val">{config.port || '-'} / {config['socks-port'] || '-'}</div>
            </div>
            <div className="stat-mini">
              <div className="stat-mini-label">局域网访问</div>
              <div className="stat-mini-val">{config['allow-lan'] ? '开启' : '关闭'}</div>
            </div>
            <div className="stat-mini">
              <div className="stat-mini-label">日志级别 / IPv6</div>
              <div className="stat-mini-val">{config['log-level']} / {config.ipv6 ? '开' : '关'}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
