import React, { useEffect, useState } from 'react'
import { apiFetch, getSecret, setSecret } from '../api'

export default function Settings({ config, onRefresh, notify, onSecretUpdated }) {
  const [form, setForm] = useState({
    port: 0,
    'socks-port': 0,
    'mixed-port': 0,
    'allow-lan': false,
    'bind-address': '*',
    mode: 'rule',
    'log-level': 'info',
    ipv6: false,
    tunEnable: false,
    tunDriver: 'wintun',
  })
  const [secretInput, setSecretInput] = useState(getSecret())
  const [configPath, setConfigPath] = useState('')
  const [yamlPayload, setYamlPayload] = useState('')

  useEffect(() => {
    if (config) {
      setForm({
        port: config.port ?? 0,
        'socks-port': config['socks-port'] ?? 0,
        'mixed-port': config['mixed-port'] ?? 0,
        'allow-lan': !!config['allow-lan'],
        'bind-address': config['bind-address'] || '*',
        mode: (config.mode || 'rule').toLowerCase(),
        'log-level': (config['log-level'] || 'info').toLowerCase(),
        ipv6: !!config.ipv6,
        tunEnable: !!config.tun?.enable,
        tunDriver: (config.tun?.driver || 'wintun').toLowerCase(),
      })
    }
  }, [config])

  const saveGeneral = async () => {
    try {
      await apiFetch('/configs', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          port: Number(form.port) || 0,
          'socks-port': Number(form['socks-port']) || 0,
          'mixed-port': Number(form['mixed-port']) || 0,
          'allow-lan': !!form['allow-lan'],
          'bind-address': form['bind-address'],
          mode: form.mode,
          'log-level': form['log-level'],
          ipv6: !!form.ipv6,
          tun: { enable: !!form.tunEnable, driver: form.tunDriver || 'wintun' },
        }),
      })
      notify('运行参数已更新')
      onRefresh()
    } catch (e) {
      notify(`保存失败: ${e.message}`)
    }
  }

  const reloadConfig = async (usePayload) => {
    try {
      const body = usePayload ? { payload: yamlPayload } : { path: configPath.trim() }
      await apiFetch('/configs?force=true', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      notify('配置已热重载')
      onRefresh()
    } catch (e) {
      notify(`重载失败: ${e.message}`)
    }
  }

  const saveSecret = () => {
    setSecret(secretInput.trim())
    notify('API Secret 已更新')
    onSecretUpdated()
  }

  return (
    <div>
      <div className="page-header">
        <h2 className="page-title">系统配置</h2>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title">基础运行参数</div>
          <button className="btn btn-primary" onClick={saveGeneral}>应用修改</button>
        </div>
        <div className="form-grid">
          <div className="field">
            <label>运行模式</label>
            <select className="select" value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value })}>
              <option value="rule">Rule (规则)</option>
              <option value="global">Global (全局)</option>
              <option value="direct">Direct (直连)</option>
            </select>
          </div>
          <div className="field">
            <label>日志级别</label>
            <select className="select" value={form['log-level']} onChange={(e) => setForm({ ...form, 'log-level': e.target.value })}>
              <option value="debug">debug</option>
              <option value="info">info</option>
              <option value="warning">warning</option>
              <option value="error">error</option>
              <option value="silent">silent</option>
            </select>
          </div>
          <div className="field">
            <label>Mixed 端口</label>
            <input className="input" type="number" value={form['mixed-port']} onChange={(e) => setForm({ ...form, 'mixed-port': e.target.value })} />
          </div>
          <div className="field">
            <label>HTTP 端口</label>
            <input className="input" type="number" value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} />
          </div>
          <div className="field">
            <label>SOCKS5 端口</label>
            <input className="input" type="number" value={form['socks-port']} onChange={(e) => setForm({ ...form, 'socks-port': e.target.value })} />
          </div>
          <div className="field">
            <label>绑定地址 (bind-address)</label>
            <input className="input" value={form['bind-address']} onChange={(e) => setForm({ ...form, 'bind-address': e.target.value })} />
          </div>
          <div className="field">
            <label>允许局域网连接 (allow-lan)</label>
            <select className="select" value={String(form['allow-lan'])} onChange={(e) => setForm({ ...form, 'allow-lan': e.target.value === 'true' })}>
              <option value="false">关闭</option>
              <option value="true">开启</option>
            </select>
          </div>
          <div className="field">
            <label>IPv6</label>
            <select className="select" value={String(form.ipv6)} onChange={(e) => setForm({ ...form, ipv6: e.target.value === 'true' })}>
              <option value="false">关闭</option>
              <option value="true">开启</option>
            </select>
          </div>
          <div className="field">
            <label>TUN 模式（需管理员权限）</label>
            <select className="select" value={String(form.tunEnable)} onChange={(e) => setForm({ ...form, tunEnable: e.target.value === 'true' })}>
              <option value="false">关闭</option>
              <option value="true">开启</option>
            </select>
          </div>
          <div className="field">
            <label>TUN 驱动（均已内嵌官方签名驱动）</label>
            <select className="select" value={form.tunDriver} onChange={(e) => setForm({ ...form, tunDriver: e.target.value })}>
              <option value="wintun">Wintun (推荐)</option>
              <option value="tap">TAP-Windows6 (OpenVPN)</option>
            </select>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title">配置热重载</div>
        </div>
        <div className="toolbar" style={{ marginBottom: 12 }}>
          <input
            className="input"
            style={{ flex: 1, minWidth: 240 }}
            placeholder="配置文件绝对路径（留空则重载默认配置文件）"
            value={configPath}
            onChange={(e) => setConfigPath(e.target.value)}
          />
          <button className="btn btn-primary" onClick={() => reloadConfig(false)}>从文件重载</button>
        </div>
        <div className="field">
          <label>或直接提交 YAML 配置内容热重载</label>
          <textarea
            className="textarea"
            rows={5}
            placeholder="粘贴完整 Clash YAML 配置..."
            value={yamlPayload}
            onChange={(e) => setYamlPayload(e.target.value)}
          />
          <div>
            <button className="btn" disabled={!yamlPayload.trim()} onClick={() => reloadConfig(true)}>
              应用 YAML 重载
            </button>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div className="card-title">控制端口认证 (Secret)</div>
        </div>
        <div className="toolbar">
          <input
            className="input"
            type="password"
            style={{ width: 280 }}
            placeholder="未设置 secret 请留空"
            value={secretInput}
            onChange={(e) => setSecretInput(e.target.value)}
          />
          <button className="btn btn-primary" onClick={saveSecret}>保存并重连</button>
        </div>
      </div>
    </div>
  )
}
