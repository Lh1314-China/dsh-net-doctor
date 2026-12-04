/**
 * dsh-net-doctor — Client 半身（左侧栏「网络」面板）
 *
 * 挂载链路（照 dsh-powang/client.js，2026-12-04 核过 Slots 树）：
 *   slots.inject('sidebar.panellist', () => slots.register({ name: 'sidebar.panellist', id, order, label }, () => h(Icon)))
 *   slots.inject('main', () => slots.register({ name: 'main', key }, () => h(Page)))
 *
 * ⚠️ client bundle 是自注册脚本：window.__ModuleLoader__.load({ id, factory })
 * ⚠️ id 必须等于 package.json 的 name（dsh-net-doctor）
 * 数据全部走 Host 的 /__net-doctor/* 路由，面板本身不做测量。
 */
window.__ModuleLoader__.load({
  id: 'dsh-net-doctor',
  factory: (require) => {
    const React = require('react')
    const h = React.createElement
    const { useState, useEffect, useCallback, useRef } = React

    const PANEL_ID = 'net-doctor'
    const API_STATUS = '/__net-doctor/status'
    const API_BENCH = '/__net-doctor/benchmark'
    const API_APPLY = '/__net-doctor/apply'
    const API_ROLLBACK = '/__net-doctor/rollback'
    const API_CONFIG = '/__net-doctor/config'

    const jfetch = async (url, opts = {}, timeoutMs = 20000) => {
      const ctrl = new AbortController()
      const timer = setTimeout(() => ctrl.abort(), timeoutMs)
      try {
        const res = await fetch(url, { cache: 'no-store', signal: ctrl.signal, ...opts })
        const data = await res.json().catch(() => ({ ok: false, error: 'HTTP ' + res.status }))
        if (!res.ok && !data.error) data.error = 'HTTP ' + res.status
        return data
      } catch (e) {
        const msg = e?.name === 'AbortError' ? '请求超时' : String(e?.message ?? e)
        return { ok: false, error: msg }
      } finally {
        clearTimeout(timer)
      }
    }

    const fmtTime = (iso) => {
      if (!iso) return ''
      const d = new Date(iso)
      if (Number.isNaN(d.getTime())) return ''
      const p = (n) => String(n).padStart(2, '0')
      return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
    }

    const fmtNum = (v, suffix = '') => (v === null || v === undefined ? '—' : `${v}${suffix}`)

    const S = {
      wrap: {
        padding: '18px 20px 40px',
        maxWidth: '820px',
        margin: '0 auto',
        width: '100%',
        height: '100%',
        maxHeight: 'calc(100vh - 132px)',
        overflowY: 'auto',
        overflowX: 'hidden',
        boxSizing: 'border-box',
        scrollbarGutter: 'stable',
      },
      head: { display: 'flex', alignItems: 'baseline', gap: '10px', marginBottom: '14px', flexWrap: 'wrap' },
      title: { fontSize: '17px', fontWeight: 700 },
      sub: { fontSize: '12px', color: 'var(--dsw-text-tertiary, #888)' },
      card: {
        border: '1px solid var(--dsw-border, #e2e2e2)',
        borderRadius: '10px',
        padding: '12px 14px',
        marginBottom: '10px',
        background: 'var(--dsw-surface-secondary, rgba(0,0,0,0.02))',
      },
      cardTitle: { fontSize: '12px', fontWeight: 700, letterSpacing: '0.02em', marginBottom: '8px' },
      kv: { display: 'flex', justifyContent: 'space-between', gap: '12px', fontSize: '12.5px', padding: '3px 0' },
      k: { color: 'var(--dsw-text-tertiary, #888)' },
      v: { fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace' },
      row: { display: 'flex', gap: '8px', alignItems: 'center', marginBottom: '8px', flexWrap: 'wrap' },
      btn: {
        fontSize: '12px',
        padding: '6px 12px',
        borderRadius: '8px',
        cursor: 'pointer',
        border: '1px solid var(--dsw-border, #d0d0d0)',
        background: 'transparent',
        color: 'inherit',
      },
      btnPrimary: {
        fontSize: '12px',
        padding: '6px 12px',
        borderRadius: '8px',
        cursor: 'pointer',
        border: '1px solid rgba(47,158,95,0.45)',
        background: 'rgba(47,158,95,0.12)',
        color: '#2f9e5f',
        fontWeight: 600,
      },
      note: { fontSize: '12px', margin: '4px 0', lineHeight: 1.6 },
      dot: (ok) => ({
        width: '8px',
        height: '8px',
        borderRadius: '50%',
        display: 'inline-block',
        background: ok === null ? '#9a9a9a' : ok ? '#2f9e5f' : '#c23b3b',
        boxShadow: ok ? '0 0 0 3px rgba(47,158,95,0.15)' : ok === false ? '0 0 0 3px rgba(194,59,59,0.12)' : 'none',
        flex: 'none',
      }),
      badge: (ok) => ({
        fontSize: '11px',
        padding: '1px 8px',
        borderRadius: '999px',
        background: ok === null ? 'rgba(120,120,120,0.12)' : ok ? 'rgba(47,158,95,0.12)' : 'rgba(194,59,59,0.10)',
        color: ok === null ? '#777' : ok ? '#2f9e5f' : '#c23b3b',
      }),
      switchRow: { display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12.5px', margin: '6px 0' },
      select: {
        fontSize: '12px',
        padding: '4px 8px',
        borderRadius: '6px',
        border: '1px solid var(--dsw-border, #d0d0d0)',
        background: 'var(--dsw-background, #fff)',
        color: 'inherit',
      },
    }

    // ── 左侧栏图标：信号弧 + 点 ──
    function NetIcon() {
      return h('span', {
        style: {
          display: 'inline-flex',
          alignItems: 'center',
          justifyContent: 'center',
          width: '20px',
          height: '20px',
          borderRadius: '6px',
          border: '1.5px solid currentColor',
          lineHeight: 1,
          opacity: 0.85,
        },
        title: '网络听诊器',
      }, h('svg', { width: '12', height: '12', viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: '2.2', strokeLinecap: 'round' },
        h('circle', { cx: '5', cy: '19', r: '1.6', fill: 'currentColor', stroke: 'none' }),
        h('path', { d: 'M5 12a7 7 0 0 1 7 7' }),
        h('path', { d: 'M5 5a14 14 0 0 1 14 14' }),
      ))
    }

    function KV({ label, value, ok }) {
      return h('div', { style: S.kv },
        h('span', { style: S.k }, label),
        h('span', { style: { ...S.v, color: ok === false ? '#c23b3b' : ok === true ? '#2f9e5f' : 'inherit' } }, value),
      )
    }

    function Toggle({ checked, onChange, label, hint }) {
      return h('div', { style: { margin: '8px 0' } },
        h('label', { style: { ...S.switchRow, cursor: 'pointer' } },
          h('input', { type: 'checkbox', checked, onChange: (e) => onChange(e.target.checked) }),
          h('span', null, label),
          checked ? h('span', { style: S.badge(true) }, '开') : null,
        ),
        hint ? h('div', { style: { fontSize: '11.5px', color: 'var(--dsw-text-tertiary, #888)', marginLeft: '24px', marginTop: '2px', lineHeight: 1.5 } }, hint) : null,
      )
    }

    // ── 主面板 ──
    function NetPage() {
      const [status, setStatus] = useState(null)
      const [cfg, setCfg] = useState({ autoCheck: true, autoCheckSec: 60, autoSwitch: false, primary: '223.5.5.5', secondary: '223.6.6.6' })
      const [loading, setLoading] = useState(true)
      const [busy, setBusy] = useState('')
      const [err, setErr] = useState('')
      const [notice, setNotice] = useState('')
      const [bench, setBench] = useState(null)
      const lastAuto = useRef(0)

      const loadConfig = useCallback(async () => {
        const r = await jfetch(API_CONFIG)
        if (r?.ok && r.config) setCfg((prev) => ({ ...prev, ...r.config }))
      }, [])

      const loadStatus = useCallback(async (fresh) => {
        setLoading(true)
        const r = await jfetch(API_STATUS + (fresh ? '?fresh=1' : ''), {}, 30000)
        if (r?.ok) {
          setStatus(r)
          setErr('')
        } else {
          setErr(r?.error || '体检失败')
        }
        setLoading(false)
      }, [])

      useEffect(() => { loadConfig() }, [loadConfig])
      useEffect(() => { loadStatus(true) }, [loadStatus])

      // 自动检测：只读，不改任何东西
      useEffect(() => {
        if (!cfg.autoCheck) return undefined
        const sec = Math.max(20, Math.min(600, Number(cfg.autoCheckSec) || 60))
        const timer = setInterval(() => { loadStatus(false) }, sec * 1000)
        return () => clearInterval(timer)
      }, [cfg.autoCheck, cfg.autoCheckSec, loadStatus])

      const applyNow = useCallback(async (why) => {
        setBusy('apply')
        setNotice('')
        const r = await jfetch(API_APPLY, { method: 'POST' }, 200000)
        if (r?.ok) setNotice(`${why}：已切换 → ${(r.servers || []).join(', ') || '未知'}`)
        else setErr(`切换未完全成功：${r?.error || '未知错误'}${r?.servers ? `；当前读到 ${r.servers.join(', ')}` : ''}`)
        setBusy('')
        loadStatus(true)
      }, [loadStatus])

      // 自动切换接入：只在「DNS 解析失败」时触发，5 分钟冷却；会弹 UAC
      const firstRun = useRef(true)
      useEffect(() => {
        if (!cfg.autoSwitch || !status?.ok) return
        if (firstRun.current) { firstRun.current = false; return }
        if (!status.dns?.resolveFailed) return
        if (Date.now() - lastAuto.current < 5 * 60_000) return
        lastAuto.current = Date.now()
        applyNow('自动切换：DNS 解析失败')
      }, [status, cfg.autoSwitch, applyNow])

      const rollback = async () => {
        setBusy('rollback')
        setNotice('')
        const r = await jfetch(API_ROLLBACK, { method: 'POST' }, 200000)
        if (r?.ok) setNotice(`已回滚到 DHCP：${(r.servers || []).join(', ') || '未读取到'}`)
        else setErr(`回滚失败：${r?.error || '未知错误'}`)
        setBusy('')
        loadStatus(true)
      }

      const runBench = async () => {
        setBusy('bench')
        const r = await jfetch(API_BENCH, {}, 60000)
        if (r?.ok) setBench(r.rows || [])
        else setErr(`DNS 对比失败：${r?.error || '未知错误'}`)
        setBusy('')
      }

      const saveCfg = async (patch) => {
        const next = { ...cfg, ...patch }
        setCfg(next)
        const qs = new URLSearchParams()
        for (const [k, v] of Object.entries(patch)) qs.set(k, String(v))
        const r = await jfetch(`${API_CONFIG}?${qs.toString()}`, { method: 'POST' })
        if (r?.ok && r.config) setCfg((prev) => ({ ...prev, ...r.config }))
        if (!r?.ok) setErr(r?.error || '保存配置失败')
      }

      const dns = status?.dns
      const tcp = status?.tcp
      const gw = status?.gateway
      const pub = status?.public
      const wifi = status?.wifi
      const healthy = status ? !!status.healthy : null

      return h('div', { style: S.wrap },
        h('div', { style: S.head },
          h('span', { style: S.title }, '网络听诊器'),
          h('span', { style: { display: 'inline-flex', alignItems: 'center', gap: '6px' } },
            h('span', { style: S.dot(healthy) }),
            h('span', { style: S.badge(healthy) }, loading && !status ? '读取中' : status ? (healthy ? '健康' : '有异常') : '不可用'),
          ),
          h('span', { style: S.sub }, status ? `最后检测 ${fmtTime(status.ts)}${status.cached ? '（缓存）' : ''}` : ''),
          h('span', { style: { marginLeft: 'auto', display: 'flex', gap: '8px' } },
            h('button', { style: S.btn, disabled: !!busy, onClick: () => loadStatus(true) }, loading ? '测量中…' : '刷新'),
          ),
        ),

        err ? h('div', { style: { ...S.card, borderColor: '#e0a0a0', color: '#a33' } }, '⚠️ ' + err) : null,
        notice ? h('div', { style: { ...S.card, borderColor: 'rgba(47,158,95,0.45)', color: '#2f9e5f' } }, '✓ ' + notice) : null,

        // 链路
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '链路'),
          h(KV, { label: '网关', value: `${gw?.ip ?? '未探测到'} · RTT ${fmtNum(gw?.avg, 'ms')} · 丢包 ${fmtNum(gw?.lost, `/${gw?.sample ?? 3}`)}` }),
          h(KV, { label: 'DNS 服务器', value: `${pub?.ip ?? '223.5.5.5'} · RTT ${fmtNum(pub?.avg, 'ms')} · 丢包 ${fmtNum(pub?.lost, `/${pub?.sample ?? 3}`)}（ICMP 探测）` }),
          wifi?.ssid ? h(KV, { label: 'Wi-Fi', value: `${wifi.ssid} · ${wifi.band ?? '?'} / 信道 ${wifi.channel ?? '?'} · ${wifi.signal ?? '?'} (${wifi.rssi ?? '?'}) · ${wifi.rate ?? '?'}Mbps` }) : null,
        ),

        // DNS
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, 'DNS'),
          h(KV, { label: '当前配置', value: `${(dns?.servers || []).join(', ') || '未读取到'}${dns?.static ? '（静态）' : '（DHCP）'}` }),
          h(KV, {
            label: `解析 ${status?.host ?? ''}`,
            value: dns?.resolveMs !== null && dns?.resolveMs !== undefined ? `${dns.resolveMs}ms` : `失败${dns?.error ? `（${dns.error}）` : ''}`,
            ok: dns ? dns.resolveMs !== null && dns.resolveMs !== undefined : null,
          }),
          h(KV, {
            label: '对照 www.baidu.com',
            value: dns?.cross?.ok ? `${dns.cross.ms}ms` : '失败',
            ok: dns?.cross ? dns.cross.ok : null,
          }),
          h('div', { style: { ...S.row, marginTop: '8px' } },
            h('button', { style: S.btn, disabled: !!busy, onClick: () => applyNow('手动应用') }, busy === 'apply' ? '等待 UAC…' : '应用 DNS'),
            h('button', { style: S.btn, disabled: !!busy, onClick: rollback }, busy === 'rollback' ? '等待 UAC…' : '回滚到 DHCP'),
            h('button', { style: S.btn, disabled: !!busy, onClick: runBench }, busy === 'bench' ? '测速中…' : 'DNS 对比'),
          ),
          bench ? h('div', { style: { marginTop: '8px' } },
            bench.map((row) => h('div', { key: row.server, style: { ...S.kv, fontSize: '12px' } },
              h('span', { style: S.k }, row.server),
              h('span', { style: { ...S.v, color: row.ok ? '#2f9e5f' : '#c23b3b' } },
                row.ok ? `${row.avg}ms（min ${row.min}）` : `失败 (${row.err || 'unknown'})`),
            )),
          ) : null,
        ),

        // TCP
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, 'TCP'),
          h(KV, {
            label: `${status?.host ?? ''}:443`,
            value: tcp && tcp.min !== null ? `握手 ${tcp.min}–${tcp.max}ms` : '握手失败',
            ok: tcp ? tcp.min !== null : null,
          }),
        ),

        // 判断
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '诊断'),
          (status?.notes || []).map((n, i) => h('div', { key: i, style: S.note }, `· ${n}`)),
          !status ? h('div', { style: S.sub }, '还没有数据') : null,
        ),

        // 自动化
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '自动检测 / 自动切换'),
          h(Toggle, {
            checked: !!cfg.autoCheck,
            onChange: (v) => saveCfg({ autoCheck: v }),
            label: '自动检测（只读，不弹 UAC）',
            hint: '只在面板打开时运行：按间隔重测并刷新，不改系统设置；切走面板后定时器会停。',
          }),
          cfg.autoCheck
            ? h('div', { style: { ...S.switchRow, marginLeft: '24px' } },
                h('span', { style: S.k }, '间隔'),
                h('select', {
                  style: S.select,
                  value: String(cfg.autoCheckSec),
                  onChange: (e) => saveCfg({ autoCheckSec: Number(e.target.value) }),
                }, [30, 60, 120, 300].map((s) => h('option', { key: s, value: String(s) }, `${s} 秒`))),
              )
            : null,
          h(Toggle, {
            checked: !!cfg.autoSwitch,
            onChange: (v) => saveCfg({ autoSwitch: v }),
            label: '自动切换接入（DNS 整体解析失败时，5 分钟冷却）',
            hint: '只在目标域名和对照域名都解析失败时触发（避免把能用的内网解析切掉）；触发会改 DNS 并弹 UAC，只在面板打开时生效。默认关。',
          }),
          h('div', { style: { ...S.sub, marginTop: '6px', lineHeight: 1.6 } },
            `当前目标：${cfg.primary} 主 / ${cfg.secondary || '无'} 备（网卡 ${cfg.interfaceName}）`,
          ),
        ),
      )
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        const slots = (typeof ctx.get === 'function' ? ctx.get('slots') : undefined) || ctx.slots
        if (!slots) return

        slots.inject('sidebar.panellist', () => slots.register(
          { name: 'sidebar.panellist', id: PANEL_ID, order: 75, label: '网络' },
          () => h(NetIcon),
        ))
        slots.inject('main', () => slots.register(
          { name: 'main', key: PANEL_ID },
          () => h(NetPage),
        ))
      },
    }
  },
})
