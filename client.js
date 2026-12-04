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
    const API_PROFILE = '/__net-doctor/profile'
    const API_SPEED = '/__net-doctor/speed'
    const API_SECURITY = '/__net-doctor/security'
    const API_TUNE = '/__net-doctor/tune'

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
      const [profile, setProfile] = useState(null)
      const [speed, setSpeed] = useState(null)
      const [security, setSecurity] = useState(null)
      const [tune, setTune] = useState(null)
      const [featureBusy, setFeatureBusy] = useState('')
      // 提权类操作共用一个闸：apply / rollback / 套用档案 任一进行中，其余直接跳过
      const uacBusy = useRef(false)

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
          // 页面刚起 / Host 还没热时偶发失败：退避后重试一次（短超时），别让面板停在「读取中」
          await new Promise((res) => setTimeout(res, 400))
          const retry = await jfetch(API_STATUS, {}, 10000)
          if (retry?.ok) {
            setStatus(retry)
            setErr('')
          } else {
            setErr(r?.error || '体检失败')
          }
        }
        setLoading(false)
      }, [])

      useEffect(() => { loadConfig() }, [loadConfig])
      useEffect(() => { loadStatus(true) }, [loadStatus])
      useEffect(() => { loadProfile(); loadTune() }, [])

      // 自动检测：只读，不改任何东西
      useEffect(() => {
        if (!cfg.autoCheck) return undefined
        const sec = Math.max(20, Math.min(600, Number(cfg.autoCheckSec) || 60))
        const timer = setInterval(() => { loadStatus(false) }, sec * 1000)
        return () => clearInterval(timer)
      }, [cfg.autoCheck, cfg.autoCheckSec, loadStatus])

      const applyNow = useCallback(async (why) => {
        // 手动「应用 DNS」与自动切换可能同时触发：只放一个提权进程过去，别叠两个 UAC
        if (uacBusy.current) return
        uacBusy.current = true
        setBusy('apply')
        setNotice('')
        try {
          const r = await jfetch(API_APPLY, { method: 'POST' }, 200000)
          if (r?.ok) {
            setNotice(`${why}：已切换 → ${(r.servers || []).join(', ') || '未知'}`)
            // 冷却只在真的动作完成后才落库；被闸挡住的调用不该白烧 5 分钟
            if (String(why).startsWith('自动切换')) {
              jfetch(`${API_CONFIG}?lastAutoAt=${Date.now()}`, { method: 'POST' }, 10000).catch(() => {})
            }
          } else {
            setErr(`切换未完全成功：${r?.error || '未知错误'}${r?.servers ? `；当前读到 ${r.servers.join(', ')}` : ''}`)
          }
        } finally {
          uacBusy.current = false
          setBusy('')
        }
        loadStatus(true)
      }, [loadStatus])

      // 自动切换接入：只在「DNS 解析失败」时触发，5 分钟冷却持久化到 config（关面板再开不重置）
      const firstRun = useRef(true)
      useEffect(() => {
        if (!cfg.autoSwitch || !status?.ok) return
        if (firstRun.current) { firstRun.current = false; return }
        if (!status.dns?.resolveFailed) return
        if (Date.now() - Number(cfg.lastAutoAt || 0) < 5 * 60_000) return
        applyNow('自动切换：DNS 解析失败')
      }, [status, cfg.autoSwitch, cfg.lastAutoAt, applyNow])

      const rollback = async () => {
        // 与 apply / 套用档案共用闸：UAC 一次只跑一个
        if (uacBusy.current) return
        uacBusy.current = true
        setBusy('rollback')
        setNotice('')
        try {
          const r = await jfetch(API_ROLLBACK, { method: 'POST' }, 200000)
          if (r?.ok) setNotice(`已回滚到 DHCP：${(r.servers || []).join(', ') || '未读取到'}`)
          else setErr(`回滚失败：${r?.error || '未知错误'}`)
        } finally {
          uacBusy.current = false
          setBusy('')
        }
        loadStatus(true)
      }

      const runBench = async () => {
        setBusy('bench')
        const r = await jfetch(API_BENCH, {}, 60000)
        if (r?.ok) setBench(r.rows || [])
        else setErr(`DNS 对比失败：${r?.error || '未知错误'}`)
        setBusy('')
      }

      const loadProfile = async () => {
        const r = await jfetch(API_PROFILE, {}, 30000)
        if (r?.ok) setProfile(r)
        else setProfile({ current: null, profiles: {}, error: r?.error || '读取失败' })
      }

      const loadTune = async () => {
        let r = await jfetch(API_TUNE, {}, 30000)
        if (!r?.ok) {
          await new Promise((res) => setTimeout(res, 400))
          r = await jfetch(API_TUNE, {}, 10000)
        }
        if (r?.ok) setTune(r)
        else setTune({ key: {}, suggestions: [], error: r?.error || '读取失败' })
      }

      const saveProfile = async () => {
        setFeatureBusy('profile')
        setNotice('')
        const r = await jfetch(`${API_PROFILE}?action=save`, { method: 'POST' }, 30000)
        if (r?.ok) {
          setNotice(`已保存网络档案：${r.key}`)
          await loadProfile()
        } else {
          setErr(`保存档案失败：${r?.error || '未知错误'}`)
        }
        setFeatureBusy('')
      }

      const applyProfile = async (key) => {
        // 与 apply / 回滚共用闸：UAC 一次只跑一个
        if (uacBusy.current) return
        uacBusy.current = true
        setFeatureBusy('apply-profile')
        setNotice('')
        try {
          const r = await jfetch(`${API_PROFILE}?action=apply&key=${encodeURIComponent(key)}`, { method: 'POST' }, 200000)
          if (r?.ok) {
            const warn = (r.warnings || []).length ? `（注意：${r.warnings.join('；')}）` : ''
            setNotice(`已套用档案 ${key} → ${(r.servers || []).join(', ') || '未知'}${warn}`)
          } else {
            setErr(`套用档案失败：${r?.error || '未知错误'}`)
          }
        } finally {
          uacBusy.current = false
          setFeatureBusy('')
        }
        loadStatus(true)
      }

      const runSpeed = async () => {
        setFeatureBusy('speed')
        setSpeed(null)
        const r = await jfetch(`${API_SPEED}?bytes=2000000`, {}, 60000)
        setSpeed(r)
        setFeatureBusy('')
      }

      const runSecurity = async () => {
        setFeatureBusy('security')
        setSecurity(null)
        const r = await jfetch(API_SECURITY, {}, 60000)
        if (r?.ok) setSecurity(r)
        else setSecurity({ error: r?.error || '检查失败' })
        setFeatureBusy('')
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

        // 网络档案
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '网络档案'),
          profile?.current
            ? h('div', null,
                h(KV, { label: '当前网络', value: `${profile.current.ssid || profile.current.key} · ${profile.current.label}` }),
                h(KV, {
                  label: '已存档案',
                  value: profile.current.saved
                    ? `${(profile.current.saved.dns || []).join(', ')}${profile.current.saved.matches ? '（与当前一致）' : '（与当前不一致）'}`
                    : '无',
                  ok: profile.current.saved ? profile.current.saved.matches : null,
                }),
                (profile.corruptBackups || []).length
                  ? h('div', { style: { ...S.sub, marginTop: '4px' } }, `有 ${profile.corruptBackups.length} 个损坏备份：${profile.corruptBackups[0]}`)
                  : null,
              )
            : h('div', { style: S.sub }, profile?.error ? `读取失败：${profile.error}` : '读取中…'),
          h('div', { style: { ...S.row, marginTop: '8px' } },
            h('button', { style: S.btn, disabled: !!featureBusy, onClick: saveProfile }, featureBusy === 'profile' ? '保存中…' : '给当前网络建档'),
            h('button', { style: S.btn, disabled: !!featureBusy, onClick: loadProfile }, '刷新'),
          ),
          profile && Object.keys(profile.profiles || {}).length
            ? h('div', { style: { marginTop: '8px' } },
                Object.values(profile.profiles).map((p) => h('div', { key: p.key, style: { ...S.kv, fontSize: '12px' } },
                  h('span', { style: S.k }, p.key),
                  h('span', { style: S.v }, (p.dns || []).join(', ')),
                  h('button', {
                    style: { ...S.btn, fontSize: '11px', padding: '2px 8px', marginLeft: '6px' },
                    disabled: !!featureBusy,
                    onClick: () => applyProfile(p.key),
                  }, '套用'),
                )),
              )
            : null,
        ),

        // 速率
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '速率（手动，消耗流量）'),
          speed
            ? (speed.ok
                ? h('div', null,
                    h(KV, { label: `下载 ${(speed.receivedBytes / 1024 / 1024).toFixed(2)} MB`, value: `${speed.mbps} Mbps · ${speed.seconds}s`, ok: true }),
                    h('div', { style: { ...S.sub, marginTop: '4px' } }, '测的是到 speed.cloudflare.com 的下载速率，不代表所有出口'),
                  )
                : h(KV, { label: '测速失败', value: speed.error || '未知错误', ok: false }))
            : h('div', { style: S.sub }, '还没测过。点一下会下载 2MB。'),
          h('div', { style: { ...S.row, marginTop: '8px' } },
            h('button', { style: S.btn, disabled: !!featureBusy, onClick: runSpeed }, featureBusy === 'speed' ? '测速中…' : '测 2MB'),
          ),
        ),

        // 安全
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '安全（表面体检）'),
          security
            ? (security.error
                ? h('div', { style: S.sub }, `检查失败：${security.error}`)
                : h('div', null,
                    h(KV, {
                      label: 'TLS',
                      value: security.tls?.ok
                        ? `${security.tls.issuer || '?'} · ${security.tls.days === null ? '有效期未知' : `${security.tls.days} 天后到期`}`
                        : security.tls?.kind === 'untrusted'
                          ? '⚠️ 证书不受信任'
                          : `失败：${security.tls?.error || '?'}`,
                      ok: !!security.tls?.ok,
                    }),
                    h(KV, {
                      label: 'DNS 一致性',
                      value: security.dnsConsistency?.verdict || '?',
                      ok: security.dnsConsistency ? !security.dnsConsistency.suspicious : null,
                    }),
                    h(KV, { label: '系统代理', value: security.proxyVpn?.proxyEnabled ? `开（${security.proxyVpn.proxyServer || ''}）` : '关', ok: security.proxyVpn ? !security.proxyVpn.proxyEnabled : null }),
                    h(KV, { label: 'VPN 网卡', value: security.proxyVpn?.vpnAdapters?.length ? security.proxyVpn.vpnAdapters.map((v) => v.name).join(', ') : '无' }),
                    h(KV, { label: '网络类型', value: security.kindLabel }),
                    (security.risks || []).length
                      ? h('div', { style: { marginTop: '6px' } },
                          security.risks.map((r, i) => h('div', { key: i, style: { fontSize: '12px', color: '#c23b3b' } }, `⚠️ ${r}`)),
                        )
                      : h('div', { style: { ...S.sub, marginTop: '6px' } }, '没有发现明显表面风险'),
                  ))
            : h('div', { style: S.sub }, '还没检查。检查 TLS 证书、不同 DNS 解析一致性、系统代理/VPN。'),
          h('div', { style: { ...S.row, marginTop: '8px' } },
            h('button', { style: S.btn, disabled: !!featureBusy, onClick: runSecurity }, featureBusy === 'security' ? '检查中…' : '安全检查'),
          ),
        ),

        // 稳定性
        h('div', { style: S.card },
          h('div', { style: S.cardTitle }, '稳定性建议（只读）'),
          tune
            ? (tune.error
                ? h('div', { style: S.sub }, `读取失败：${tune.error}`)
                : h('div', null,
                    h(KV, { label: 'MIMO 节能', value: tune.key?.mimo || '—' }),
                    h(KV, { label: '漫游主动性', value: tune.key?.roaming || '—' }),
                    h(KV, { label: '吞吐量助推器', value: tune.key?.booster || '—' }),
                    (tune.suggestions || []).map((s, i) => h('div', { key: i, style: S.note }, `· ${s}`)),
                  ))
            : h('div', { style: S.sub }, '读取中…'),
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
            `当前目标：${cfg.primary} 主 / ${cfg.secondary || '无'} 备（网卡 ${status?.iface || cfg.interfaceName || '自动'}）`,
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
