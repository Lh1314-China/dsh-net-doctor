/**
 * dsh-net-doctor —— 网络听诊器（Host 端）
 *
 * 工具：
 *   net_check           体检：网关 / DNS / TCP / Wi-Fi
 *   net_dns_benchmark   多个 DNS 服务器解析耗时对比
 *   net_apply_dns       切换 DNS（UAC 提权）或回滚到 DHCP
 *
 * 面板接口（给 client.js 用）：
 *   GET  /__net-doctor/status?host=&iface=&fresh=1
 *   GET  /__net-doctor/benchmark?domain=&servers=a,b,c
 *   POST /__net-doctor/apply?primary=&secondary=&iface=
 *   POST /__net-doctor/rollback?iface=
 *   GET  /__net-doctor/config
 *   POST /__net-doctor/config?key=value&...
 *
 * 安全（2026-12-04 独立安全审查后修复，照 dsh-key-vault 的 isTrusted）：
 *   所有路由先过 isTrusted：来源回环 + Host 回环 + Origin 同源 + Sec-Fetch-Site 同源。
 *
 * 设计口径：只做「测」和「可回滚的改」，不假装能加速物理层。
 */
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { Resolver } from 'node:dns'
import net from 'node:net'
import tls from 'node:tls'
import { writeFileSync, readFileSync, rmSync, mkdtempSync, mkdirSync } from 'node:fs'
import { tmpdir, homedir } from 'node:os'
import { join } from 'node:path'

const execFileAsync = promisify(execFile)
const IS_WIN = process.platform === 'win32'

export const name = 'dsh-net-doctor'
export const inject = ['tools']

const textOutput = {
  schema: {
    type: 'object',
    properties: { text: { type: 'string' } },
    additionalProperties: true,
  },
  render: (_args, value) => [
    {
      type: 'text',
      text: typeof value === 'string'
        ? value
        : typeof value?.text === 'string'
          ? value.text
          : JSON.stringify(value, null, 2),
    },
  ],
}

// ── 配置 ─────────────────────────────────────────────────

// 数据目录跟着 DSH_HOME 走：第二实例/测试实例各用各的，不串主实例的数据。
const DSH_HOME = process.env.DSH_HOME || join(homedir(), '.dsh')
const CONFIG_DIR = join(DSH_HOME, 'net-doctor')
const CONFIG_PATH = join(CONFIG_DIR, 'config.json')
const PROFILE_PATH = join(CONFIG_DIR, 'networks.json')
const DEFAULTS = {
  autoCheck: true,
  autoCheckSec: 60,
  autoSwitch: false,
  primary: '223.5.5.5',
  secondary: '223.6.6.6',
  interfaceName: 'WLAN',
  host: 'api.deepseek.com',
}

function readConfig() {
  try {
    const raw = JSON.parse(readFileSync(CONFIG_PATH, 'utf8'))
    return { ...DEFAULTS, ...raw }
  } catch {
    return { ...DEFAULTS }
  }
}

function writeConfig(patch) {
  const next = { ...readConfig(), ...patch }
  try {
    mkdirSync(CONFIG_DIR, { recursive: true })
    writeFileSync(CONFIG_PATH, JSON.stringify(next, null, 2), 'utf8')
  } catch (e) {
    // 写失败要说出来，不能假装已保存
    throw new Error(`配置写盘失败：${e?.message ?? e}`)
  }
  return next
}

// ── 校验 ─────────────────────────────────────────────────

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/

function assertIPv4(value, label) {
  const s = String(value ?? '').trim()
  if (!IPV4.test(s)) throw new Error(`${label} 不是合法 IPv4 地址：${s || '(空)'}`)
  return s
}

/**
 * 网卡名：允许中文（Windows 默认「以太网」）、字母数字、点、下划线、连字符、空格。
 * 拒绝引号/反引号/$/反斜杠/管道等会在 netsh 命令里逃逸的字符。
 */
function assertInterface(value) {
  const s = String(value ?? 'WLAN').trim() || 'WLAN'
  if (s.length > 40) throw new Error(`网卡名过长：${s.slice(0, 40)}…`)
  if (/^["'`$\\|&;<>]/.test(s) || /["'`$\\|&;<>]/.test(s)) {
    throw new Error(`网卡名含非法字符：${s}`)
  }
  if (!/^[\p{L}\p{N}._\- ]+$/u.test(s)) {
    throw new Error(`网卡名不合法：${s}`)
  }
  return s
}

// ── 子进程 ───────────────────────────────────────────────

function runPs(command, timeout = 25000) {
  const wrapped = `try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}; ${command}`
  return execFileAsync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', wrapped], {
    timeout,
    windowsHide: true,
    maxBuffer: 4 * 1024 * 1024,
  }).then((r) => String(r.stdout ?? '').trim())
}

function runPsSafe(command, timeout = 25000) {
  return runPs(command, timeout).catch(() => '')
}

// ── 来源校验（照 dsh-key-vault，2026-12-04 安全审查后修复）──────

function isLoopback(req) {
  const addr = String(req?.socket?.remoteAddress ?? '')
  return addr === '::1' || addr === '127.0.0.1' || addr.startsWith('127.') || addr === '::ffff:127.0.0.1'
}

function isLoopbackHost(rawHost) {
  const raw = String(rawHost ?? '').trim().toLowerCase()
  if (!raw) return false
  let bare = raw
  const v6 = raw.match(/^\[([^\]]+)\](?::\d+)?$/)
  if (v6) bare = v6[1]
  else bare = raw.replace(/:\d+$/, '')
  if (bare === 'localhost' || bare === 'localhost.') return true
  if (bare === '::1' || bare === '0:0:0:0:0:0:0:1') return true
  if (bare.startsWith('127.')) return true
  return false
}

function isTrusted(req) {
  if (!isLoopback(req)) return false
  const site = req?.headers?.['sec-fetch-site']
  if (site !== undefined && site !== 'same-origin') return false
  const host = String(req?.headers?.host ?? '').trim()
  if (!host || !isLoopbackHost(host)) return false
  const origin = req?.headers?.origin
  if (!origin) return true
  if (String(origin).trim().toLowerCase() === 'null') return false
  try {
    const u = new URL(origin)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false
    if (u.host.toLowerCase() !== host.toLowerCase()) return false
    return isLoopbackHost(u.hostname)
  } catch {
    return false
  }
}

// ── 测量原语 ─────────────────────────────────────────────

async function getGateway(iface) {
  const cmd = iface
    ? `(Get-NetIPConfiguration -InterfaceAlias "${iface}" | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4DefaultGateway.NextHop`
    : '(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway } | Select-Object -First 1).IPv4DefaultGateway.NextHop'
  const out = await runPsSafe(cmd)
  const m = out.match(/(\d{1,3}(?:\.\d{1,3}){3})/)
  return m ? m[1] : null
}

async function pingStats(target, count = 3) {
  const out = await runPsSafe(`ping -n ${count} ${target}`)
  const avg = out.match(/(?:Average|平均)\s*=\s*(\d+)\s*ms/i)
  const lost = out.match(/(?:Lost|丢失)\s*=\s*(\d+)/i)
  return {
    avg: avg ? Number(avg[1]) : null,
    lost: lost ? Number(lost[1]) : null,
    sample: count,
  }
}

function dnsProbe(domain, server) {
  return new Promise((resolve) => {
    const resolver = new Resolver()
    if (server) resolver.setServers([server])
    const started = process.hrtime.bigint()
    resolver.resolve4(domain, (err, addrs) => {
      const ms = Math.round(Number(process.hrtime.bigint() - started) / 1e6)
      resolve({ ok: !err, ms, addrs: addrs ?? [], err: err ? err.code || String(err) : null })
    })
  })
}

function tcpProbe(ip, port, timeoutMs = 6000) {
  return new Promise((resolve) => {
    const started = Date.now()
    const socket = net.connect({ host: ip, port })
    socket.setTimeout(timeoutMs)
    let settled = false
    const finish = (value) => {
      if (settled) return
      settled = true
      try { socket.destroy() } catch { /* already gone */ }
      resolve(value)
    }
    socket.once('connect', () => finish(Date.now() - started))
    socket.once('timeout', () => finish(null))
    socket.once('error', () => finish(null))
  })
}

async function wifiInfo() {
  const out = await runPsSafe('netsh wlan show interfaces')
  // 中英文标签都认：中文 Windows 上这些字段名会本地化
  const pick = (patterns) => {
    for (const re of patterns) {
      const m = out.match(re)
      if (m) return m[1].trim()
    }
    return null
  }
  return {
    ssid: pick([/^\s*SSID\s*:\s*(.+)$/m]),
    band: pick([/^\s*Band\s*:\s*(.+)$/m, /^\s*频段\s*:\s*(.+)$/m]),
    channel: pick([/^\s*Channel\s*:\s*(.+)$/m, /^\s*信道\s*:\s*(.+)$/m]),
    signal: pick([/^\s*Signal\s*:\s*(.+)$/m, /^\s*信号\s*:\s*(.+)$/m]),
    rssi: pick([/^\s*Rssi\s*:\s*(.+)$/m]),
    rate: pick([/^\s*Receive rate \(Mbps\)\s*:\s*(.+)$/m, /^\s*接收速率.*:\s*(.+)$/m]),
    radio: pick([/^\s*Radio type\s*:\s*(.+)$/m, /^\s*无线电类型\s*:\s*(.+)$/m]),
    authentication: pick([/^\s*Authentication\s*:\s*(.+)$/m, /^\s*身份验证\s*:\s*(.+)$/m]),
  }
}

async function dnsConfig(iface) {
  const out = await runPsSafe(`netsh interface ip show dns name="${iface}"`)
  const ips = [...out.matchAll(/(\d{1,3}(?:\.\d{1,3}){3})/g)].map((m) => m[1])
  const isStatic = /静态/.test(out) || /Static/i.test(out)
  return { servers: [...new Set(ips)], static: isStatic }
}

// ── 体检（结构化）─────────────────────────────────────────

const CACHE_TTL_MS = 30_000
const HEALTHY_NOTE = '各项都在健康范围内，没有可白捡的加速'
let cache = { at: 0, host: '', iface: '', data: null }

function clearCache() {
  cache = { at: 0, host: '', iface: '', data: null }
}

async function collectStatus({ host, iface, fresh = false } = {}) {
  const cfg = readConfig()
  const domain = String(host || cfg.host || 'api.deepseek.com').trim()
  const ifaceName = assertInterface(iface || cfg.interfaceName)

  if (!fresh && cache.data && cache.host === domain && cache.iface === ifaceName && Date.now() - cache.at < CACHE_TTL_MS) {
    return { ...cache.data, cached: true }
  }

  const gateway = await getGateway(ifaceName)
  const [gwStats, pubStats, wifi, dnsCfg] = await Promise.all([
    gateway ? pingStats(gateway) : Promise.resolve({ avg: null, lost: null, sample: 3 }),
    pingStats('223.5.5.5'),
    wifiInfo(),
    dnsConfig(ifaceName),
  ])

  const dnsTimes = []
  let dnsAddrs = []
  let dnsErr = null
  for (let i = 0; i < 2; i++) {
    const r = await dnsProbe(domain, null)
    if (r.ok) {
      dnsTimes.push(r.ms)
      dnsAddrs = r.addrs
    } else {
      dnsErr = r.err
      break
    }
  }
  const dnsAvg = dnsTimes.length
    ? Math.round(dnsTimes.reduce((a, b) => a + b, 0) / dnsTimes.length)
    : null

  // 对照域名：用来区分「DNS 整体不可用」和「只有某个域名解析失败」
  const cross = await dnsProbe('www.baidu.com', null)
  const resolveFailed = dnsAvg === null && !cross.ok

  const tcpTimes = []
  if (dnsAddrs.length) {
    for (let i = 0; i < 2; i++) {
      const ms = await tcpProbe(dnsAddrs[0], 443)
      if (ms !== null) tcpTimes.push(ms)
    }
  }
  const tcpMin = tcpTimes.length ? Math.min(...tcpTimes) : null
  const tcpMax = tcpTimes.length ? Math.max(...tcpTimes) : null

  const notes = []
  if (gwStats.lost && gwStats.lost > 0) notes.push('网关有丢包——优先查无线/驱动')
  if (gwStats.avg && gwStats.avg > 20) notes.push('网关 RTT 偏高——无线距离/干扰/信道')
  if (pubStats.lost && pubStats.lost > 0) notes.push('出口有丢包——上游链路')
  if (dnsAvg === null) {
    notes.push(cross.ok ? `解析 ${domain} 失败，但对照域名正常——可能是上游/域名问题，不是 DNS 坏了` : 'DNS 整体解析失败——当前 DNS 可能不可用')
  } else if (dnsAvg > 100) {
    notes.push('DNS 解析偏慢——考虑换 223.5.5.5 / 223.6.6.6')
  }
  if (tcpMin !== null && tcpMin > 300) notes.push('TCP 握手偏慢——上游路由或 CDN 节点远')
  if (!notes.length) notes.push(HEALTHY_NOTE)

  const data = {
    ok: true,
    ts: new Date().toISOString(),
    host: domain,
    iface: ifaceName,
    gateway: { ip: gateway, ...gwStats },
    public: { ip: '223.5.5.5', ...pubStats },
    dns: {
      servers: dnsCfg.servers,
      static: dnsCfg.static,
      resolveMs: dnsAvg,
      resolveFailed,
      error: dnsErr,
      addrs: dnsAddrs,
      cross: { domain: 'www.baidu.com', ok: cross.ok, ms: cross.ok ? cross.ms : null },
    },
    tcp: { port: 443, min: tcpMin, max: tcpMax, failed: tcpMin === null },
    wifi,
    notes,
    healthy: notes.length === 1 && notes[0] === HEALTHY_NOTE,
  }

  cache = { at: Date.now(), host: domain, iface: ifaceName, data }
  return data
}

function fmt(value, suffix = '') {
  return value === null || value === undefined ? '—' : `${value}${suffix}`
}

function renderCheckText(data) {
  const lines = []
  const gw = data.gateway
  const pub = data.public
  const dns = data.dns
  const tcp = data.tcp
  const wifi = data.wifi
  lines.push(`🩺 网络体检 · ${new Date(data.ts).toLocaleString('zh-CN', { hour12: false })}`)
  lines.push(`目标：${data.host}:443`)
  lines.push(`数据目录：${CONFIG_DIR}`)
  lines.push('')
  lines.push('[链路]')
  lines.push(`  网关 ${gw.ip ?? '未探测到'}   RTT ${fmt(gw.avg, 'ms')}   丢包 ${fmt(gw.lost, `/${gw.sample}`)}`)
  lines.push(`  DNS 服务器 ${pub.ip}（ICMP 探测） RTT ${fmt(pub.avg, 'ms')}   丢包 ${fmt(pub.lost, `/${pub.sample}`)}`)
  if (wifi.ssid) {
    lines.push(`  Wi-Fi ${wifi.ssid}  ${wifi.band ?? ''} / 信道 ${wifi.channel ?? '?'}  信号 ${wifi.signal ?? '?'} (${wifi.rssi ?? '?'})  ${wifi.rate ?? '?'}Mbps`)
  }
  lines.push('')
  lines.push('[DNS]')
  lines.push(`  当前配置（${data.iface}）：${dns.servers.join(', ') || '未读取到'}${dns.static ? '（静态）' : '（DHCP）'}`)
  if (dns.resolveMs !== null) {
    lines.push(`  冷解析 ${data.host}：${dns.resolveMs}ms（绕过系统缓存；2 次平均）`)
    lines.push(`  对照 www.baidu.com：${dns.cross.ok ? `${dns.cross.ms}ms` : '失败'}`)
  } else {
    lines.push(`  解析 ${data.host}：失败（${dns.error ?? '未知错误'}）`)
    lines.push(`  对照 www.baidu.com：${dns.cross.ok ? '正常' : '也失败'}${dns.resolveFailed ? '（DNS 整体不可用）' : ''}`)
  }
  lines.push('')
  lines.push('[TCP]')
  if (tcp.min !== null) lines.push(`  ${data.host}:443 握手 ${tcp.min}–${tcp.max}ms`)
  else lines.push(`  ${data.host}:443 握手失败`)
  lines.push('')
  lines.push('[判断]')
  for (const n of data.notes) lines.push(`  · ${n}`)
  if (data.cached) lines.push('  · （缓存结果，30 秒内不重复测）')
  return lines.join('\n')
}

// ── DNS 对比 ─────────────────────────────────────────────

const DEFAULT_DNS_SERVERS = ['223.5.5.5', '223.6.6.6', '119.29.29.29', '180.76.76.76']

async function benchmarkDns(domain, servers) {
  const lines = [`📊 DNS 对比 · ${domain}`]
  const rows = []
  for (const server of servers.slice(0, 8)) {
    const times = []
    let ok = false
    let addrs = []
    let err = null
    for (let i = 0; i < 2; i++) {
      const r = await dnsProbe(domain, server)
      if (r.ok) {
        ok = true
        times.push(r.ms)
        addrs = r.addrs
      } else {
        err = r.err
        break
      }
    }
    if (ok) {
      const avg = Math.round(times.reduce((a, b) => a + b, 0) / times.length)
      rows.push({ server, ok: true, avg, min: Math.min(...times), max: Math.max(...times), addrs })
      lines.push(`  ${server.padEnd(15)} ${String(avg).padStart(4)}ms  (min ${Math.min(...times)} / max ${Math.max(...times)})  → ${addrs.slice(0, 2).join(', ')}`)
    } else {
      rows.push({ server, ok: false, err })
      lines.push(`  ${server.padEnd(15)} 失败 (${err ?? 'unknown'})`)
    }
  }
  return { text: lines.join('\n'), rows }
}

// ── 应用 / 回滚 ──────────────────────────────────────────

async function runElevated(scriptBody, logPath) {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-net-doctor-'))
  const log = logPath || join(dir, 'result.log')
  const scriptPath = join(dir, 'apply.ps1')
  const body = [
    "$ErrorActionPreference = 'Continue'",
    `$log = '${log}'`,
    '$lines = @()',
    ...scriptBody,
    '$lines | Out-File -FilePath $log -Encoding ascii',
  ].join('\r\n')

  writeFileSync(scriptPath, `\uFEFF${body}`, 'utf8')

  const quotedScript = scriptPath.replace(/'/g, "''")
  try {
    await execFileAsync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-Command',
        `Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','${quotedScript}'`,
      ],
      { timeout: 180000, windowsHide: true },
    )
  } catch (e) {
    rmSync(dir, { recursive: true, force: true })
    const msg = String(e?.message ?? e)
    if (e?.killed || e?.signal || /timeout|killed/i.test(msg)) {
      throw new Error('提权进程超时：结果未知。UAC 可能还挂着；也可能你之后点了「是」、命令已经执行完。请刷新面板核对，不要直接判定失败。')
    }
    throw new Error(`UAC 提权失败或被取消：${msg}`)
  }

  let logText = ''
  try {
    logText = readFileSync(log, 'utf8').replace(/^\uFEFF/, '').trim()
  } catch { /* no log */ }
  rmSync(dir, { recursive: true, force: true })

  if (!logText) throw new Error('提权进程没有写日志——可能 UAC 被取消，或 netsh 未执行')
  return parseKv(logText)
}

function parseKv(text) {
  const kv = {}
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z-]+)=(.*)$/)
    if (m) kv[m[1]] = m[2]
  }
  return kv
}

async function applyDns({ iface, primary, secondary, flush = true } = {}) {
  const ifaceName = assertInterface(iface)
  const p = assertIPv4(primary, 'primary')
  const s = secondary ? assertIPv4(secondary, 'secondary') : ''

  const script = [
    `(netsh interface ip set dns name="${ifaceName}" static ${p} 2>&1 | Out-Null)`,
    "$lines += ('set-exit=' + $LASTEXITCODE)",
  ]
  if (s) {
    script.push(
      `(netsh interface ip add dns name="${ifaceName}" ${s} index=2 validate=no 2>&1 | Out-Null)`,
      "$lines += ('add-exit=' + $LASTEXITCODE)",
    )
  } else {
    // 显式清空备用：set dns 不会删旧的 index=2，必须逐个 delete
    script.push(
      `$shown = (netsh interface ip show dns name="${ifaceName}" 2>&1 | Out-String)`,
      "$ips = [regex]::Matches($shown, '\\d{1,3}(?:\\.\\d{1,3}){3}') | ForEach-Object { $_.Value } | Select-Object -Unique",
      `foreach ($ip in $ips) { if ($ip -ne '${p}') { netsh interface ip delete dns name="${ifaceName}" $ip 2>&1 | Out-Null } }`,
      "$lines += 'add-exit=cleared'",
    )
  }
  script.push(
    flush ? '(ipconfig /flushdns 2>&1 | Out-Null)' : '$null = 0',
    flush ? "$lines += ('flush-exit=' + $LASTEXITCODE)" : "$lines += 'flush-exit=skipped'",
    `$shown2 = (netsh interface ip show dns name="${ifaceName}" 2>&1 | Out-String)`,
    "$ips2 = [regex]::Matches($shown2, '\\d{1,3}(?:\\.\\d{1,3}){3}') | ForEach-Object { $_.Value } | Select-Object -Unique",
    "$lines += ('servers=' + ($ips2 -join ','))",
  )

  const kv = await runElevated(script)
  clearCache()

  const servers = String(kv.servers || '').split(',').filter(Boolean)
  const setOk = kv['set-exit'] === '0'
  const addOk = s ? kv['add-exit'] === '0' : true
  // 校验回读：结果里必须真的包含主 DNS
  const readbackOk = servers.some((ip) => ip === p)

  return {
    ok: setOk && addOk && readbackOk,
    servers,
    exits: { set: kv['set-exit'], add: kv['add-exit'], flush: kv['flush-exit'] },
    checks: { setOk, addOk, readbackOk },
  }
}

async function rollbackDns({ iface } = {}) {
  const ifaceName = assertInterface(iface)

  const kv = await runElevated([
    `(netsh interface ip set dns name="${ifaceName}" source=dhcp 2>&1 | Out-Null)`,
    "$lines += ('dhcp-exit=' + $LASTEXITCODE)",
    '(ipconfig /flushdns 2>&1 | Out-Null)',
    "$lines += ('flush-exit=' + $LASTEXITCODE)",
    `$shown = (netsh interface ip show dns name="${ifaceName}" 2>&1 | Out-String)`,
    "$ips = [regex]::Matches($shown, '\\d{1,3}(?:\\.\\d{1,3}){3}') | ForEach-Object { $_.Value } | Select-Object -Unique",
    "$lines += ('servers=' + ($ips -join ','))",
  ])
  clearCache()

  const servers = String(kv.servers || '').split(',').filter(Boolean)
  return {
    ok: kv['dhcp-exit'] === '0',
    servers,
    exits: { dhcp: kv['dhcp-exit'], flush: kv['flush-exit'] },
  }
}

// ── 网络档案（校园 / 家庭 / 热点 / 公共）──────────────

function readProfiles() {
  try {
    const raw = JSON.parse(readFileSync(PROFILE_PATH, 'utf8'))
    return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {}
  } catch {
    return {}
  }
}

function writeProfiles(profiles) {
  try {
    mkdirSync(CONFIG_DIR, { recursive: true })
    writeFileSync(PROFILE_PATH, JSON.stringify(profiles, null, 2), 'utf8')
  } catch (e) {
    throw new Error(`档案写盘失败：${e?.message ?? e}`)
  }
  return profiles
}

const NETWORK_LABELS = {
  campus: '校园网（802.1X/企业认证）',
  home: '家庭网络',
  hotspot: '手机热点',
  public: '公共网络（开放）',
  wifi: 'Wi-Fi',
  unknown: '未知网络',
}

function classifyNetwork({ wifi, gateway } = {}) {
  const ssid = String(wifi?.ssid || '')
  const auth = String(wifi?.authentication || '')
  if (/enterprise|802\.1x|eap/i.test(auth)) return 'campus'
  if (/^open$|none/i.test(auth)) return 'public'
  if (/iphone|androidap|hotspot|personal hotspot|个人热点|热点|redmi|huawei|xiaomi|oppo|vivo|realme/i.test(ssid)) return 'hotspot'
  if (/^(192\.168\.|10\.0\.|172\.(1[6-9]|2\d|3[01])\.)/.test(String(gateway || ''))) return 'home'
  if (ssid) return 'wifi'
  return 'unknown'
}

async function currentNetwork(iface) {
  const ifaceName = assertInterface(iface)
  const [wifi, dns, gateway] = await Promise.all([wifiInfo(), dnsConfig(ifaceName), getGateway(ifaceName)])
  const kind = classifyNetwork({ wifi, gateway })
  const key = String(wifi.ssid || gateway || ifaceName).trim()
  const profiles = readProfiles()
  const saved = profiles[key] || null
  return {
    key,
    label: NETWORK_LABELS[kind] || NETWORK_LABELS.unknown,
    kind,
    ssid: wifi.ssid,
    authentication: wifi.authentication,
    gateway,
    dns: dns.servers,
    staticDns: dns.static,
    saved: saved
      ? {
          dns: saved.dns || [],
          updatedAt: saved.updatedAt || null,
          matches: Array.isArray(saved.dns) && saved.dns.join(',') === dns.servers.join(','),
        }
      : null,
    profileCount: Object.keys(profiles).length,
  }
}

async function saveCurrentProfile({ iface, primary, secondary } = {}) {
  const net = await currentNetwork(assertInterface(iface))
  const dns = [assertIPv4(primary, 'primary')]
  if (secondary) dns.push(assertIPv4(secondary, 'secondary'))
  const profiles = readProfiles()
  profiles[net.key] = {
    key: net.key,
    kind: net.kind,
    label: net.label,
    dns,
    ssid: net.ssid || null,
    updatedAt: new Date().toISOString(),
    autoApply: profiles[net.key]?.autoApply === true,
  }
  writeProfiles(profiles)
  return { ok: true, key: net.key, entry: profiles[net.key], count: Object.keys(profiles).length }
}

async function applyProfile({ iface, key } = {}) {
  const ifaceName = assertInterface(iface)
  const profiles = readProfiles()
  const target = profiles[String(key || '')]
  if (!target) throw new Error(`没有这个网络档案：${key || '(空)'}`)
  const dns = Array.isArray(target.dns) ? target.dns : []
  if (!dns.length) throw new Error(`档案 ${key} 没有 DNS 配置`)
  const out = await applyDns({ iface: ifaceName, primary: dns[0], secondary: dns[1] || '' })
  return { ...out, key, applied: dns }
}

// ── 速率 ────────────────────────────────────────────────

const DEFAULT_SPEED_URL = 'https://speed.cloudflare.com/__down?bytes='

async function speedTest({ bytes = 2_000_000, url, timeoutMs = 30000 } = {}) {
  const size = Math.min(20_000_000, Math.max(100_000, Number(bytes) || 2_000_000))
  const target = String(url || `${DEFAULT_SPEED_URL}${size}`)
  const started = Date.now()
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    const res = await fetch(target, { signal: ctrl.signal, cache: 'no-store', redirect: 'follow' })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    let received = 0
    const reader = res.body.getReader()
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      received += value.byteLength
    }
    const seconds = (Date.now() - started) / 1000
    const mbps = seconds > 0 ? (received * 8) / 1e6 / seconds : 0
    return {
      ok: true,
      url: target,
      requestedBytes: size,
      receivedBytes: received,
      seconds: Math.round(seconds * 10) / 10,
      mbps: Math.round(mbps * 10) / 10,
    }
  } catch (e) {
    return { ok: false, url: target, error: e?.name === 'AbortError' ? '超时' : String(e?.message ?? e) }
  } finally {
    clearTimeout(timer)
  }
}

// ── 安全检查（表面体检，不是渗透测试）────────────────────

function tlsCheck(host, port = 443, timeoutMs = 8000) {
  return new Promise((resolve) => {
    let done = false
    const finish = (v) => { if (!done) { done = true; resolve(v) } }
    const socket = tls.connect({ host, port, servername: host, timeout: timeoutMs }, () => {
      try {
        const cert = socket.getPeerCertificate()
        const validTo = cert?.valid_to ? new Date(cert.valid_to) : null
        const days = validTo ? Math.round((validTo.getTime() - Date.now()) / 86_400_000) : null
        finish({
          ok: true,
          subject: cert?.subject?.CN || null,
          issuer: cert?.issuer?.O || cert?.issuer?.CN || null,
          validTo: cert?.valid_to || null,
          days,
        })
      } catch (e) {
        finish({ ok: false, error: String(e?.message ?? e) })
      }
      socket.destroy()
    })
    socket.on('error', (e) => finish({ ok: false, error: e.code || String(e.message) }))
    socket.on('timeout', () => { socket.destroy(); finish({ ok: false, error: 'timeout' }) })
  })
}

const PRIVATE_IP = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/

function isPrivateAddress(ip) {
  return PRIVATE_IP.test(String(ip || ''))
}

async function dnsConsistency(domain) {
  const servers = ['223.5.5.5', '223.6.6.6', '10.128.0.223']
  const targets = [domain, 'www.baidu.com']
  const rows = []
  for (const t of targets) {
    for (const s of servers) {
      const r = await dnsProbe(t, s)
      rows.push({ domain: t, server: s, ok: r.ok, addrs: r.ok ? [...r.addrs].sort() : [], error: r.ok ? null : r.err })
    }
  }
  const privateHits = []
  for (const row of rows) {
    for (const ip of row.addrs) {
      if (isPrivateAddress(ip)) privateHits.push({ domain: row.domain, server: row.server, ip })
    }
  }
  const targetRows = rows.filter((r) => r.domain === domain)
  const allFailed = targetRows.length > 0 && targetRows.every((r) => !r.ok || !r.addrs.length)
  // CDN 域名在不同 DNS 上给不同节点是正常调度，不能拿「IP 不一致」当劫持证据。
  // 真正的危险信号是：解析出私有/保留地址，或所有 DNS 都失败。
  const suspicious = privateHits.length > 0 || allFailed
  return {
    domain,
    rows,
    privateHits,
    allFailed,
    suspicious,
    verdict: privateHits.length
      ? `⚠️ 解析结果含私有/保留地址（${privateHits.map((h) => h.ip).slice(0, 3).join(', ')}），可能被劫持`
      : allFailed
        ? '⚠️ 目标域名在所有 DNS 上解析失败'
        : '正常（不同 DNS 给不同 CDN 节点属正常调度）',
  }
}

async function proxyVpnStatus() {
  const proxyJson = await runPsSafe(
    "Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL | ConvertTo-Json -Compress",
  )
  let proxy = null
  try { proxy = JSON.parse(proxyJson || 'null') } catch { proxy = null }
  const adapterJson = await runPsSafe(
    "Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name,InterfaceDescription,LinkSpeed | ConvertTo-Json -Compress",
  )
  let adapters = []
  try { adapters = JSON.parse(adapterJson || '[]') } catch { adapters = [] }
  if (!Array.isArray(adapters)) adapters = [adapters]
  const vpnPattern = /tap|wireguard|openvpn|wintun|pptp|l2tp|sstp|ikev2|vpn|clash|sing-box|singbox|utun|tun/i
  const vpns = adapters.filter((a) => vpnPattern.test(String(a.InterfaceDescription || a.Name || '')))
  const defaultRoute = await runPsSafe("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).InterfaceAlias")
  return {
    proxyEnabled: proxy?.ProxyEnable === 1,
    proxyServer: proxy?.ProxyServer || null,
    autoConfigUrl: proxy?.AutoConfigURL || null,
    vpnAdapters: vpns.map((a) => ({ name: a.Name, desc: a.InterfaceDescription })),
    defaultRouteIf: defaultRoute || null,
    defaultRouteViaVpn: vpns.some((a) => a.Name === defaultRoute),
  }
}

async function securityCheck({ host, iface } = {}) {
  const cfg = readConfig()
  const domain = String(host || cfg.host || 'api.deepseek.com').trim()
  const ifaceName = assertInterface(iface || cfg.interfaceName)
  const gateway = await getGateway(ifaceName)
  const [tlsInfo, consistency, proxyVpn, wifi] = await Promise.all([
    tlsCheck(domain),
    dnsConsistency(domain),
    proxyVpnStatus(),
    wifiInfo(),
  ])
  const kind = classifyNetwork({ wifi, gateway })
  const risks = []
  if (!tlsInfo.ok) risks.push(`TLS 连接失败：${tlsInfo.error}`)
  else if (tlsInfo.days !== null && tlsInfo.days < 0) risks.push('证书已过期')
  else if (tlsInfo.days !== null && tlsInfo.days < 14) risks.push(`证书将在 ${tlsInfo.days} 天后过期`)
  if (consistency.suspicious) risks.push(consistency.verdict.replace(/^⚠️\s*/, ''))
  if (proxyVpn.proxyEnabled) risks.push('系统代理已开启（流量经过本地代理）')
  if (kind === 'public') risks.push('当前是开放 Wi-Fi，未加密，避免敏感操作')
  return {
    ok: true,
    host: domain,
    iface: ifaceName,
    kind,
    kindLabel: NETWORK_LABELS[kind] || NETWORK_LABELS.unknown,
    tls: tlsInfo,
    dnsConsistency: consistency,
    proxyVpn,
    risks,
    safe: risks.length === 0,
  }
}

// ── 网卡稳定性建议（只读）────────────────────────────────

async function tuneCheck(iface) {
  const ifaceName = assertInterface(iface)
  const advJson = await runPsSafe(
    `Get-NetAdapterAdvancedProperty -Name "${ifaceName}" -ErrorAction SilentlyContinue | Select-Object DisplayName,DisplayValue | ConvertTo-Json -Compress`,
  )
  let adv = []
  try { adv = JSON.parse(advJson || '[]') } catch { adv = [] }
  if (!Array.isArray(adv)) adv = [adv]
  const find = (re) => adv.find((a) => re.test(String(a.DisplayName || '')))
  const mimo = find(/MIMO|节能模式|功率模式/i)
  const roam = find(/漫游|Roaming/i)
  const booster = find(/吞吐|Throughput/i)
  const apsd = find(/U-APSD/i)
  const suggestions = []
  if (mimo && /自动|auto/i.test(String(mimo.DisplayValue))) {
    suggestions.push('MIMO 节能是「自动」：插电场景可改「无 SMPS」，减少吞吐波动（略增耗电）')
  }
  if (roam && (/高|High/i.test(String(roam.DisplayValue)) || /^\s*[34]\s*\./.test(String(roam.DisplayValue)))) {
    suggestions.push('漫游主动性偏高：固定位置使用时调低，减少无故重连')
  }
  if (booster && /禁用|Disable/i.test(String(booster.DisplayValue))) {
    suggestions.push('吞吐量助推器关闭：信号好可开；弱网时反而可能更抖')
  }
  if (!suggestions.length) suggestions.push('网卡高级设置没有明显可调项')
  return {
    ok: true,
    iface: ifaceName,
    advanced: adv.map((a) => ({ name: a.DisplayName, value: a.DisplayValue })).slice(0, 40),
    key: {
      mimo: mimo?.DisplayValue || null,
      roaming: roam?.DisplayValue || null,
      booster: booster?.DisplayValue || null,
      uapsd: apsd?.DisplayValue || null,
    },
    suggestions,
  }
}

// ── HTTP 面板接口 ────────────────────────────────────────

const sendJson = (res, data, status = 200) => {
  try {
    res.statusCode = status
    res.setHeader('content-type', 'application/json; charset=utf-8')
    res.setHeader('cache-control', 'no-store')
    res.end(JSON.stringify(data))
  } catch { /* 连接已断就算了 */ }
}
const deny = (res, message, status = 400) => sendJson(res, { ok: false, error: message }, status)

/** 所有路由统一入口：来源不对一律 403，不回显任何数据 */
function guard(req, res) {
  if (!isTrusted(req)) {
    deny(res, 'forbidden', 403)
    return false
  }
  return true
}

function mountRoutes(server) {
  return [
    server.register({
      kind: 'exact',
      path: '/__net-doctor/status',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'GET' && req.method !== 'HEAD') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const data = await collectStatus({
            host: url.searchParams.get('host') || undefined,
            iface: url.searchParams.get('iface') || undefined,
            fresh: url.searchParams.get('fresh') === '1',
          })
          return sendJson(res, data)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/benchmark',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'GET' && req.method !== 'HEAD') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const domain = String(url.searchParams.get('domain') || readConfig().host || 'api.deepseek.com').trim()
          const raw = url.searchParams.get('servers')
          const servers = raw
            ? raw.split(',').map((s) => assertIPv4(s, 'servers')).slice(0, 8)
            : DEFAULT_DNS_SERVERS
          const out = await benchmarkDns(domain, servers)
          return sendJson(res, { ok: true, domain, rows: out.rows })
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/apply',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'POST') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const cfg = readConfig()
          const out = await applyDns({
            iface: url.searchParams.get('iface') || cfg.interfaceName,
            primary: url.searchParams.get('primary') || cfg.primary,
            secondary: url.searchParams.get('secondary') || cfg.secondary,
          })
          return sendJson(res, out)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/rollback',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'POST') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const out = await rollbackDns({ iface: url.searchParams.get('iface') || readConfig().interfaceName })
          return sendJson(res, out)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/config',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          if (req.method === 'GET' || req.method === 'HEAD') {
            return sendJson(res, { ok: true, config: readConfig() })
          }
          if (req.method !== 'POST') return deny(res, 'method not allowed', 405)
          const patch = {}
          for (const [key, raw] of url.searchParams.entries()) {
            if (key === 'autoCheck' || key === 'autoSwitch') patch[key] = raw === 'true' || raw === '1'
            else if (key === 'autoCheckSec') patch.autoCheckSec = Math.min(600, Math.max(30, Number(raw) || 60))
            else if (key === 'primary' || key === 'secondary') patch[key] = raw ? assertIPv4(raw, key) : ''
            else if (key === 'interfaceName') patch.interfaceName = assertInterface(raw)
            else if (key === 'host') patch.host = String(raw).trim()
          }
          return sendJson(res, { ok: true, config: writeConfig(patch) })
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/profile',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const iface = url.searchParams.get('iface') || readConfig().interfaceName
          if (req.method === 'GET' || req.method === 'HEAD') {
            const current = await currentNetwork(assertInterface(iface))
            return sendJson(res, { ok: true, current, profiles: readProfiles() })
          }
          if (req.method !== 'POST') return deny(res, 'method not allowed', 405)
          const action = url.searchParams.get('action') || 'save'
          if (action === 'save') {
            const out = await saveCurrentProfile({
              iface,
              primary: url.searchParams.get('primary') || readConfig().primary,
              secondary: url.searchParams.get('secondary') ?? readConfig().secondary,
            })
            return sendJson(res, out)
          }
          if (action === 'apply') {
            const out = await applyProfile({ iface, key: url.searchParams.get('key') })
            return sendJson(res, out)
          }
          return deny(res, 'unknown action', 400)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/speed',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'GET' && req.method !== 'HEAD') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const out = await speedTest({ bytes: Number(url.searchParams.get('bytes')) || 2_000_000 })
          return sendJson(res, out)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/security',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'GET' && req.method !== 'HEAD') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const out = await securityCheck({
            host: url.searchParams.get('host') || undefined,
            iface: url.searchParams.get('iface') || undefined,
          })
          return sendJson(res, out)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
    server.register({
      kind: 'exact',
      path: '/__net-doctor/tune',
      handler: async (req, res) => {
        if (!guard(req, res)) return
        if (req.method !== 'GET' && req.method !== 'HEAD') return deny(res, 'method not allowed', 405)
        try {
          const url = new URL(req.url ?? '/', 'http://localhost')
          const out = await tuneCheck(url.searchParams.get('iface') || readConfig().interfaceName)
          return sendJson(res, out)
        } catch (e) {
          return deny(res, String(e?.message ?? e), 500)
        }
      },
    }),
  ]
}

// ── 工具 ─────────────────────────────────────────────────

const NOT_WIN = '网络听诊器只支持 Windows（依赖 netsh / ping / powershell.exe）。'

async function doCheck(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const data = await collectStatus({
    host: args.host,
    iface: args.interfaceName,
    fresh: args.fresh === true,
  })
  return renderCheckText(data)
}

async function doBenchmark(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const domain = String(args.domain || 'api.deepseek.com').trim()
  const servers = Array.isArray(args.servers) && args.servers.length
    ? args.servers.map((s) => assertIPv4(s, 'servers')).slice(0, 8)
    : ['223.5.5.5', '119.29.29.29', '10.128.0.223']
  const out = await benchmarkDns(domain, servers)
  return out.text
}

function renderApplyResult(iface, out) {
  const rollback = `netsh interface ip set dns name="${iface}" source=dhcp`
  if (!out.ok) {
    const why = []
    if (!out.checks.setOk) why.push(`set 退出码 ${out.exits.set ?? '?'}`)
    if (!out.checks.addOk) why.push(`add 退出码 ${out.exits.add ?? '?'}`)
    if (!out.checks.readbackOk) why.push('回读的 DNS 列表里没有主 DNS')
    return [
      '⚠️ DNS 写入没有完全成功。',
      `原因：${why.join('；')}`,
      `当前读到：${out.servers.join(', ') || '(未读取到)'}`,
      '',
      `回滚/兜底：${rollback}`,
    ].join('\n')
  }
  return [
    `已切换 DNS（${iface}）`,
    `当前：${out.servers.join(', ') || '(未读取到)'}`,
    `退出码：set=${out.exits.set} add=${out.exits.add} flush=${out.exits.flush}`,
    '',
    `回滚：${rollback}`,
  ].join('\n')
}

function renderRollbackResult(iface, out) {
  if (!out.ok) {
    return `⚠️ 回滚命令返回非零退出码（dhcp=${out.exits.dhcp ?? '?'}），可能没切回 DHCP。当前读到：${out.servers.join(', ') || '(未读取到)'}`
  }
  return [
    `已回滚到 DHCP（${iface}）`,
    `当前读到：${out.servers.join(', ') || '(未读取到)'}`,
    `退出码：dhcp=${out.exits.dhcp} flush=${out.exits.flush}`,
  ].join('\n')
}

async function doApplyDns(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const cfg = readConfig()
  const iface = assertInterface(args.interfaceName || cfg.interfaceName)

  if (args.rollback === true) {
    const out = await rollbackDns({ iface })
    return renderRollbackResult(iface, out)
  }

  const primary = assertIPv4(args.primary || cfg.primary, 'primary')
  const secondary = (args.secondary ?? cfg.secondary) ? assertIPv4(args.secondary ?? cfg.secondary, 'secondary') : ''
  const out = await applyDns({ iface, primary, secondary, flush: args.flush !== false })
  return renderApplyResult(iface, out)
}

async function doProfile(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const cfg = readConfig()
  const iface = assertInterface(args.interfaceName || cfg.interfaceName)
  const action = String(args.action || 'show')

  if (action === 'list') {
    const profiles = readProfiles()
    const keys = Object.keys(profiles)
    if (!keys.length) return '还没有保存任何网络档案。'
    return [
      '已保存的网络档案：',
      ...keys.map((k) => {
        const p = profiles[k]
        const when = p.updatedAt ? `更新于 ${String(p.updatedAt).slice(0, 16).replace('T', ' ')}` : ''
        return `  ${k}  ${p.label || p.kind || ''}  DNS: ${(p.dns || []).join(', ') || '(无)'}  ${when}`
      }),
    ].join('\n')
  }

  if (action === 'save') {
    const out = await saveCurrentProfile({
      iface,
      primary: args.primary || cfg.primary,
      secondary: args.secondary ?? cfg.secondary,
    })
    return [
      `已保存网络档案：${out.key}`,
      `类型：${out.entry.label}`,
      `DNS：${out.entry.dns.join(', ')}`,
      `当前共 ${out.count} 个档案。`,
    ].join('\n')
  }

  if (action === 'apply') {
    const out = await applyProfile({ iface, key: args.key })
    return `${renderApplyResult(iface, out)}\n档案：${out.key}`
  }

  const net = await currentNetwork(iface)
  const lines = [
    `当前网络：${net.ssid || net.key}`,
    `类型：${net.label}`,
    `网关：${net.gateway || '未探测到'}`,
    `DNS：${net.dns.join(', ') || '未读取到'}（${net.staticDns ? '静态' : 'DHCP'}）`,
  ]
  if (net.saved) lines.push(`已存档案：${net.saved.dns.join(', ')}（${net.saved.matches ? '与当前一致' : '与当前不一致'}）`)
  else lines.push('这个网络还没有档案。')
  return lines.join('\n')
}

async function doSpeed(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const out = await speedTest({ bytes: args.bytes })
  if (!out.ok) return `测速失败：${out.error}`
  return [
    `📶 下载测速 · ${out.url}`,
    `收到 ${(out.receivedBytes / 1024 / 1024).toFixed(2)} MB / ${out.seconds}s`,
    `速率：${out.mbps} Mbps`,
  ].join('\n')
}

async function doSecurity(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const out = await securityCheck({ host: args.host, iface: args.interfaceName })
  const t = out.tls
  return [
    '🛡️ 表面安全体检',
    `网络：${out.kindLabel}（${out.iface}）`,
    '',
    '[TLS]',
    t.ok
      ? `  ${out.host} 证书：${t.subject || '?'} · 颁发者 ${t.issuer || '?'} · ${t.days === null ? '有效期未知' : `${t.days} 天后到期`}`
      : `  连接失败：${t.error}`,
    '',
    '[DNS 一致性]',
    ...out.dnsConsistency.rows.map((r) => `  ${r.domain.padEnd(18)} ${r.server.padEnd(13)} ${r.ok ? r.addrs.join(', ') : `失败（${r.error}）`}`),
    `  判定：${out.dnsConsistency.verdict}`,
    '',
    '[代理 / VPN]',
    `  系统代理：${out.proxyVpn.proxyEnabled ? `开（${out.proxyVpn.proxyServer || ''}）` : '关'}`,
    `  自动配置：${out.proxyVpn.autoConfigUrl || '无'}`,
    `  VPN 网卡：${out.proxyVpn.vpnAdapters.length ? out.proxyVpn.vpnAdapters.map((v) => v.name).join(', ') : '无'}`,
    `  默认路由：${out.proxyVpn.defaultRouteIf || '?'}${out.proxyVpn.defaultRouteViaVpn ? '（走 VPN）' : ''}`,
    '',
    '[判断]',
    ...(out.risks.length ? out.risks.map((r) => `  ⚠️ ${r}`) : ['  · 没有发现明显表面风险']),
  ].join('\n')
}

async function doTune(args = {}) {
  if (!IS_WIN) return NOT_WIN
  const out = await tuneCheck(args.interfaceName)
  return [
    '🔧 网卡稳定性建议',
    `网卡：${out.iface}`,
    '',
    `  MIMO 节能：${out.key.mimo ?? '?'}`,
    `  漫游主动性：${out.key.roaming ?? '?'}`,
    `  吞吐量助推器：${out.key.booster ?? '?'}`,
    `  U-APSD：${out.key.uapsd ?? '?'}`,
    '',
    '[建议]',
    ...out.suggestions.map((s) => `  · ${s}`),
  ].join('\n')
}

export function apply(ctx) {
  if (!IS_WIN) {
    // 非 Windows 不注册工具和路由，避免面板显示一堆「不可用」却不说原因
    console.error('[dsh-net-doctor] 当前系统不是 Windows，插件不注册任何能力。')
    return
  }

  ctx.effect(() => {
    const disposers = []
    const specs = [
      {
        name: 'net_check',
        description: '一键网络体检：测网关 RTT/丢包、DNS 解析耗时（含对照域名）、TCP 443 握手和 Wi-Fi 状态，给出健康判断。只读，不改任何设置。',
        parameters: {
          type: 'object',
          properties: {
            host: { type: 'string', description: '要体检的目标主机，默认 api.deepseek.com' },
            interfaceName: { type: 'string', description: '网卡名，默认 WLAN' },
            fresh: { type: 'boolean', description: '跳过 30 秒缓存重新测量，默认 false' },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doCheck(args ?? {}) }
        },
      },
      {
        name: 'net_dns_benchmark',
        description: '对比多个 DNS 服务器解析同一个域名的耗时（每台测 2 次），用于判断当前 DNS 是否拖慢连接。',
        parameters: {
          type: 'object',
          properties: {
            domain: { type: 'string', description: '要解析的域名，默认 api.deepseek.com' },
            servers: {
              type: 'array',
              items: { type: 'string' },
              description: '要对比的 DNS 服务器 IPv4 列表（最多 8 台），默认 223.5.5.5 / 119.29.29.29 / 10.128.0.223',
            },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doBenchmark(args ?? {}) }
        },
      },
      {
        name: 'net_apply_dns',
        description: '把指定网卡的 DNS 切换为静态 IPv4 地址并刷新缓存；传 rollback:true 则回滚到 DHCP。需要管理员权限：执行时 Windows 会弹 UAC 确认，用户必须点「是」。',
        parameters: {
          type: 'object',
          properties: {
            primary: { type: 'string', description: '主 DNS 的 IPv4，默认取插件配置（223.5.5.5）' },
            secondary: { type: 'string', description: '备用 DNS 的 IPv4，默认取插件配置（223.6.6.6）；传空串表示清空备用' },
            interfaceName: { type: 'string', description: '网卡名，默认 WLAN' },
            flush: { type: 'boolean', description: '是否刷新 DNS 缓存，默认 true' },
            rollback: { type: 'boolean', description: '回滚到 DHCP 下发的 DNS，默认 false' },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doApplyDns(args ?? {}) }
        },
      },
      {
        name: 'net_profile',
        description: '网络档案：识别当前网络类型（校园/家庭/热点/公共），保存当前网络的 DNS；action=apply 时套用某个已存档案（需要 UAC）。',
        parameters: {
          type: 'object',
          properties: {
            action: { type: 'string', enum: ['show', 'list', 'save', 'apply'], description: '默认 show' },
            key: { type: 'string', description: 'apply 时的档案 key（通常是 SSID）' },
            primary: { type: 'string', description: 'save 时的主 DNS，默认取插件配置' },
            secondary: { type: 'string', description: 'save 时的备用 DNS，默认取插件配置' },
            interfaceName: { type: 'string', description: '网卡名，默认 WLAN' },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doProfile(args ?? {}) }
        },
      },
      {
        name: 'net_speed',
        description: '实测下载速率（默认从 Cloudflare 下载 2MB 测 Mbps），会消耗流量，手动触发。',
        parameters: {
          type: 'object',
          properties: {
            bytes: { type: 'number', description: '下载字节数，默认 2000000（2MB）' },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doSpeed(args ?? {}) }
        },
      },
      {
        name: 'net_security',
        description: '表面安全体检：TLS 证书、不同 DNS 解析一致性、系统代理/VPN 网卡、开放 Wi-Fi 风险。只读。',
        parameters: {
          type: 'object',
          properties: {
            host: { type: 'string', description: '要检查的域名，默认 api.deepseek.com' },
            interfaceName: { type: 'string', description: '网卡名，默认 WLAN' },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doSecurity(args ?? {}) }
        },
      },
      {
        name: 'net_tune',
        description: '网卡稳定性建议：读 MIMO 省电、漫游主动性、吞吐量助推器等高级设置，给出可调项；只读。',
        parameters: {
          type: 'object',
          properties: {
            interfaceName: { type: 'string', description: '网卡名，默认 WLAN' },
          },
          additionalProperties: false,
        },
        output: textOutput,
        async execute(args) {
          return { text: await doTune(args ?? {}) }
        },
      },
    ]

    for (const spec of specs) {
      try {
        const d = ctx.tools.register(spec)
        if (typeof d === 'function') disposers.push(d)
      } catch (e) {
        console.error(`[dsh-net-doctor] 注册工具 ${spec.name} 失败：${e?.message ?? e}`)
      }
    }

    const mount = (server) => {
      try {
        const ds = mountRoutes(server)
        if (Array.isArray(ds)) for (const d of ds) if (typeof d === 'function') disposers.push(d)
      } catch (e) {
        console.error(`[dsh-net-doctor] 挂载面板路由失败：${e?.message ?? e}`)
      }
    }

    try {
      const early = typeof ctx.get === 'function' ? ctx.get('webServer') : undefined
      if (early && typeof early.register === 'function') {
        mount(early)
      } else if (typeof ctx.inject === 'function') {
        ctx.inject(['webServer'], (webCtx) => {
          const late = webCtx.get('webServer')
          if (late && typeof late.register === 'function') mount(late)
        })
      }
    } catch (e) {
      console.error(`[dsh-net-doctor] 查找 webServer 失败：${e?.message ?? e}`)
    }

    return () => {
      for (const d of disposers) {
        try { d() } catch { /* 卸载失败不抛 */ }
      }
    }
  }, 'dsh-net-doctor: 工具与面板路由')
}
