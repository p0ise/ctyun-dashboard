import { icon } from './icons.js'
export { icon }
export const $ = (s, p = document) => p.querySelector(s)
export const h = (v) =>
  String(v ?? '').replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  )
export const platforms = { ctyun: '天翼云电脑', ecloud: '移动公众', ydpc: '移动爱家' }
export const labels = {
  home: '设备总览',
  accounts: '云账号',
  tasks: '任务调度',
  logs: '运行日志',
  notify: '通知配置',
  users: '用户管理',
  settings: '系统设置',
  profile: '个人设置',
}
export const state = {
  session: null,
  accounts: [],
  capabilities: { platforms: {}, devices: {} },
  status: {},
  logs: [],
  page: 'home',
  platform: 'all',
  query: '',
  view: localStorage.getItem('view') || 'grid',
  busy: false,
  err: '',
}
export const isAdmin = () => state.session?.role === 'admin'
export const pathOf = (a) => '/accounts/' + encodeURIComponent(a.id)
const tokenKey = 'ctyun_auth_token'
const storedToken = () => sessionStorage.getItem(tokenKey) || localStorage.getItem(tokenKey)
let currentToken = storedToken()
export const token = () => currentToken
// A change of remembered account in another tab must also reset this tab's controls.
window.addEventListener('storage', (e) => {
  if ((e.key === tokenKey || e.key === null) && currentToken !== storedToken()) location.reload()
})
export function setToken(t, keep = false) {
  currentToken = t
  localStorage.removeItem(tokenKey)
  sessionStorage.removeItem(tokenKey)
  if (t) (keep ? localStorage : sessionStorage).setItem(tokenKey, t)
}
export async function api(path, body, method = body === undefined ? 'GET' : 'POST') {
  return request(path, JSON.stringify(body), method)
}
// Preserve the original JSON bytes across backup and restore. JavaScript
// numbers cannot round-trip all integer platform IDs.
export const exportConfig = () => request('/config/export', undefined, 'GET', true)
export const importConfig = (source, mode) =>
  request('/config/import?mode=' + encodeURIComponent(mode), source, 'POST')
async function request(path, body, method, rawResponse = false) {
  const headers = {}
  const current = token()
  if (current) headers.Authorization = 'Bearer ' + current
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch('/api' + path, { method, headers, body, cache: 'no-store' })
  const data = rawResponse && res.ok ? await res.blob() : await res.json()
  if (current !== token()) throw Error('登录状态已变更，请刷新')
  if (res.status === 401 && current === token() && current) window.dispatchEvent(new Event('session-ended'))
  if (!res.ok || data?.success === false || data?.ok === false || data?.error)
    throw Error(data?.error || data?.message || '请求失败 ' + res.status)
  return data
}
export const put = (path, body) => api(path, body, 'PUT')
export const button = (act, label, i = '', kind = '', attrs = '') =>
  `<button type="button" data-act="${act}" class="${kind}" ${attrs}>${i ? icon(i) : ''}${h(label)}</button>`
export const tool = (a, i, l, attr = '') =>
  button(a, '', i, 'icon', `aria-label="${h(l)}" title="${h(l)}" ${attr}`)
export const field = (label, name, value = '', type = 'text', extra = '') =>
  `<label class="field"><span>${h(label)}</span><input type="${type}" name="${name}" value="${h(value)}" ${extra}></label>`
export const toggle = (l, k, on, disabled = false) =>
  `<label class="toggle">${h(l)}<input type="checkbox" name="${k}" ${disabled ? 'disabled' : ''} ${on ? 'checked' : ''}></label>`
export const select = (l, k, items, current) =>
  `<label class="field"><span>${h(l)}</span><select name="${k}">${Object.entries(items)
    .map(([id, v]) => `<option value="${h(id)}" ${id === String(current) ? 'selected' : ''}>${h(v)}</option>`)
    .join('')}</select></label>`
export const note = (t) => `<p class="note">${h(t)}</p>`
export const badge = (label, kind = '') => `<span class="badge ${kind}">${h(label)}</span>`
export const formData = (f) => Object.fromEntries(new FormData(f))
export function read(f) {
  const v = formData(f)
  for (const el of f.elements) {
    if (!el.name || el.disabled) continue
    if (el.type === 'checkbox') v[el.name] = el.checked
    if (el.type === 'number') v[el.name] = el.value === '' ? null : el.valueAsNumber
  }
  return v
}
export function safeName(v) {
  return String(v ?? '')
    .replace(/(\d{3})\d{4}(\d{4})/g, '$1••••$2')
    .replace(/[^\s@]{2,}@/g, '•••@')
}
export const accName = (a) => safeName(a.name || a.user || platforms[a.platform])
export function isScg(d) {
  const route = d.keepAliveView?.routeKind
  return route ? route.toUpperCase() === 'SCG' : /^sc[-_]cloud[-_]pc/i.test(d.spuCode)
}
export const blocked = (s) => !['ready', 'conditional'].includes(s?.state)
export const statusLabel = (s) =>
  ({ ready: '已就绪', conditional: '按需确认', missing: '未配置', invalid: '配置异常', unsupported: '不支持' })[s?.state] || '待同步'
export const capabilityAttrs = (s) =>
  (blocked(s) ? 'disabled ' : '') + (s?.reason ? `title="${h(s.reason)}"` : '')
export function statusLine(actions, keys) {
  const labels = { login: '登录', boot: '开机', power: '关机与重启', keep: '基础保活', connect: '浏览器桌面', data: '数据通道' }
  const reasons = new Set()
  const rows = keys.map((k) => {
    const s = actions?.[k]
    if (s?.reason) reasons.add(s.reason)
    return `<div><span>${labels[k]}</span><b class="cap-${h(s?.state)}">${statusLabel(s)}</b></div>`
  })
  return '<div class="cap-list">' + rows.join('') +
    [...reasons].map((text) => `<small>${h(text)}</small>`).join('') + '</div>'
}
export function accountFeatures(a) {
  const features = { ...a.features }
  if (a.platform === 'ydpc') features.autoBoot ??= (a.desktops || []).some(isScg)
  return features
}
export const devices = (a) =>
  (a.desktops || []).map((d) => {
    const id =
      a.platform === 'ydpc'
        ? d.userServiceId
        : a.platform === 'ecloud'
          ? d.instanceId
          : d.desktopId || d.objId
    const name = d.machineName || d.vmName || d.desktopName || '未命名设备'
    const raw = String(
      d.keepAliveView?.powerState || d.powerState || d.useStatusText || d.vmStatusShow || d.vmStatus || '',
    )
    let status = 'unknown'
    if (/^(on|running|运行中|已开机|开机|在线|使用中)$/i.test(raw) || Number(d.useStatus) === 25)
      status = 'on'
    if (
      /^(off|stopped|shutdown|已关机|关机|已停止|未开机|已关闭|离线)$/i.test(raw) ||
      (a.platform === 'ydpc' && [0, 16, 23].includes(d.vmStatusCode))
    )
      status = 'off'
    const view = d.keepAliveView
    if (a.platform === 'ydpc' && typeof view?.running === 'boolean') status = view.running ? 'on' : 'off'
    const keep =
      a.enabled !== false &&
      a.features?.keepAlive !== false &&
      (view?.keepaliveOn ?? view?.enabled ?? d.keepaliveEnabled !== false)
    const caps = state.capabilities.devices?.[a.id]?.[id]
    return { a, d, id, name: safeName(name), status, keep, raw, caps }
  })
export const sheet = $('#sheet')
let timer
export function toast(text) {
  const el = $('#toast')
  el.textContent = text
  el.hidden = false
  clearTimeout(timer)
  timer = setTimeout(() => (el.hidden = true), 3500)
}
export function report(e) {
  const elem = sheet.open ? $('.error', sheet) : $('#login .error')
  if (elem) elem.textContent = e.message
  else toast(e.message)
}
export async function run(el, fn) {
  if (el?.disabled) return
  if (el) el.disabled = true
  try {
    await fn()
  } catch (e) {
    report(e)
  } finally {
    if (el) el.disabled = false
  }
}
export function modal(title, content, submit, accept = '保存', danger = false) {
  sheet.innerHTML = `<form class="dialog"><div class="dialog-head"><h2>${h(title)}</h2>${tool('close', 'x', '关闭')}</div><div class="formbody">${content}<div class="error" role="alert"></div></div>${submit ? `<footer>${button('close', '取消')}<button class="${danger ? 'danger' : 'primary'}">${h(accept)}</button></footer>` : ''}</form>`
  if (!sheet.open) sheet.showModal()
  const f = sheet.querySelector('form')
  f.onsubmit = (e) => {
    e.preventDefault()
    if (submit)
      run($('footer button:last-child', f), async () => {
        $('.error', f).textContent = ''
        await submit(read(f), f)
      })
  }
  return f
}
sheet.addEventListener('close', () => {
  if (!sheet.open) sheet.replaceChildren()
})
sheet.addEventListener('click', (e) => {
  if (e.target.closest('[data-act="close"]')) sheet.close()
})
export function done(text = '已保存') {
  if (sheet.open) sheet.close()
  toast(text)
  window.dispatchEvent(new Event('refresh-view'))
}
export const confirmAction = (title, text, fn, go = '确认', refresh = true) =>
  modal(
    title,
    `<p>${h(text)}</p>`,
    async (_, form) => {
      const r = await fn()
      if (!form.isConnected || !sheet.open) return
      sheet.close()
      toast(r?.message || '操作完成')
      if (refresh) window.dispatchEvent(new Event('refresh-view'))
    },
    go,
    true,
  )
