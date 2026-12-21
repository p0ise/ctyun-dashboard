import {
  state as S,
  $,
  h,
  icon,
  api,
  setToken,
  isAdmin,
  labels,
  platforms,
  accName,
  devices,
  accountFeatures,
  capabilityAttrs,
  blocked,
  button as btn,
  tool,
  badge,
  read,
  run,
  sheet,
  toast,
  safeName,
} from './core.js'
import { scene } from './art.js'
import { accountAction, openAccount, showDevice } from './accounts.js'
import { settingsView, settingsAction, saveSection } from './settings.js'
import { closeDesktop } from './ecloud_remote.js'
const root = $('#root')
const pageIcons = {
  home: 'grid',
  accounts: 'users',
  tasks: 'task',
  logs: 'logs',
  notify: 'bell',
  users: 'person',
  settings: 'settings',
  profile: 'person',
}
let refreshID = 0,
  logLevel = '',
  signedIn = false,
  meta = {}
const brand = () =>
  `<div class="brand"><img src="/static/mark.svg" alt="" width="37"><strong>${h(meta.systemTitle && meta.systemTitle !== '天翼云/移动云电脑保活签到中心' ? meta.systemTitle : '云栈')}</strong><small>GO</small></div>`
function theme(dark) {
  document.documentElement.dataset.theme = dark ? 'dark' : 'light'
  localStorage.setItem('theme', dark ? 'dark' : 'light')
  document.querySelectorAll('[data-act=theme]').forEach((el) => (el.innerHTML = icon(dark ? 'sun' : 'moon')))
}
theme(localStorage.getItem('theme') === 'dark')
function login(register = false) {
  root.innerHTML = `<main class="login"><aside class="cover">
 ${scene('ecloud', 'cover', true)}
 <div class="cover-copy">${brand()}<h1>一处管理，<br>连接每一台云电脑。</h1><p>天翼云电脑　 /　 移动公众　 /　 移动爱家</p></div>
 <div class="cover-foot">CTYUN DASHBOARD　 /　GO EDITION</div></aside>
 <section class="signin">${tool('theme', 'moon', '切换主题')}<form id="login">
 <div class="mobile-brand">${brand()}</div>
 <h1>${register ? '创建账号' : '欢迎回来'}</h1><p>${register ? '注册新的控制台用户' : '登录你的云电脑控制台'}</p>
 <label class="field"><span>用户名</span><div class="input-icon">${icon('person')}<input name="username" autocomplete="username" required placeholder="输入用户名"></div></label>
 <label class="field"><span>密码</span><div class="input-icon">${icon('lock')}<input name="password" autocomplete="${register ? 'new-password' : 'current-password'}" required type="password" placeholder="输入密码">${tool('reveal', 'eye', '显示或隐藏密码')}</div></label>
 ${register ? '' : `<label class="remember"><input type="checkbox" name="remember">在此设备上保持登录 30 天</label>`}
 <div class="error" role="alert"></div><button class="primary wide">${register ? '注册并登录' : '登录控制台'}${icon('arrow')}</button>
 ${meta.allowRegistration ? btn(register ? 'login' : 'register', register ? '返回登录' : '注册账号', '', 'plain wide') : ''}
 </form></section></main>`
  theme(document.documentElement.dataset.theme === 'dark')
  $('#login').onsubmit = (e) => {
    e.preventDefault()
    const form = e.target
    run($('button.primary', form), async () => {
      const res = await api(register ? '/auth/register' : '/auth/login', read(form))
      if (!form.isConnected) return
      if (!res.token) throw Error('未收到登录凭证')
      setToken(res.token, res.remember)
      await boot()
    })
  }
}
function stop() {
  signedIn = false
  refreshID++
  logLevel = ''
  meta = {}
  $('#toast').hidden = true
  document.title = '云栈 · 云电脑控制台'
  closeDesktop()
  if (sheet.open) sheet.close()
  setToken(null)
  Object.assign(S, {
    session: null,
    accounts: [],
    capabilities: { platforms: {}, devices: {} },
    logs: [],
    status: {},
    page: 'home',
    query: '',
    platform: 'all',
    busy: false,
    err: '',
    extra: null,
  })
  history.replaceState(null, '', location.pathname)
  root.replaceChildren()
  boot()
}
function shell() {
  const avatar = /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+=*$/i.test(S.session.avatar)
    ? `<img src="${h(S.session.avatar)}" alt="">`
    : `<b>${h(S.session.username.slice(0, 1).toUpperCase())}</b>`
  const nav = (k) =>
    `<a href="#${k}" class="navlink" data-page="${k}">${icon(pageIcons[k], 19)}${labels[k]}</a>`
  root.innerHTML = `<div class="app"><button class="backdrop" data-act="menu" aria-label="关闭菜单"></button>
 <aside class="sidebar">${brand()}<nav><small>工作空间</small>${['home', 'accounts', 'tasks', 'logs'].map(nav).join('')}
 <small>管理</small>${nav('notify')}${isAdmin() ? nav('users') + nav('settings') : ''}${nav('profile')}</nav>
 <div class="side-bottom"><div class="side-foot">${icon('box', 16)} CTYun Dashboard</div><button class="user" data-act="profile">${avatar}<span>${h(safeName(S.session.username))}<small>${isAdmin() ? '管理员' : '普通用户'}</small></span>${icon('right', 16)}</button></div></aside>
 <div class="workspace"><header class="top"><div class="row">${tool('menu', 'menu', '展开导航')}<span class="crumb">工作空间</span>${icon('right', 14)}<strong id="heading"></strong></div>
 <div class="row"><span id="network"></span>${tool('sync', 'sync', '刷新数据')}${tool('theme', 'moon', '切换主题')}${tool('logout', 'logout', '退出登录')}</div></header>
 <main id="main"></main></div></div>`
  theme(document.documentElement.dataset.theme === 'dark')
  navigate()
}
function navigate() {
  if (!signedIn) return
  if (sheet.open) sheet.close()
  const page = location.hash.slice(1)
  S.page = Object.hasOwn(labels, page) && (isAdmin() || !['settings', 'users'].includes(page)) ? page : 'home'
  $('.app').classList.remove('expanded')
  document
    .querySelectorAll('.navlink')
    .forEach((el) => el.classList.toggle('active', el.dataset.page === S.page))
  $('#heading').textContent = labels[S.page]
  document.title = labels[S.page] + ' · 云栈'
  S.extra = null
  S.err = ''
  $('#main').innerHTML = '<div class="loading">正在读取…</div>'
  window.scrollTo(0, 0)
  refresh()
}
const actions = { home: '添加账号', accounts: '添加账号', tasks: '执行全量调度', logs: '清空日志' }
function heading() {
  const k = S.page
  let op = ''
  if (k === 'home' || k === 'accounts') op = btn('add', actions[k], 'plus', 'primary')
  if (k === 'tasks' && isAdmin()) op = btn('trigger', actions[k], 'play')
  if (k === 'logs') op = btn('clear', actions[k], 'trash')
  return `<div class="title"><div><h1>${labels[k]}</h1><p class="sub">${k === 'home' ? (meta.systemSubtitle && meta.systemSubtitle !== '多账号长连接保活守护 · 多运营商支持 · 每日签到打卡 · 智能挂机' ? h(meta.systemSubtitle) : '查看设备状态，连接你的云电脑') : h({ accounts: '管理登录方式、平台连接和设备归属', tasks: '按账号管理定时任务和保活策略', logs: '最近 200 条可见记录，每 10 秒更新', notify: '配置个人事件推送', users: '管理面板成员及其账号配额', settings: '配置面板与全局调度规则', profile: '管理个人资料及配置备份' }[k])}</p></div>${op}</div>`
}
function metrics() {
  const all = S.accounts.flatMap(devices)
  const cards = [
    ['monitor', '全部设备', all.length, '台', 'blue'],
    ['pulse', '运行中', all.filter((x) => x.status === 'on').length, '台', 'green'],
    ['shield', '保活在线', S.status.onlineKeepAlive, '个账号', 'violet'],
    ['trend', '今日积分', S.status.totalEarnedPoints, '分', 'amber'],
  ]
  return `<div class="metrics">${cards.map(([i, l, n, u, c]) => `<div class="stat surface ${c}"><span class="symbol">${icon(i, 21)}</span><div><small>${l}</small><div class="number">${h(n ?? '—')}<small>${u}</small></div></div></div>`).join('')}</div>`
}
function controls() {
  return `<div class="filterbar"><div class="tabs">${Object.entries({ all: '全部平台', ...platforms })
    .map(([k, l]) => btn('platform', l, '', k === S.platform ? 'selected' : '', `data-value="${k}"`))
    .join('')}</div><div class="row">
 <label class="search">${icon('search', 16)}<input aria-label="搜索设备或账号" id="search" value="${h(S.query)}" type="search" placeholder="搜索设备或账号"></label>
 ${S.page === 'home' ? `<div class="view">${tool('grid', 'grid', '卡片视图')}${tool('list', 'list', '列表视图')}</div>` : ''}</div></div>`
}
const empty = (text, action = '') =>
  `<div class="empty surface"><span class="symbol">${icon('cloud', 28)}</span><h3>${h(text)}</h3>${action}</div>`
function inventory() {
  const target = $('#inventory')
  if (!target) return
  const all = []
  const accounts = S.accounts.filter((a) => S.platform === 'all' || S.platform === a.platform)
  const match = (str) => str.toLowerCase().includes(S.query.trim().toLowerCase())
  const own = S.accounts.filter((a) => a.ownerId === S.session.id)
  for (const a of accounts) {
    const entries = devices(a)
    const aMatch = match(accName(a) + ' ' + platforms[a.platform])
    if (S.page === 'home') {
      entries.forEach(({ name, id, status, keep, caps }) => {
        if (!aMatch && !match(name)) return
        const stateText = { on: '运行中', off: '已关机', unknown: '待确认' }[status]
        const action =
          !id || a.enabled === false || a.sessionExpired || !caps
            ? 'device'
            : status === 'off'
              ? 'boot'
              : caps.connect.state === 'unsupported' ? 'device' : 'connect'
        const availability = caps?.[action]
        const warning = availability?.reason || (blocked(caps?.keep) ? caps?.keep.reason : '')
        const [label, i] = {
          connect: ['连接桌面', 'external'],
          boot: ['开机', 'power'],
          device: ['查看详情', 'right'],
        }[action]
        all.push(`<article class="device surface ${status}" data-acc="${h(a.id)}" data-dev="${h(id)}">
    <div class="wall">${scene(a.platform, all.length)}${badge(stateText, status)}</div>
    <div class="devicebody"><div class="device-name"><button class="textbutton" data-act="device" title="${h(name)}">${h(name)}</button>${tool('device', 'more', '设备详情与操作')}</div>
    <div class="device-meta"><span class="platform ${h(a.platform)}">${h(platforms[a.platform])}</span><span>${h(accName(a))}</span></div>
    ${warning ? `<button class="cap-hint textbutton" data-act="device" title="${h(warning)}">${h(warning)}</button>` : ''}
    <div class="device-foot"><span class="keep ${keep ? 'enabled' : ''}">${icon('shield', 15)}${keep ? '已启用保活' : '未启用保活'}</span><div class="row">${id ? tool('power', 'power', '电源管理') : ''}${btn(action, label, i, 'soft', action === 'device' ? '' : capabilityAttrs(availability))}</div></div></div></article>`)
      })
    } else if (aMatch || entries.some((x) => match(x.name))) {
      const online = a.liveMetrics?.status === 'online' || a.liveMetrics?.wsAlive
      const title =
        a.enabled === false ? '已停用' : a.sessionExpired ? '需要登录' : online ? '保活在线' : '未连接'
      const point = S.status.pointsDetails?.find((t) => t.accountId === a.id)
      const ownIdx = own.indexOf(a)
      const reorder =
        ownIdx >= 0 && own.length > 1
          ? `${tool('move-up', 'up', '上移', ownIdx === 0 ? 'disabled' : '')}${tool('move-down', 'down', '下移', ownIdx === own.length - 1 ? 'disabled' : '')}`
          : ''
      const info =
        S.page === 'tasks'
          ? Object.entries(accountFeatures(a))
              .filter(([, v]) => v)
              .map(([k]) => featureName[k])
              .filter(Boolean)
              .join('、') || '未开启任务'
          : entries.map((x) => x.name).join('、') || '尚未发现设备'
      all.push(`<article class="surface account" data-acc="${h(a.id)}"><div class="row"><span class="symbol ${h(a.platform)}">${icon(S.page === 'tasks' ? 'task' : 'cloud', 22)}</span><div><h3>${h(accName(a))}</h3><small>${h(platforms[a.platform])} · ${entries.length} 台设备</small></div>${badge(title, online && a.enabled !== false && !a.sessionExpired ? 'on' : '')}</div>
   <p>${h(info)}</p>${point && S.page === 'tasks' ? `<p>今日 +${h(point.todayPoints)} 积分 · 可用 ${h(point.totalPoints)} 分</p>` : ''}
   <div class="row wrap">${S.page === 'tasks' ? btn('features', '调整任务', 'settings', 'soft') + btn('execute', '手动操作', 'play') : btn('edit', '管理账号', 'settings', 'soft') + btn('discover', '同步设备', 'sync') + reorder}</div></article>`)
    }
  }
  target.className = S.page === 'home' ? 'inventory ' + S.view : 'inventory rows'
  target.innerHTML =
    all.join('') ||
    empty(
      !S.accounts.length ? '添加首个云账号' : S.query ? '未找到匹配结果' : '此平台暂无设备',
      !S.accounts.length
        ? btn('add', '添加账号', 'plus', 'primary')
        : S.page === 'home'
          ? btn('accounts', '管理云账号', 'users')
          : '',
    )
  document.querySelectorAll('.view button,.tabs button').forEach((el) => {
    const active = (el.dataset.value || el.dataset.act) === (el.dataset.value ? S.platform : S.view)
    el.classList.toggle('selected', active)
    el.setAttribute('aria-pressed', String(active))
  })
}
export const featureName = {
  keepAlive: '保活守护',
  autoBoot: '自动开机',
  autoSign: '每日签到',
  aiChat: 'AI 对话',
  cloudHang: '时长任务',
  autoRedeem: '自动兑换',
  mqttKeepAlive: 'MQTT 心跳',
  controlPlaneKeepalive: '控制面保活',
  dataPlaneKeepalive: '数据面保活',
  ecloudL1AccountKeep: '账号保活',
  ecloudL2DesktopReg: '桌面登记',
}
function logs(short) {
  const list = S.logs
    .filter(
      (l) =>
        short || ((!logLevel || l.level === logLevel) && (S.platform === 'all' || S.platform === l.platform)),
    )
    .slice(short ? -4 : -200)
    .reverse()
  return `<section class="surface events">${
    short
      ? `<div class="sectiontitle"><h2>最近活动</h2>${btn('logs', '全部日志', 'right', 'plain')}</div>`
      : `<div class="row wrap logfilters">${[
          ['', '全部级别'],
          ['info', '信息'],
          ['success', '成功'],
          ['warn', '警告'],
          ['error', '错误'],
        ]
          .map(([k, l]) => btn('level', l, '', k === logLevel ? 'soft' : 'plain', `data-value="${k}"`))
          .join('')}<select aria-label="日志平台" id="logplatform">${Object.entries({
          all: '全部平台',
          ...platforms,
        })
          .map(([k, v]) => `<option value="${k}" ${S.platform === k ? 'selected' : ''}>${v}</option>`)
          .join('')}</select></div>`
  }
 ${list.map((l) => `<div class="event"><span class="dot ${['error', 'success', 'warn'].includes(l.level) ? l.level : 'info'}"></span><time>${h(short ? l.timestamp?.slice(-8) : l.timestamp)}</time><b>${h(safeName(l.accountName || l.source))}</b><span>${h(safeName(l.message))}${l.repeatCount > 1 ? ' × ' + h(l.repeatCount) : ''}</span></div>`).join('') || '<p class="emptytext">暂无匹配的日志</p>'}</section>`
}
function render() {
  const main = $('#main')
  if (!main) return
  const isInv = ['home', 'accounts', 'tasks'].includes(S.page)
  main.innerHTML =
    heading() +
    (S.err ? `<p role="alert" class="warning">${h(S.err)}　${btn('sync', '重试')}</p>` : '') +
    (isInv
      ? `${S.page === 'home' ? metrics() + '<h2 class="section-head">我的云电脑</h2>' : ''}${controls()}<div id="inventory"></div>${S.page === 'home' ? logs(true) : ''}`
      : S.page === 'logs'
        ? logs(false)
        : settingsView())
  inventory()
}
async function refresh(quiet = false) {
  if (!signedIn || (quiet && S.busy)) return
  S.busy = true
  const id = ++refreshID
  const k = S.page
  const extra = { users: '/admin/users', settings: '/settings', notify: '/user/notify' }[k]
  const status = $('#network')
  status.textContent = '同步中…'
  try {
    const [accounts, summary, history, detail, capabilities] = await Promise.all([
      api('/accounts'),
      api('/status'),
      api('/logs'),
      extra ? api(extra) : null,
      api('/capabilities'),
    ])
    if (id !== refreshID) return
    if (summary.isGuest) return stop()
    Object.assign(S, {
      accounts,
      capabilities,
      status: summary,
      logs: history.map((l) => (l.level === 'warning' ? { ...l, level: 'warn' } : l)),
      extra: detail,
      err: '',
    })
    status.innerHTML = '<i></i>已同步 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false })
    if (quiet && $('#search') === document.activeElement) return
    render()
  } catch (e) {
    if (id !== refreshID) return
    status.textContent = '同步中断'
    S.err = '同步失败，当前数据可能已过期。' + e.message
    render()
  } finally {
    if (id === refreshID) S.busy = false
  }
}
async function boot() {
  try {
    meta = await api('/auth/me')
    if (!meta.isLoggedIn) {
      setToken(null)
      return login()
    }
    S.session = meta.user
    signedIn = true
    shell()
  } catch (e) {
    root.innerHTML = `<div class="loading">无法连接控制台　${btn('retry', '重新连接', 'sync')}</div>`
  }
}
root.addEventListener('input', (e) => {
  if (e.target.form?.dataset.section) e.target.form.dataset.dirty = 'true'
  if (e.target.id === 'search') {
    S.query = e.target.value
    inventory()
  }
})
root.addEventListener('change', (e) => {
  if (e.target.id === 'logplatform') {
    S.platform = e.target.value
    render()
  }
})
root.addEventListener('submit', (e) => {
  if (!e.target.dataset.section) return
  e.preventDefault()
  const f = e.target
  run($('button[type=submit]', f), () => saveSection(f.dataset.section, read(f), f))
})
root.addEventListener('click', (e) => {
  const link = e.target.closest('a.navlink')
  if (link) {
    $('.app').classList.remove('expanded')
    return
  }
  const b = e.target.closest('button[data-act]')
  if (!b) return
  const act = b.dataset.act
  run(b, async () => {
    if (act === 'theme') return theme(document.documentElement.dataset.theme !== 'dark')
    if (act === 'retry') return boot()
    if (act === 'register' || act === 'login') return login(act === 'register')
    if (act === 'reveal') {
      const el = $('#login [name=password]')
      el.type = el.type === 'password' ? 'text' : 'password'
      return
    }
    if (act === 'logout') {
      await api('/auth/logout', {})
      stop()
      return
    }
    if (!signedIn) return
    if (act === 'menu') return $('.app').classList.toggle('expanded')
    if (act === 'sync') {
      if ($('form[data-dirty]') && !window.confirm('刷新将放弃未保存的表单内容，继续吗？')) return
      return refresh()
    }
    if (['accounts', 'logs', 'profile'].includes(act)) {
      location.hash = act
      return
    }
    if (act === 'level') {
      logLevel = b.dataset.value
      render()
      return
    }
    if (act === 'platform') {
      S.platform = b.dataset.value
      inventory()
      return
    }
    if (act === 'grid' || act === 'list') {
      S.view = act
      localStorage.setItem('view', act)
      inventory()
      return
    }
    if (act === 'add') return openAccount()
    const card = b.closest('[data-acc]')
    if (card) {
      const a = S.accounts.find((a) => String(a.id) === card.dataset.acc)
      if (card.dataset.dev !== undefined)
        return showDevice(
          devices(a).find((t) => String(t.id ?? '') === card.dataset.dev),
          act,
        )
      return accountAction(a, act, featureName)
    }
    return settingsAction(act, b)
  })
})
window.addEventListener('branding', (e) => {
  meta.systemTitle = e.detail.systemTitle
  meta.systemSubtitle = e.detail.systemSubtitle
  $('.brand').outerHTML = brand()
})
window.addEventListener('refresh-view', () => refresh())
window.addEventListener('session-ended', stop)
window.addEventListener('hashchange', navigate)
setInterval(() => {
  if (
    signedIn &&
    !document.hidden &&
    !sheet.open &&
    ['home', 'accounts', 'logs', 'tasks'].includes(S.page) &&
    !document.querySelector('#search:focus') &&
    !$('#ecloud-remote-modal')?.offsetHeight
  )
    refresh(true)
}, 10000)
boot()
