import { openDesktop } from './ecloud_remote.js'
import {
  state as S,
  $,
  h,
  api,
  put,
  platforms,
  pathOf,
  accName,
  devices,
  accountFeatures,
  isScg,
  blocked,
  capabilityAttrs,
  statusLine,
  sheet,
  modal,
  confirmAction,
  done,
  toast,
  run,
  read,
  button as btn,
  field,
  toggle,
  select,
  note,
} from './core.js'

function on(form, act, fn) {
  const b = $('[data-act="' + act + '"]', form)
  if (b) b.onclick = () => run(b, fn)
}
const mobile = '/accounts/ecloud/'
function sms(res) {
  const f = modal(
    '短信验证',
    note(
      res.smsSent ? '验证码已经发送，请在 15 分钟内完成验证。' : res.smsError || '确认手机号后发送验证码。',
    ) +
      field('手机号', 'mobile', res.mobile, 'tel') +
      field('验证码', 'code', '', 'text', 'inputmode="numeric" autocomplete="one-time-code" required') +
      btn('resend', '发送验证码') +
      toggle('临时设备', 'isTemporary', false),
    async (v) => {
      await api(mobile + 'login', { pendingId: res.pendingId, ...v })
      done('账号已添加')
    },
    '完成验证',
  )
  on(f, 'resend', async () => {
    await api(mobile + 'resend', { pendingId: res.pendingId, mobile: f.elements.mobile.value })
    toast('已发送')
  })
}
async function qr(a) {
  const f = modal(
    '扫码授权',
    note('使用天翼云电脑 App 扫码。授权后会保存此账号并按账号设置执行任务。') +
      field('账号备注', 'name', a?.name) +
      '<div class="qr">正在生成二维码…</div>' +
      btn('again', '刷新二维码', 'sync'),
  )
  on(f, 'again', () => qr(a))
  const [{ default: makeQR }, res] = await Promise.all([
    import('./qr.js'),
    api('/account/qrcode/generate', {}),
  ])
  if (!sheet.open || !f.isConnected) return
  const qrCode = makeQR(0, 'M')
  qrCode.addData(res.qrUrl)
  qrCode.make()
  $('.qr', f).innerHTML = qrCode.createSvgTag(4, 12) + '<span>等待扫码</span>'
  const until = Date.now() + 120000
  async function poll() {
    if (!sheet.open || !f.isConnected) return
    if (Date.now() >= until) {
      $('.qr', f).textContent = '等待超时，请刷新二维码'
      return
    }
    const params = new URLSearchParams({
      qrCodeId: res.qrCodeId,
      deviceCode: res.deviceCode,
      accountName: f.elements.name.value,
    })
    if (a) params.set('accId', a.id)
    try {
      const status = await api('/account/qrcode/status?' + params)
      if (status.account) {
        if (f.isConnected) done('授权完成')
        else window.dispatchEvent(new Event('refresh-view'))
        return
      }
      if (!sheet.open || !f.isConnected) return
      if (status.codeStatus === 'expire' || status.codeStatus === 'expired') {
        $('.qr', f).textContent = '二维码已失效'
        return
      }
      setTimeout(poll, 2400)
    } catch (err) {
      if (f.isConnected) $('.error', f).textContent = err.message
    }
  }
  setTimeout(poll, 2200)
}
function imageSrc(raw) {
  if (typeof raw !== 'string' || !raw) throw Error('未收到图形验证码')
  return /^data:image\/(jpeg|png|gif|webp);base64,/i.test(raw) ? raw : 'data:image/png;base64,' + raw
}
export function openAccount(platform = 'ctyun') {
  const ct = platform === 'ctyun',
    yd = platform === 'ydpc'
  const caps = S.capabilities.platforms[platform]
  let proof = {}
  const f = modal(
    '添加云账号',
    select('云平台', 'platform', platforms, platform) +
      (ct ? btn('qr', '使用天翼 App 扫码授权', 'grid', 'soft') : '') +
      (yd ? select('账号类型', 'accountType', { main: '主账号', sub: '子账号' }, 'main') : '') +
      field('账号备注', 'name', '', 'text', 'placeholder="如 设计工作站"') +
      field('云账号', 'user', '', 'text', 'autocomplete="off" required') +
      field('云账号密码', 'password', '', 'password', 'autocomplete="new-password" required') +
      (ct || yd
        ? `<div class="inline">${field('图形验证码', ct ? 'captchaCode' : 'verificationCode', '', 'text', 'required')}${btn('captcha', '获取验证码', '', 'captcha')}</div>`
        : note('若平台要求短信验证，将进入下一步。')) +
      statusLine(caps, ['login', 'boot', 'connect', 'keep', 'data']) +
      note('确认后会登录并启用该账号的默认任务。请仅添加自己有权管理的设备。'),
    async (v) => {
      delete v.platform
      if ((ct || yd) && !Object.keys(proof).length) throw Error('请先获取图形验证码')
      const res = await api(ct ? '/accounts' : '/accounts/' + platform + '/add', { ...v, ...proof })
      if (!sheet.open || !f.isConnected) return
      if (res.needVerification) return sms(res)
      S.platform = 'all'
      S.query = ''
      done('已添加云账号')
    },
    '登录并添加',
  )
  if (blocked(caps?.login)) {
    $('footer button:last-child', f).disabled = true
    for (const button of f.querySelectorAll('[data-act="captcha"],[data-act="qr"]')) button.disabled = true
  }
  f.elements.platform.onchange = () => openAccount(f.elements.platform.value)
  on(f, 'qr', () => qr())
  f.elements.user.oninput = () => {
    proof = {}
    if (ct || yd) $('.captcha', f).textContent = '获取验证码'
  }
  on(f, 'captcha', async () => {
    const user = f.elements.user.value.trim()
    if (!user) throw Error('请先填写账号')
    const r = await api(ct ? '/captcha/' + encodeURIComponent(user) : '/ydpc/captcha')
    if (!sheet.open || !f.isConnected || user !== f.elements.user.value.trim()) return
    proof = ct
      ? { challengeId: r.challengeId, challengeCode: r.challengeCode, deviceCode: r.deviceCode }
      : { randomCode: r.randomCode }
    const img = new Image()
    img.alt = '点击刷新验证码'
    img.src = imageSrc(ct ? r.captchaImage : r.image)
    $('.captcha', f).replaceChildren(img)
  })
}
async function bindSMS(a, origin) {
  const path = pathOf(a)
  const r = await api(path + '/sms-captcha')
  if (!sheet.open || !origin.isConnected) return
  const f = modal(
    '绑定天翼设备',
    field('图片验证码', 'captchaCode') +
      '<img class="code" alt="验证码">' +
      btn('send', '发送短信验证码') +
      field('短信验证码', 'verificationCode', '', 'text', 'autocomplete="one-time-code" required'),
    async (v) => {
      await api(path + '/bind-sms', { verificationCode: v.verificationCode })
      done('已绑定')
    },
    '确认绑定',
  )
  $('img', f).src = imageSrc(r.captchaImage)
  on(f, 'send', async () => {
    await api(path + '/send-sms', { captchaKey: r.captchaKey, captchaCode: f.elements.captchaCode.value })
    toast('短信已发送')
  })
}
function edit(a) {
  const ct = a.platform === 'ctyun'
  const f = modal(
    '管理账号',
    note(platforms[a.platform] + ' · ' + accName(a)) +
      field('备注', 'name', a.name, 'text', 'required') +
      field('更新账号密码（留空不修改）', 'password', '', 'password', 'autocomplete="new-password"') +
      toggle('启用账号', 'enabled', a.enabled !== false) +
      (ct
        ? field(
            '心跳间隔（秒）',
            'pulseIntervalSeconds',
            a.pulseIntervalSeconds,
            'number',
            'min="10" max="3300" required',
          ) +
          '<details><summary>桌面显示参数</summary>' +
          ['width', 'height', 'scale']
            .map((k, j) =>
              field(['宽度', '高度', '缩放比例（%）'][j], k, a.displayConfig?.[k], 'number', 'min="1"'),
            )
            .join('') +
          '</details><div class="row wrap">' +
          btn('qr', '重新扫码', 'grid') +
          btn('sms', '短信绑定', 'lock') +
          '</div>'
        : field('保活间隔（秒）', 'keepaliveInterval', a.keepaliveInterval, 'number', 'min="60" required')) +
      btn('delete', '移除账号', 'trash', 'plain red'),
    async (v) => {
      if (!v.password) delete v.password
      if (ct) {
        v.displayConfig = {}
        for (const k of ['width', 'height', 'scale']) {
          if (v[k]) v.displayConfig[k] = v[k]
          delete v[k]
        }
      }
      await put(pathOf(a), v)
      done()
    },
  )
  on(f, 'qr', () => qr(a))
  on(f, 'sms', () => bindSMS(a, f))
  on(f, 'delete', () =>
    confirmAction(
      '移除账号',
      '将从控制台移除「' + accName(a) + '」及关联任务，云端设备会保留。',
      () => api(pathOf(a), undefined, 'DELETE'),
      '移除',
    ),
  )
}
function features(a, names) {
  const active = accountFeatures(a)
  const keys = {
    ctyun: ['keepAlive', 'autoBoot', 'autoSign', 'aiChat', 'cloudHang', 'autoRedeem'],
    ydpc: ['keepAlive', 'controlPlaneKeepalive', 'mqttKeepAlive', 'dataPlaneKeepalive', 'autoBoot'],
    ecloud: ['keepAlive', 'autoBoot', 'ecloudL1AccountKeep', 'ecloudL2DesktopReg'],
  }[a.platform]
  const caps = S.capabilities.platforms[a.platform]
  const items = devices(a)
  const requirement = (k) => {
    const key = { autoBoot: 'boot', dataPlaneKeepalive: 'data' }[k] || 'keep'
    if (key === 'keep' || !items.length) return caps?.[key]
    return items.map((x) => x.caps?.[key]).find((s) => !blocked(s)) || items[0].caps?.[key]
  }
  const f = modal(
    '任务设置 · ' + accName(a),
    keys.map((k) => {
      const status = requirement(k)
      const enabled = active[k] === true
      return toggle(names[k], k, enabled, !enabled && blocked(status)) +
        (blocked(status) ? note(status?.reason || '请刷新设备状态') : '')
    }).join('') +
      (a.platform === 'ctyun' ? btn('schedule', '配置积分兑换', 'settings') : '') +
      note('开启自动开机或时长任务可能消耗套餐时长。关闭账号保活后，该账号下设备的保活也会停止。'),
    async (v) => {
      if (v.autoRedeem && !a.redeemConfig?.prodId) throw Error('请先配置兑换商品，再开启自动兑换')
      const changes = Object.fromEntries(
        Object.entries(v).filter(([k, value]) => value !== (active[k] === true)),
      )
      if (Object.keys(changes).length) await put(pathOf(a), { features: changes })
      done()
    },
  )
  on(f, 'schedule', () => rewards(a, true, f))
}
async function rewards(a, auto, origin) {
  const items = await api('/rewards')
  if (!sheet.open || !origin.isConnected) return
  const config = a.redeemConfig || {}
  const choices = Object.fromEntries(
    items.map((r) => [r.prodId, r.prodName + ' · ' + r.costPoints + ' 积分']),
  )
  const desks = Object.fromEntries(
    devices(a)
      .filter((x) => x.id)
      .map((x) => [x.id, x.name]),
  )
  modal(
    auto ? '兑换计划' : '手动兑换',
    select('商品', 'prodId', choices, config.prodId) +
      select('目标设备', 'desktopId', { '': '请选择设备', ...desks }, config.desktopId) +
      field('数量', 'times', auto ? config.maxRedeemTimes || 1 : 1, 'number', 'min="1" required') +
      (auto
        ? select(
            '周期',
            'scheduleType',
            { daily: '每天', interval_days: '间隔天数', monthly: '每月指定日期' },
            config.scheduleType || 'monthly',
          ) +
          field('间隔天数', 'intervalDays', config.intervalDays || 30, 'number', 'min="1"') +
          field('每月日期（逗号分隔，-1 表示月末）', 'monthlyDays', (config.monthlyDays || [-1]).join(','))
        : '') +
      note('以平台实际可用商品和积分为准。自动兑换开关位于任务设置中。'),
    async (v) => {
      const product = items.find((x) => String(x.prodId) === v.prodId)
      if (!product || !v.desktopId) throw Error('请选择商品与设备')
      const common = {
        prodId: product.prodId,
        prodType: product.prodType,
        costPoints: product.costPoints,
        desktopId: v.desktopId,
      }
      if (auto) {
        const days = v.monthlyDays.split(/[,，]/).map(Number)
        if (!days.every((x) => Number.isInteger(x) && (x === -1 || (x >= 1 && x <= 31))))
          throw Error('请填写有效日期')
        await put(pathOf(a), {
          redeemConfig: {
            ...common,
            maxRedeemTimes: v.times,
            scheduleType: v.scheduleType,
            intervalDays: v.intervalDays,
            monthlyDays: days,
          },
        })
        return done('计划已保存，请核对自动兑换开关')
      }
      confirmAction(
        '确认使用积分',
        `为 ${desks[v.desktopId]} 兑换 ${product.prodName} × ${v.times}，预计使用 ${v.times * product.costPoints} 积分。`,
        () => api(pathOf(a) + '/order', { ...common, times: v.times }),
        '确认兑换',
      )
    },
    auto ? '保存计划' : '核对订单',
  )
}
function execute(a) {
  const ct = a.platform === 'ctyun'
  const opts = ct
    ? { sign: '每日签到', aiChat: 'AI 对话', hang: '时长任务', redeem: '刷新商品目录', order: '手动兑换' }
    : a.platform === 'ecloud'
      ? { keep: '立即保活' }
      : { heartbeat: '发送心跳', 'verify-keepalive': '检查保活状态' }
  const points = S.status.pointsDetails?.find((p) => p.accountId === a.id)
  const f = modal(
    '手动操作 · ' + accName(a),
    (points?.tasks || [])
      .map((t) => note(t.name + ' · ' + (t.completed ? '已完成' : t.progress || '未完成')))
      .join('') +
      Object.entries(opts)
        .map(([k, l]) => btn(k, l, 'play'))
        .join(''),
  )
  for (const [k, l] of Object.entries(opts))
    on(f, k, () => {
      if (k === 'order') return rewards(a, false, f)
      confirmAction(
        l,
        '将在「' + accName(a) + '」执行一次操作，可能消耗服务配额。',
        async () => {
          const result = await api(
            ct
              ? pathOf(a) + '/run/' + k
              : a.platform === 'ecloud'
                ? mobile + 'keepalive'
                : '/ydpc/' + encodeURIComponent(a.id) + '/' + k,
            k === 'keep' ? { accountId: a.id } : {},
          )
          return { message: result.message || '请求已完成，请查看运行日志' }
        },
        '执行',
      )
    })
}
export async function accountAction(a, act, names) {
  if (act === 'edit') return edit(a)
  if (act === 'features') return features(a, names)
  if (act === 'execute') return execute(a)
  if (act === 'discover') {
    const r = await api(pathOf(a) + '/desktops')
    return done('已读取 ' + r.length + ' 台设备')
  }
  if (act === 'move-up' || act === 'move-down') {
    const list = S.accounts.filter((v) => v.ownerId === S.session.id).map((v) => v.id)
    const i = list.indexOf(a.id),
      j = i + (act === 'move-up' ? -1 : 1)
    if (i < 0 || j < 0 || j >= list.length) return
    ;[list[i], list[j]] = [list[j], list[i]]
    await api('/accounts/reorder', { orderedIds: list })
    done('已调整顺序')
  }
}
export async function showDevice(item, act) {
  if (!item) throw Error('设备状态已变更，请刷新')
  const { a, d, id, name, status, raw, caps } = item
  const path = pathOf(a)
  if (act === 'connect') {
    if (!id) throw Error('缺少设备编号')
    if (a.platform === 'ecloud') return openDesktop(a.id, id, name)
    const view = window.open('about:blank', '_blank')
    if (!view) throw Error('请允许此站点打开新窗口')
    view.opener = null
    try {
      const r = await api(path + '/web-launch?desktopId=' + encodeURIComponent(id))
      const url = new URL(r.directViewUrl, location.origin)
      if (url.origin !== location.origin || url.pathname !== '/desktop-view' || url.searchParams.has('token'))
        throw Error('无效的桌面地址，请刷新控制台')
      if (view.closed || view.location.href !== 'about:blank') return
      view.sessionStorage.setItem('ctyun_desktop_target', url.pathname + url.search)
      view.location.replace('/desktop')
    } catch (e) {
      view.close()
      throw e
    }
    return
  }
  const actions = { poweron: '开机', reboot: '重启', shutdown: '关机' }
  if (a.platform === 'ctyun') actions.awake = '唤醒'
  const powerState = (k) => k === 'poweron' ? caps?.boot : caps?.power
  const power = (k) =>
    confirmAction(
      actions[k] + ' · ' + name,
      '所属账号：' +
        accName(a) +
        '。关机或重启会中断当前工作，开机可能消耗套餐时长。' +
        (a.platform === 'ctyun' && k !== 'reboot'
          ? '此操作还将' + (k === 'shutdown' ? '关闭' : '开启') + '整个账号的保活。'
          : ''),
      () => api(path + '/power/' + k, { desktopId: String(id) }),
      '确认' + actions[k],
    )
  if (act === 'boot') return power('poweron')
  if (act === 'power') {
    const f = modal(
      '电源管理',
      note(name + ' · ' + platforms[a.platform]) +
        statusLine(caps, ['boot', 'power']) +
        Object.entries(actions)
          .map(([k, l]) => btn(k, l, 'power', k === 'shutdown' ? 'red' : '', capabilityAttrs(powerState(k))))
          .join(''),
    )
    for (const k in actions) on(f, k, () => power(k))
    return
  }
  const toggles = { keepaliveEnabled: '设备保活', autoBootEnabled: '自动开机' }
  if (a.platform === 'ctyun') toggles.taskEnabled = '允许执行任务'
  const init = {
    keepaliveEnabled: d.keepaliveEnabled !== false,
    autoBootEnabled: d.autoBootEnabled ?? (a.platform !== 'ydpc' || isScg(d)),
    taskEnabled: d.taskEnabled !== false,
  }
  const specs = [d.specStr, d.os, d.skuName, d.uptime].filter(Boolean)
  const stateLabel = { on: '运行中', off: '已关机', unknown: raw || '状态待确认' }[status]
  const f = modal(
    name,
    note(platforms[a.platform] + ' · ' + accName(a) + ' · ' + stateLabel) +
      (specs.length ? note(specs.join(' · ')) : '') +
      statusLine(caps, ['boot', 'connect', 'keep', 'data']) +
      (id
        ? Object.entries(toggles)
            .map(([k, l]) => toggle(l, k, init[k], !init[k] && blocked(k === 'autoBootEnabled' ? caps?.boot : caps?.keep)))
            .join('') +
          (a.platform === 'ctyun'
            ? ''
            : field(
                '设备保活间隔（秒，留空继承账号）',
                'keepaliveInterval',
                d.keepaliveInterval,
                'number',
                'min="1"',
              )) +
          note(
            d.keepAliveView?.disabledReason ||
              d.keepAliveView?.hintText ||
              '单机开关同时受账号任务设置控制。',
          ) +
          btn('power', '电源管理', 'power')
        : '') +
      btn('edit', '管理所属账号', 'settings'),
    id
      ? async (v, form) => {
          for (const [feature, value] of Object.entries(v)) {
            if (!form.isConnected || !sheet.open) return
            if (value === (feature === 'keepaliveInterval' ? (d.keepaliveInterval ?? null) : init[feature]))
              continue
            const r = await put(path + '/vm-feature', { vmId: String(id), feature, value })
            if (!form.isConnected || !sheet.open) return
            if (!r.target) throw Error('平台未返回目标设备，请刷新确认')
            if (feature === 'keepaliveInterval') d[feature] = value
            else init[feature] = value
          }
          done()
        }
      : null,
  )
  on(f, 'power', () => showDevice(item, 'power'))
  on(f, 'edit', () => edit(a))
}
