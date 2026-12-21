import {
  state as S,
  platforms,
  statusLine,
  statusLabel,
  $,
  h,
  api,
  exportConfig,
  importConfig,
  put,
  read,
  button as btn,
  field,
  toggle,
  select,
  note,
  isAdmin,
  modal,
  toast,
  done,
  confirmAction,
  safeName,
} from './core.js'

const block = (title, body, key, action = '保存更改') =>
  `<form class="surface block"${key ? ` data-section="${key}"` : ''}><h2>${h(title)}</h2>${body}<div class="error" role="alert"></div>${key ? `<footer><button type="submit" class="primary">${h(action)}</button></footer>` : ''}</form>`
const quota = (key, n) => field('账号配额', key, n, 'number', 'required min="1"')
const password = (admin = false) =>
  field(admin ? '新密码（至少 12 个字符）' : '新密码', 'newPassword', '', 'password',
    `minlength="${admin ? 12 : 5}" required autocomplete="new-password"`)
const notifyChannels = {
  webhook: '自定义 Webhook',
  qywx: '企业微信',
  dingtalk: '钉钉',
  feishu: '飞书',
  bark: 'Bark',
  serverchan: 'Server 酱',
  pushplus: 'PushPlus',
  telegram: 'Telegram',
}
const cronNames = {
  signCron: '每日签到',
  aiChatCron: 'AI 对话',
  cloudHangCron: '时长任务',
  redeemCron: '积分兑换',
}
function platformPanel() {
  const { inputs, platforms: checks } = S.capabilities
  const findings = Object.entries(inputs || {}).filter(([, s]) => s.state !== 'ready')
  return `<section class="surface block diagnostics"><div class="sectiontitle"><h2>平台能力</h2>${btn('sync', '重新检查', 'sync', 'plain')}</div>
    <p class="note">这里显示本地配置状态，云端连接需另行验证。文件更新在下次读取时生效，现有连接不会自动重建。</p>
    <div class="cap-grid">${Object.entries(platforms).map(([id, name]) =>
      `<div><h3>${h(name)}</h3>${statusLine(checks[id], ['login', 'boot', 'power', 'connect', 'keep', 'data'])}</div>`
    ).join('')}</div>
    ${findings.length ? `<details><summary>查看未配置或异常的项目（${findings.length}）</summary>
      ${findings.map(([name, s]) => `<p class="note">${statusLabel(s)} · ${h(name)}</p>`).join('')}</details>` : ''}
  </section>`
}
export function settingsView() {
  const v = S.extra
  const user = S.session
  let html = ''
  if (S.err || (!v && S.page !== 'profile')) return ''
  if (S.page === 'notify') {
    html = block(
      '通知渠道',
      toggle('接收通知', 'enabled', v.enabled) +
        select('渠道', 'channel', notifyChannels, v.channel) +
        field('推送地址或渠道标识', 'webhookUrl', v.webhookUrl, 'password', 'autocomplete="off"') +
        field('签名密钥（如需要）', 'secret', v.secret, 'password', 'autocomplete="off"') +
        field('自定义标题', 'customTitleTemplate', v.customTitleTemplate) +
        field('自定义正文', 'customContentTemplate', v.customContentTemplate) +
        btn('test', '发送测试消息', 'bell') +
        note('测试会向上方目标发送消息。' + (isAdmin() ? '管理员保存时会同步更新全局通知。' : '')),
      'notify',
    )
  }
  if (S.page === 'settings') {
    html = platformPanel() +
      block(
        '面板设置',
        field('面板标题', 'systemTitle', v.systemTitle) +
          field('说明', 'systemSubtitle', v.systemSubtitle) +
          toggle('允许新用户注册', 'allowRegistration', v.allowRegistration) +
          quota('defaultQuota', v.defaultQuota) +
          field(
            '默认心跳间隔（秒）',
            'pulseIntervalSeconds',
            v.pulseIntervalSeconds,
            'number',
            'min="10" max="3300" required',
          ),
        'settings',
      ) +
      block(
        '任务时间',
        note('均使用北京时间。开启分项调度后，按各任务的五段式 Cron 表达式执行。') +
          field('统一执行时间', 'executeTime', v.cron.executeTime, 'text', 'required') +
          toggle('启用分项调度', 'enableSubCron', v.cron.enableSubCron) +
          Object.entries(cronNames)
            .map(([k, l]) => field(l, k, v.cron[k], 'text', 'required'))
            .join(''),
        'cron',
      ) +
      block(
        '保活服务',
        note('重新初始化会中断全部账号的现有保活周期。') + btn('restart', '重置保活周期', 'sync'),
      )
  }
  if (S.page === 'profile') {
    html =
      block(
        '个人资料',
        note(safeName(user.username) + ' · 已关联 ' + user.accountsCount + ' 个云账号') +
          (isAdmin() ? field('管理员用户名', 'newUsername', user.username, 'text', 'required') : '') +
          field('头像图片', 'avatarFile', '', 'file', 'accept="image/png,image/jpeg,image/webp"') +
          toggle('移除头像', 'removeAvatar', false),
        'identity',
      ) +
      block(
        '修改密码',
        password(isAdmin()) + field('确认新密码', 'again', '', 'password', 'required autocomplete="new-password"'),
        'password',
        '修改密码',
      ) +
      block(
        '配置备份',
        note('导出内容可能包含账号密码或通知密钥。请将文件保存在安全位置，切勿上传至公开页面。') +
          btn('export', '导出配置', 'download') +
          field('导入本地配置', 'backup', '', 'file', 'required accept=".json"') +
          select('导入方式', 'mode', { merge: '合并账号', overwrite: '覆盖现有配置' }, 'merge'),
        'import',
        '检查导入',
      )
  }
  if (S.page === 'users') {
    return (
      '<section class="surface members">' +
      v
        .map(
          (u) =>
            `<article data-uid="${h(u.id)}"><div><h3>${h(safeName(u.username))}</h3><small>${u.role === 'admin' ? '管理员' : '用户'} · 账号 ${h(u.accountsCount)} / ${h(u.maxQuota)}</small></div><div class="row wrap">${u.role === 'admin' ? '' : btn('quota', '调整配额') + btn('reset', '重置密码') + btn('delete-user', '移除', '', 'red')}</div></article>`,
        )
        .join('') +
      '</section>'
    )
  }
  return '<div class="sections">' + html + '</div>'
}
export async function saveSection(section, v, f) {
  const err = $('.error', f)
  err.textContent = ''
  try {
    if (section === 'settings') await put('/settings', v)
    if (section === 'cron') {
      if (v.enableSubCron && Object.keys(cronNames).some((k) => v[k].trim().split(/\s+/).length !== 5))
        throw Error('请检查 Cron 表达式，应包含五段')
      await put('/settings', { cron: { ...S.extra.cron, ...v } })
    }
    if (section === 'notify') await put('/user/notify', { ...S.extra, ...v })
    if (section === 'identity') {
      if (v.avatarFile.size && v.removeAvatar) throw Error('请勿同时上传和移除头像')
      if (
        v.avatarFile.size > 200000 ||
        (v.avatarFile.size && !['image/jpeg', 'image/png', 'image/webp'].includes(v.avatarFile.type))
      )
        throw Error('请使用小于 200 KB 的 PNG、JPEG 或 WebP 图片')
      if (v.newUsername && v.newUsername !== S.session.username)
        await api('/auth/change-username', { newUsername: v.newUsername })
      if (v.removeAvatar || v.avatarFile.size) {
        const avatar = v.removeAvatar
          ? ''
          : await new Promise((resolve, reject) => {
              const r = new FileReader()
              r.onload = () => resolve(r.result)
              r.onerror = () => reject(Error('图片读取失败'))
              r.readAsDataURL(v.avatarFile)
            })
        await api('/auth/change-avatar', { avatar })
      }
    }
    if (section === 'password') {
      if (v.newPassword !== v.again) throw Error('两次输入的密码不一致')
      await api('/auth/change-password', { newPassword: v.newPassword })
    }
    if (section === 'import') {
      if (v.backup.size > 4 * 1024 * 1024) throw Error('配置文件过大')
      const source = await v.backup.text()
      const data = JSON.parse(source)
      if (!Array.isArray(data.accounts) || !data.accounts.length) throw Error('没有可导入的账号')
      return confirmAction(
        '确认导入',
        `将${v.mode === 'merge' ? '合并' : '覆盖'}配置，文件含 ${data.accounts.length} 个账号。请先备份。导入后可能启动自动任务。`,
        () => importConfig(source, v.mode),
        '导入',
      )
    }
    if (section === 'identity') {
      location.reload()
      return
    }
    if (section === 'cron') Object.assign(S.extra.cron, v)
    if (section === 'settings') window.dispatchEvent(new CustomEvent('branding', { detail: v }))
    if (section === 'password') f.reset()
    delete f.dataset.dirty
    toast('已保存')
  } catch (e) {
    err.textContent = e.message
  }
}
export function settingsAction(act, b) {
  if (act === 'clear')
    return confirmAction(
      '清空可见日志',
      '将清除你可查看的运行日志，此操作无法撤销。',
      () => api('/logs/clear', {}),
      '清空',
    )
  if (act === 'trigger')
    return confirmAction(
      '执行全量调度',
      '将对所有账号执行已开启的自动任务，可能产生配额或积分消耗。',
      () => api('/scheduler/trigger', {}),
      '执行',
    )
  if (act === 'restart')
    return confirmAction(
      '重置保活周期',
      '全部账号的保活服务将重新初始化。',
      () => api('/keeper/restart', {}),
      '重置',
    )
  if (act === 'test')
    return confirmAction(
      '发送测试消息',
      '将使用当前表单的配置向所选渠道发送一条测试通知。',
      () => api('/user/notify/test', read(b.form)),
      '发送',
      false,
    )
  if (act === 'export')
    return confirmAction(
      '下载本地配置',
      '文件中可能包含明文凭据，请不要分享。',
      async () => {
        const data = await exportConfig()
        const a = document.createElement('a')
        a.href = URL.createObjectURL(data)
        a.download = 'ctyun-backup-' + Date.now() + '.json'
        a.click()
        setTimeout(() => URL.revokeObjectURL(a.href), 3000)
        return { message: '已生成备份' }
      },
      '下载',
      false,
    )
  const uid = b.closest('[data-uid]')?.dataset.uid
  if (uid) {
    const user = S.extra.find((u) => u.id === uid)
    const base = '/admin/users/' + encodeURIComponent(uid)
    if (act === 'delete-user')
      return confirmAction(
        '移除成员',
        '确认移除用户 ' + safeName(user.username) + '？',
        () => api(base, undefined, 'DELETE'),
        '移除',
      )
    const change = act === 'quota'
    return modal(
      (change ? '调整配额' : '重置密码') + ' · ' + safeName(user.username),
      change ? quota('maxQuota', user.maxQuota) : password(),
      async (v) => {
        await put(base + (change ? '/quota' : '/password'), v)
        done()
      },
    )
  }
}
