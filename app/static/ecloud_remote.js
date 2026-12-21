import { icon, token } from './core.js'
import { attachInput } from './desktop_input.js'
import { createDisplay } from './desktop_video.js'

const protocol = 'ctyun.desktop.v1'
let current
export function closeDesktop() {
  current?.()
}

export function openDesktop(account, instance, name) {
  if (!token()) throw Error('请重新登录控制台')
  closeDesktop()
  const panel = document.createElement('dialog')
  panel.id = 'ecloud-remote-modal'
  panel.setAttribute('aria-labelledby', 'desktop-title')
  panel.innerHTML = `
    <header>
      <div class="desktop-id">${icon('monitor', 21)}<strong id="desktop-title"></strong><span role="status"></span></div>
      <div class="desktop-tools">
        <button data-chord disabled>Ctrl + Alt + Del</button>
        <button data-full>${icon('external', 16)}<span>全屏</span></button>
        <button data-retry>${icon('sync', 16)}重新连接</button>
        <button data-close class="danger">${icon('power', 16)}断开</button>
      </div>
    </header>
    <div class="desktop-stage">
      <div class="desktop-cover" aria-live="polite">
        <div class="desktop-mark">${icon('monitor', 29)}</div>
        <h2></h2><p></p>
      </div>
    </div>
    <footer><span class="desktop-hint"></span><span class="desktop-rate"></span></footer>`
  const el = (selector) => panel.querySelector(selector)
  el('strong').textContent = name || '移动公众云电脑'
  const chord = el('[data-chord]'),
    full = el('[data-full]'),
    cover = el('.desktop-cover')
  const status = el('[role=status]'),
    rate = el('.desktop-rate'),
    hint = el('.desktop-hint')
  const life = new AbortController()
  let dispose
  function close() {
    if (current !== close) return
    current = undefined
    life.abort()
    dispose?.()
    panel.close()
    panel.remove()
  }
  current = close
  el('[data-close]').onclick = close
  panel.oncancel = (e) => {
    e.preventDefault()
    close()
  }
  window.addEventListener('pagehide', close, { signal: life.signal })
  document.addEventListener(
    'fullscreenchange',
    () => {
      el('[data-full] span').textContent = document.fullscreenElement ? '退出全屏' : '全屏'
    },
    { signal: life.signal },
  )
  full.disabled = !document.fullscreenEnabled
  full.onclick = async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen()
      else await el('.desktop-layout').requestFullscreen()
    } catch {
      hint.textContent = '浏览器未允许全屏显示'
    }
  }
  const layout = document.createElement('div')
  layout.className = 'desktop-layout'
  layout.append(...panel.children)
  panel.append(layout)
  document.body.append(panel)
  panel.showModal()

  function connect() {
    dispose?.()
    const auth = token()
    if (!auth) {
      close()
      return
    }
    const scope = new AbortController()
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 0
    canvas.tabIndex = 0
    canvas.setAttribute('aria-label', '远程桌面，点击画面操作，按 Shift + Esc 返回工具栏')
    el('.desktop-stage').prepend(canvas)
    let socket, display
    let writable = false,
      visible = false
    function ready(releasing = false) {
      return (
        writable &&
        visible &&
        (releasing || !document.hidden) &&
        socket?.readyState === WebSocket.OPEN &&
        token() === auth
      )
    }
    function send(event) {
      if (!ready(event.type === 'key_up' || event.type === 'mouse_up')) return false
      socket.send(JSON.stringify(event))
      return true
    }
    const input = attachInput(canvas, send, scope.signal)
    function stop() {
      if (scope.signal.aborted) return
      input.reset()
      scope.abort()
      socket?.close()
      display?.close()
      canvas.remove()
      chord.disabled = true
      chord.onclick = null
      rate.textContent = ''
    }
    dispose = stop
    function notice(state, label, title, detail) {
      panel.dataset.state = state
      status.textContent = label
      cover.hidden = false
      el('h2').textContent = title
      el('p').textContent = detail
      hint.textContent = ''
    }
    function fail(message) {
      if (scope.signal.aborted) return
      stop()
      el('[data-close]').lastChild.textContent = '关闭'
      notice('failed', '已断开', '无法继续显示桌面', message)
    }
    function controls() {
      chord.disabled = !ready()
      if (!visible) return
      cover.hidden = true
      panel.dataset.state = writable ? 'live' : 'readonly'
      status.textContent = writable ? '已连接' : '只读'
      hint.textContent = writable ? '点击画面操作 · Shift + Esc 返回工具栏' : '键鼠暂不可用，可继续查看画面'
    }
    function draw(hasFrame) {
      if (visible === hasFrame) return
      if (!hasFrame) input.reset()
      visible = hasFrame
      controls()
      if (!visible) notice('waiting', '连接中', '正在更新桌面', '等待新分辨率的画面')
    }
    function handle(msg) {
      switch (msg.type) {
        case 'surface':
          display.resize(msg.width, msg.height)
          break
        case 'stream_create':
          display.create(msg)
          break
        case 'stream_destroy':
          display.destroy(msg.id)
          break
        case 'mouse_mode':
          input.mode(msg.mode)
          break
        case 'stats':
          if (visible)
            rate.textContent = `${canvas.width} × ${canvas.height} · ${msg.codec.toUpperCase()} · ${msg.fps.toFixed(1)} FPS · ${Math.round(msg.kbps)} kb/s`
          break
        case 'status':
          if (msg.stage === 'error') {
            fail(msg.message)
            return
          }
          if (msg.stage === 'readonly' || msg.stage === 'connected') {
            if (msg.stage === 'readonly') input.reset()
            writable = msg.stage === 'connected'
            controls()
            if (visible && !writable) hint.textContent = msg.message
          }
          if (!visible) el('p').textContent = msg.message
          else if (msg.stage === 'info') hint.textContent = msg.message
          break
      }
    }
    el('[data-close]').lastChild.textContent = '断开'
    notice('waiting', '连接中', '正在连接云电脑', '等待网关响应')
    chord.disabled = true
    chord.onclick = () => {
      if (send({ type: 'ctrl_alt_del' })) canvas.focus()
    }
    document.addEventListener('visibilitychange', controls, { signal: scope.signal })
    try {
      display = createDisplay(canvas, draw, fail)
      const url = new URL('/api/ecloud/' + encodeURIComponent(account) + '/remote/ws', location.origin)
      url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:'
      url.searchParams.set('instanceId', instance)
      socket = new WebSocket(url, [protocol, 'session.' + auth])
      socket.binaryType = 'arraybuffer'
    } catch {
      fail('浏览器无法启动远程桌面，请检查登录状态和浏览器设置')
      return
    }
    const options = { signal: scope.signal }
    socket.addEventListener(
      'message',
      (e) => {
        if (token() !== auth) {
          close()
          return
        }
        try {
          if (typeof e.data === 'string') handle(JSON.parse(e.data))
          else display.receive(e.data)
        } catch (err) {
          fail(err.constructor === Error ? err.message : '网关返回的画面或消息格式无法识别')
        }
      },
      options,
    )
    socket.addEventListener('error', () => fail('无法连接远程桌面，请检查登录状态和网关连接。'), options)
    socket.addEventListener('close', () => fail('连接已结束，点击「重新连接」再次打开桌面。'), options)
  }
  el('[data-retry]').onclick = connect
  connect()
}
