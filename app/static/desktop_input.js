// KeyboardEvent.code represents a physical key. The gateway consumes
// little-endian set 1 sequences, including the E0 prefix on extended keys.
const codes = new Map()
function row(start, names, extended = false) {
  names.split(' ').forEach((name, i) => {
    const value = start + i
    codes.set(name, extended ? (value << 8) | 0xe0 : value)
  })
}
row(1, 'Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab')
row(0x10, 'KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft')
row(0x1e, 'KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash')
row(0x2c, 'KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock')
row(0x3b, 'F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock')
row(
  0x47,
  'Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal',
)
row(0x56, 'IntlBackslash F11 F12')
row(0x1c, 'NumpadEnter ControlRight', true)
row(0x35, 'NumpadDivide', true)
row(0x37, 'PrintScreen AltRight', true)
row(0x47, 'Home ArrowUp PageUp', true)
row(0x4b, 'ArrowLeft', true)
row(0x4d, 'ArrowRight', true)
row(0x4f, 'End ArrowDown PageDown Insert Delete', true)
row(0x5b, 'MetaLeft MetaRight ContextMenu', true)

export function attachInput(canvas, send, signal) {
  const held = new Set()
  let buttons = 0
  let relative = false
  function up(code) {
    if (held.delete(code)) send({ type: 'key_up', scancode: code | (code > 255 ? 0x8000 : 0x80) })
  }
  function release(button) {
    const bit = 1 << (button - 1)
    if (buttons & bit) {
      buttons &= ~bit
      send({ type: 'mouse_up', button, buttons })
    }
  }
  function reset() {
    for (const code of [...held].reverse()) up(code)
    releaseButtons()
  }
  function releaseButtons() {
    for (const button of [1, 2, 3]) release(button)
  }
  function key(event) {
    // Shift+Escape returns keyboard focus to the local toolbar.
    if (event.shiftKey && event.code === 'Escape') {
      event.preventDefault()
      canvas.closest('dialog').querySelector('[data-close]').focus()
      return
    }
    const code = codes.get(event.code)
    if (!code) return
    event.preventDefault()
    if (event.type === 'keyup') up(code)
    else if (!held.has(code) || event.repeat) {
      if (send({ type: 'key_down', scancode: code })) held.add(code)
    }
  }
  function locate(event) {
    const box = canvas.getBoundingClientRect()
    if (!box.width || !box.height) return
    const axis = (value, size, pixels) => Math.max(0, Math.min(pixels - 1, Math.floor((value * pixels) / size)))
    if (relative) {
      if (event.type === 'pointermove')
        send({
          type: 'mouse_motion',
          dx: Math.round((event.movementX * canvas.width) / box.width),
          dy: Math.round((event.movementY * canvas.height) / box.height),
          buttons,
        })
    } else {
      send({
        type: 'mouse_move',
        x: axis(event.clientX - box.left, box.width, canvas.width),
        y: axis(event.clientY - box.top, box.height, canvas.height),
        buttons,
      })
    }
  }
  function pointer(event) {
    if (!event.isPrimary) return
    if (event.type === 'pointerdown') canvas.focus({ preventScroll: true })
    if (document.activeElement !== canvas) return
    locate(event)
    if (event.button < 0 || event.button > 2) return
    const button = event.button + 1
    const domMask = [1, 4, 2][event.button]
    if (event.type === 'pointerup' || !(event.buttons & domMask)) release(button)
    else {
      const next = buttons | (1 << event.button)
      if (send({ type: 'mouse_down', button, buttons: next })) {
        buttons = next
        canvas.setPointerCapture(event.pointerId)
      }
    }
  }
  for (const type of ['keydown', 'keyup']) canvas.addEventListener(type, key, { signal })
  for (const type of ['pointermove', 'pointerdown', 'pointerup'])
    canvas.addEventListener(type, pointer, { signal })
  canvas.addEventListener('blur', reset, { signal })
  for (const type of ['pointercancel', 'lostpointercapture'])
    canvas.addEventListener(type, releaseButtons, { signal })
  window.addEventListener('blur', reset, { signal })
  document.addEventListener(
    'visibilitychange',
    () => {
      if (document.hidden) reset()
    },
    { signal },
  )
  canvas.addEventListener('contextmenu', (e) => e.preventDefault(), { signal })
  canvas.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault()
      if (document.activeElement === canvas && e.deltaY) {
        locate(e)
        send({ type: 'wheel', deltaY: Math.sign(e.deltaY), buttons })
      }
    },
    { passive: false, signal },
  )
  return {
    reset,
    mode(value) {
      relative = value === 1
    },
  }
}
