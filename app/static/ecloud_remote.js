/**
 * 移动公众云电脑 (ecloud CMSSZTE) SPICE → WebSocket / WebCodecs 远程桌面客户端
 * 配合后端 Go 网关 /api/ecloud/:accId/remote/ws 实现纯浏览器低延迟远程桌面接入。
 */
(function () {
  "use strict";

  // DOM KeyboardEvent.code -> XT Set 1 scancode (extended keys use 0x100 | code)
  const XT_SCANCODE_MAP = {
    Escape: 0x01, Digit1: 0x02, Digit2: 0x03, Digit3: 0x04, Digit4: 0x05,
    Digit5: 0x06, Digit6: 0x07, Digit7: 0x08, Digit8: 0x09, Digit9: 0x0a,
    Digit0: 0x0b, Minus: 0x0c, Equal: 0x0d, Backspace: 0x0e, Tab: 0x0f,
    KeyQ: 0x10, KeyW: 0x11, KeyE: 0x12, KeyR: 0x13, KeyT: 0x14,
    KeyY: 0x15, KeyU: 0x16, KeyI: 0x17, KeyO: 0x18, KeyP: 0x19,
    BracketLeft: 0x1a, BracketRight: 0x1b, Enter: 0x1c, ControlLeft: 0x1d,
    KeyA: 0x1e, KeyS: 0x1f, KeyD: 0x20, KeyF: 0x21, KeyG: 0x22,
    KeyH: 0x23, KeyJ: 0x24, KeyK: 0x25, KeyL: 0x26, Semicolon: 0x27,
    Quote: 0x28, Backquote: 0x29, ShiftLeft: 0x2a, Backslash: 0x2b,
    KeyZ: 0x2c, KeyX: 0x2d, KeyC: 0x2e, KeyV: 0x2f, KeyB: 0x30,
    KeyN: 0x31, KeyM: 0x32, Comma: 0x33, Period: 0x34, Slash: 0x35,
    ShiftRight: 0x36, NumpadMultiply: 0x37, AltLeft: 0x38, Space: 0x39,
    CapsLock: 0x3a,
    F1: 0x3b, F2: 0x3c, F3: 0x3d, F4: 0x3e, F5: 0x3f, F6: 0x40,
    F7: 0x41, F8: 0x42, F9: 0x43, F10: 0x44, NumLock: 0x45, ScrollLock: 0x46,
    Numpad7: 0x47, Numpad8: 0x48, Numpad9: 0x49, NumpadSubtract: 0x4a,
    Numpad4: 0x4b, Numpad5: 0x4c, Numpad6: 0x4d, NumpadAdd: 0x4e,
    Numpad1: 0x4f, Numpad2: 0x50, Numpad3: 0x51, Numpad0: 0x52, NumpadDecimal: 0x53,
    IntlBackslash: 0x56, F11: 0x57, F12: 0x58,
    // Extended (0xE0 prefix)
    NumpadEnter: 0x11c, ControlRight: 0x11d, NumpadDivide: 0x135,
    PrintScreen: 0x137, AltRight: 0x138, Home: 0x147, ArrowUp: 0x148,
    PageUp: 0x149, ArrowLeft: 0x14b, ArrowRight: 0x14d, End: 0x14f,
    ArrowDown: 0x150, PageDown: 0x151, Insert: 0x152, Delete: 0x153,
    MetaLeft: 0x15b, MetaRight: 0x15c, ContextMenu: 0x15d,
  };

  function encodeSpiceScancode(xt, isRelease) {
    if (xt >= 0x100) {
      const low = (xt & 0x7f) | (isRelease ? 0x80 : 0);
      return 0xe0 | (low << 8);
    }
    return (xt & 0x7f) | (isRelease ? 0x80 : 0);
  }

  function mapDomButton(btn) {
    // DOM MouseEvent.button: 0=left, 1=middle, 2=right -> SPICE: 1=left, 2=middle, 3=right
    if (btn === 0) return 1;
    if (btn === 1) return 2;
    if (btn === 2) return 3;
    return 0;
  }

  function mapDomButtonsMask(domButtons) {
    // DOM buttons bitmask: 1=left, 2=right, 4=middle -> SPICE: 1=left, 2=middle, 4=right
    let out = 0;
    if (domButtons & 1) out |= 1;
    if (domButtons & 4) out |= 2;
    if (domButtons & 2) out |= 4;
    return out;
  }

  // Extract avc1.PPCCLL codec string from Annex-B SPS (NAL type 7) for WebCodecs VideoDecoder
  function parseH264CodecFromAnnexB(bytes) {
    for (let i = 0; i + 6 < bytes.length; i++) {
      if (bytes[i] === 0 && bytes[i + 1] === 0) {
        let off = -1;
        if (bytes[i + 2] === 1) off = i + 3;
        else if (bytes[i + 2] === 0 && bytes[i + 3] === 1) off = i + 4;
        if (off >= 0 && off + 3 < bytes.length) {
          const nalType = bytes[off] & 0x1f;
          if (nalType === 7) {
            const p = bytes[off + 1].toString(16).padStart(2, "0");
            const c = bytes[off + 2].toString(16).padStart(2, "0");
            const l = bytes[off + 3].toString(16).padStart(2, "0");
            return `avc1.${p}${c}${l}`;
          }
          i = off;
        }
      }
    }
    return null;
  }

  let session = null;

  function ensureModal() {
    let modal = document.getElementById("ecloud-remote-modal");
    if (modal) return modal;

    modal = document.createElement("div");
    modal.id = "ecloud-remote-modal";
    modal.style.cssText = [
      "position:fixed", "inset:0", "z-index:9999",
      "background:rgba(15,23,42,0.92)", "backdrop-filter:blur(6px)",
      "display:none", "flex-direction:column", "font-family:system-ui,-apple-system,sans-serif"
    ].join(";");

    modal.innerHTML = `
      <div id="ecloud-remote-topbar" style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:8px 16px;background:#0f172a;border-bottom:1px solid #1e293b;color:#f8fafc;flex-shrink:0;flex-wrap:wrap;">
        <div style="display:flex;align-items:center;gap:10px;min-width:0;">
          <span style="font-size:15px;font-weight:700;white-space:nowrap;">🖥️ <span id="ecloud-remote-title">移动云远程桌面</span></span>
          <span id="ecloud-remote-status" style="font-size:12px;padding:2px 8px;border-radius:999px;background:#1e293b;color:#93c5fd;white-space:nowrap;">准备连接...</span>
          <span id="ecloud-remote-stats" style="font-size:12px;color:#94a3b8;font-variant-numeric:tabular-nums;white-space:nowrap;"></span>
        </div>
        <div style="display:flex;align-items:center;gap:8px;">
          <button type="button" id="ecloud-remote-cad" style="padding:4px 10px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#e2e8f0;font-size:12px;cursor:pointer;" title="发送 Ctrl+Alt+Del">Ctrl+Alt+Del</button>
          <button type="button" id="ecloud-remote-fs" style="padding:4px 10px;border-radius:6px;border:1px solid #334155;background:#1e293b;color:#e2e8f0;font-size:12px;cursor:pointer;" title="切换全屏">⛶ 全屏</button>
          <button type="button" id="ecloud-remote-reconnect" style="padding:4px 10px;border-radius:6px;border:1px solid #0284c7;background:#0369a1;color:#fff;font-size:12px;cursor:pointer;">🔄 重连</button>
          <button type="button" id="ecloud-remote-close" style="padding:4px 10px;border-radius:6px;border:1px solid #991b1b;background:#dc2626;color:#fff;font-size:12px;cursor:pointer;">✕ 断开关闭</button>
        </div>
      </div>
      <div id="ecloud-remote-stage" style="flex:1;position:relative;display:flex;align-items:center;justify-content:center;overflow:hidden;background:#020617;min-height:0;">
        <canvas id="ecloud-remote-canvas" tabindex="0" width="1280" height="720" style="max-width:100%;max-height:100%;width:auto;height:auto;object-fit:contain;outline:none;background:#000;box-shadow:0 8px 40px rgba(0,0,0,0.6);cursor:default;"></canvas>
        <div id="ecloud-remote-overlay" style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;background:rgba(2,6,23,0.78);color:#e2e8f0;padding:24px;">
          <div style="font-size:32px;">🖥️</div>
          <div id="ecloud-remote-overlay-text" style="font-size:14px;color:#cbd5e1;max-width:680px;text-align:center;line-height:1.6;word-break:break-word;user-select:text;">正在建立安全连接...</div>
        </div>
      </div>
    `;
    document.body.appendChild(modal);

    document.getElementById("ecloud-remote-close").onclick = closeEcloudRemoteDesktop;
    document.getElementById("ecloud-remote-reconnect").onclick = () => {
      if (session) {
        const { accId, instanceId, machineName } = session;
        openEcloudRemoteDesktop(accId, instanceId, machineName);
      }
    };
    document.getElementById("ecloud-remote-cad").onclick = () => {
      if (session && session.connected && session.ws.readyState === WebSocket.OPEN) {
        session.ws.send(JSON.stringify({ type: "ctrl_alt_del" }));
      }
    };
    document.getElementById("ecloud-remote-fs").onclick = () => {
      const stage = document.getElementById("ecloud-remote-modal");
      if (!document.fullscreenElement) {
        stage.requestFullscreen && stage.requestFullscreen().catch(() => {});
      } else {
        document.exitFullscreen && document.exitFullscreen().catch(() => {});
      }
    };
    return modal;
  }

  function setStatus(stage, message) {
    const pill = document.getElementById("ecloud-remote-status");
    const ov = document.getElementById("ecloud-remote-overlay");
    const ovText = document.getElementById("ecloud-remote-overlay-text");
    if (pill) {
      pill.textContent = message;
      if (stage === "error") {
        pill.style.background = "#450a0a";
        pill.style.color = "#fca5a5";
      } else if (stage === "connected") {
        pill.style.background = "#064e3b";
        pill.style.color = "#6ee7b7";
      } else {
        pill.style.background = "#1e293b";
        pill.style.color = "#93c5fd";
      }
    }
    if (ovText) ovText.textContent = message;
    if (ov && stage === "error") {
      ov.style.display = "flex";
    }
  }

  function hideOverlay() {
    const ov = document.getElementById("ecloud-remote-overlay");
    if (ov) ov.style.display = "none";
  }

  function getAuthToken() {
    if (typeof currentAuthToken === "string" && currentAuthToken) return currentAuthToken;
    return localStorage.getItem("ctyun_auth_token") || sessionStorage.getItem("ctyun_auth_token") || "";
  }

  function destroySession() {
    if (!session) return;
    const s = session;
    s.cleanupEvents?.();
    session = null;
    for (const dec of s.decoders.values()) {
      try { dec.decoder && dec.decoder.close(); } catch (_) {}
    }
    s.decoders.clear();
    if (s.ws) {
      try { s.ws.onopen = null; s.ws.onclose = null; s.ws.onerror = null; s.ws.onmessage = null; s.ws.close(1000, "closed by user"); } catch (_) {}
    }
  }

  function closeEcloudRemoteDesktop() {
    destroySession();
    if (document.fullscreenElement?.id === "ecloud-remote-modal") {
      document.exitFullscreen().catch(() => {});
    }
    const modal = document.getElementById("ecloud-remote-modal");
    if (modal) modal.style.display = "none";
  }

  function openEcloudRemoteDesktop(accId, instanceId, machineName) {
    destroySession();
    const modal = ensureModal();
    modal.style.display = "flex";

    const titleEl = document.getElementById("ecloud-remote-title");
    if (titleEl) titleEl.textContent = machineName ? `${machineName} (${instanceId})` : instanceId;
    const statsEl = document.getElementById("ecloud-remote-stats");
    if (statsEl) statsEl.textContent = "";
    const ov = document.getElementById("ecloud-remote-overlay");
    if (ov) ov.style.display = "flex";
    setStatus("connecting", "正在连接本地 WebSocket 网关...");

    const canvas = document.getElementById("ecloud-remote-canvas");
    canvas.width = 1280;
    canvas.height = 720;
    const ctx = canvas.getContext("2d", { alpha: false });
    ctx.fillStyle = "#000";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const tok = getAuthToken();
    const wsUrl = `${proto}//${location.host}/api/ecloud/${encodeURIComponent(accId)}/remote/ws?instanceId=${encodeURIComponent(instanceId)}&token=${encodeURIComponent(tok)}`;

    const ws = new WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";

    const state = {
      accId,
      instanceId,
      machineName,
      ws,
      surfaceW: 1280,
      surfaceH: 720,
      firstFrame: false,
      connected: false,
      readOnly: false,
      lastError: "",
      softwareDecoders: new Set(),
      mouseMode: 2,
      pressedButtons: 0,
      hasSurface: false,
      surfaceGeneration: 0,
      jpegSequence: 0,
      displayedJPEG: new Map(),
      decoders: new Map(), // streamId -> { decoder, configuredCodec, needKey, rect }
      pressedKeys: new Set(),
      cleanupEvents: null,
    };
    session = state;

    function resizeSurface(w, h) {
      if (!w || !h || w > 7680 || h > 4320) return;
      state.surfaceW = w;
      state.surfaceH = h;
      if (canvas.width !== w || canvas.height !== h) {
        state.surfaceGeneration++;
        canvas.width = w;
        canvas.height = h;
      }
    }

    function showFrame() {
      if (state.firstFrame) return;
      state.firstFrame = true;
      if (!state.readOnly) setStatus("connected", "已连接");
      hideOverlay();
    }

    function ensureVideoDecoder(streamId, kind, payload, rect) {
      if (typeof VideoDecoder === "undefined") {
        setStatus("error", window.isSecureContext
          ? "浏览器不支持 WebCodecs，请使用新版 Chrome 或 Edge。"
          : "视频解码需要安全上下文，请使用 HTTPS 或通过 localhost 访问面板。");
        return null;
      }
      let entry = state.decoders.get(streamId);
      const wantCodec = kind === 3
        ? "hev1.1.6.L120.90"
        : (parseH264CodecFromAnnexB(payload) || (entry && entry.configuredCodec) || "avc1.42E028");

      if (entry && entry.decoder && entry.decoder.state === "configured" && entry.configuredCodec === wantCodec) {
        entry.rect = rect;
        return entry;
      }
      if (entry && entry.decoder) {
        try { entry.decoder.close(); } catch (_) {}
      }

      entry = {
        decoder: null,
        configuredCodec: wantCodec,
        needKey: true,
        rect,
      };

      const dec = new VideoDecoder({
        output: (frame) => {
          try {
            if (session !== state || state.decoders.get(streamId) !== entry) return;
            showFrame();
            entry.firstKey = null;
            const r = entry.rect;
            const dw = r.w > 0 ? r.w : frame.displayWidth;
            const dh = r.h > 0 ? r.h : frame.displayHeight;
            if (!state.hasSurface && r.x === 0 && r.y === 0 && dw > 0 && dh > 0 && (state.surfaceW === 1280 && state.surfaceH === 720 && (dw !== 1280 || dh !== 720))) {
              resizeSurface(dw, dh);
            }
            ctx.drawImage(frame, r.x, r.y, dw, dh);
          } finally {
            frame.close();
          }
        },
        error: (err) => {
          if (session !== state || state.decoders.get(streamId) !== entry) return;
          if (kind === 2 && !state.softwareDecoders.has(streamId)) {
            state.softwareDecoders.add(streamId);
            setStatus("connecting", "硬件解码不可用，正在切换软件解码…");
            state.firstFrame = false;
            if (entry.firstKey) handleBinaryFrame(entry.firstKey);
            return;
          }
          setStatus("error", "视频解码失败，请检查浏览器的编解码支持或重连。");
          state.firstFrame = false;
          console.warn("[EcloudRemote] VideoDecoder error:", err);
          entry.needKey = true;
        },
      });
      try {
        dec.configure({
          codec: wantCodec,
          optimizeForLatency: true,
          hardwareAcceleration: state.softwareDecoders.has(streamId) ? "prefer-software" : "prefer-hardware",
        });
      } catch (err) {
        dec.close();
        setStatus("error", "无法初始化视频解码器，请确认浏览器支持当前编码。");
        return null;
      }
      entry.decoder = dec;
      state.decoders.set(streamId, entry);
      return entry;
    }

    function handleBinaryFrame(buf) {
      if (buf.byteLength < 25) return;
      const dv = new DataView(buf);
      const kind = dv.getUint8(0);
      const flags = dv.getUint8(1);
      const isKey = (flags & 1) !== 0;
      const streamId = dv.getUint16(2, true);
      const mmTime = dv.getUint32(4, true);
      const rect = {
        x: dv.getInt32(8, true),
        y: dv.getInt32(12, true),
        w: dv.getInt32(16, true),
        h: dv.getInt32(20, true),
      };
      const payload = new Uint8Array(buf, 24);

      if (kind === 1 || kind === 4) {
        // MJPEG stream frame or DRAW_COPY JPEG rect
        const sequence = ++state.jpegSequence;
        const generation = state.surfaceGeneration;
        const blob = new Blob([payload], { type: "image/jpeg" });
        createImageBitmap(blob).then((bmp) => {
          try {
            if (session !== state || generation !== state.surfaceGeneration) return;
            // Only MJPEG frames supersede prior frames. JPEG drawing rectangles can be disjoint.
            if (kind === 1) {
              if (sequence <= (state.displayedJPEG.get(streamId) || 0)) return;
              state.displayedJPEG.set(streamId, sequence);
            }
            showFrame();
            const dw = rect.w > 0 ? rect.w : bmp.width;
            const dh = rect.h > 0 ? rect.h : bmp.height;
            ctx.drawImage(bmp, rect.x, rect.y, dw, dh);
          } finally {
            bmp.close();
          }
        }).catch(() => {});
        return;
      }

      if (kind === 2 || kind === 3) {
        // H.264 / H.265 Annex-B via WebCodecs
        const entry = ensureVideoDecoder(streamId, kind, payload, rect);
        if (!entry || !entry.decoder || entry.decoder.state !== "configured") return;
        if (entry.needKey && !isKey) return;
        if (entry.decoder.decodeQueueSize > 8 && !isKey) {
          entry.needKey = true;
          return;
        }
        if (isKey && entry.needKey && !state.softwareDecoders.has(streamId)) entry.firstKey = buf;
        if (isKey) entry.needKey = false;
        try {
          entry.decoder.decode(new EncodedVideoChunk({
            type: isKey ? "key" : "delta",
            timestamp: mmTime * 1000,
            data: payload,
          }));
        } catch (err) {
          console.warn("[EcloudRemote] decode chunk failed:", err);
          entry.needKey = true;
        }
      }
    }

    ws.onopen = () => {
      if (session !== state) return;
      setStatus("connecting", "WebSocket 已连通，等待移动云通道握手...");
      canvas.focus();
    };

    ws.onmessage = (ev) => {
      if (session !== state) return;
      if (ev.data instanceof ArrayBuffer) {
        handleBinaryFrame(ev.data);
        return;
      }
      try {
        const msg = JSON.parse(ev.data);
        switch (msg.type) {
          case "status":
            if (msg.stage === "error") {
              state.lastError = msg.message || "";
            }
            if (msg.stage === "connected" || msg.stage === "readonly") {
              const nextReadOnly = msg.stage === "readonly";
              if (nextReadOnly) {
                state.releaseInputs?.();
              }
              state.readOnly = nextReadOnly;
              state.connected = !nextReadOnly;
              document.getElementById("ecloud-remote-cad").disabled = nextReadOnly;
            }
            setStatus(msg.stage || "connecting", msg.message || "");
            break;
          case "mouse_mode":
            state.mouseMode = msg.mode;
            break;
          case "surface":
            state.hasSurface = true;
            resizeSurface(msg.width, msg.height);
            break;
          case "stream_create":
            if (!state.hasSurface && msg.width > 0 && msg.height > 0 && msg.x === 0 && msg.y === 0) {
              resizeSurface(msg.width, msg.height);
            }
            break;
          case "stream_destroy": {
            const ent = state.decoders.get(msg.id);
            if (ent && ent.decoder) {
              try { ent.decoder.close(); } catch (_) {}
            }
            state.decoders.delete(msg.id);
            state.softwareDecoders.delete(msg.id);
            state.displayedJPEG.delete(msg.id);
            break;
          }
          case "stats":
            if (statsEl) {
              statsEl.textContent = `${state.surfaceW}×${state.surfaceH} · ${(msg.codec || "—").toUpperCase()} · ${Number(msg.fps || 0).toFixed(1)} FPS · ${Math.round(msg.kbps || 0)} kbps`;
            }
            break;
        }
      } catch (_) {}
    };

    ws.onerror = () => {
      if (session === state) {
        setStatus("error", "WebSocket 连接异常，请点击「重连」或查看实时日志");
      }
    };

    ws.onclose = (ev) => {
      if (session === state) {
        state.connected = false;
        state.cleanupEvents?.();
        for (const entry of state.decoders.values()) {
          if (entry.decoder.state !== "closed") entry.decoder.close();
        }
        state.decoders.clear();
        state.surfaceGeneration++;
        const reason = state.lastError || (ev.reason ? `远程连接已断开 (${ev.reason})` : "远程连接已断开");
        setStatus("error", reason);
      }
    };

    // ---------- Mouse & Keyboard Input Wiring ----------
    function sendInput(obj) {
      if (session === state && state.connected && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify(obj));
      }
    }

    function canvasCoords(e) {
      const r = canvas.getBoundingClientRect();
      if (!r.width || !r.height) return { x: 0, y: 0 };
      const x = Math.max(0, Math.min(state.surfaceW - 1, Math.round(((e.clientX - r.left) / r.width) * state.surfaceW)));
      const y = Math.max(0, Math.min(state.surfaceH - 1, Math.round(((e.clientY - r.top) / r.height) * state.surfaceH)));
      return { x, y };
    }

    let pendingMove = null;
    let moveRaf = 0;
    function flushMove() {
      if (moveRaf) cancelAnimationFrame(moveRaf);
      moveRaf = 0;
      if (pendingMove) sendInput(pendingMove);
      pendingMove = null;
    }
    const onMouseMove = (e) => {
      if (!state.connected) return;
      const buttons = mapDomButtonsMask(e.buttons);
      if (state.mouseMode === 1) {
        const dx = Math.round(e.movementX) + (pendingMove?.dx || 0);
        const dy = Math.round(e.movementY) + (pendingMove?.dy || 0);
        pendingMove = { type: "mouse_motion", dx, dy, buttons };
      } else {
        pendingMove = { type: "mouse_move", ...canvasCoords(e), buttons };
      }
      if (!moveRaf) moveRaf = requestAnimationFrame(flushMove);
    };
    const onMouseDown = (e) => {
      e.preventDefault();
      canvas.focus();
      const button = mapDomButton(e.button);
      if (!button || !state.connected) return;
      flushMove();
      const buttons = mapDomButtonsMask(e.buttons);
      if (state.mouseMode !== 1) sendInput({ type: "mouse_move", ...canvasCoords(e), buttons: state.pressedButtons });
      state.pressedButtons = buttons;
      sendInput({ type: "mouse_down", button, buttons });
    };
    const onMouseUp = (e) => {
      const button = mapDomButton(e.button);
      if (!button || !(state.pressedButtons & (1 << (button - 1)))) return;
      flushMove();
      state.pressedButtons &= ~(1 << (button - 1));
      sendInput({ type: "mouse_up", button, buttons: state.pressedButtons });
    };
    const onWheel = (e) => {
      e.preventDefault();
      if (e.deltaY !== 0) {
        sendInput({ type: "wheel", deltaY: Math.sign(e.deltaY), buttons: mapDomButtonsMask(e.buttons) });
      }
    };
    const onContextMenu = (e) => e.preventDefault();

    const onKeyDown = (e) => {
      if (session !== state || !state.connected) return;
      const xt = XT_SCANCODE_MAP[e.code];
      if (!xt) return;
      e.preventDefault();
      state.pressedKeys.add(xt);
      sendInput({ type: "key_down", scancode: encodeSpiceScancode(xt, false) });
    };
    const onKeyUp = (e) => {
      if (session !== state || !state.connected) return;
      const xt = XT_SCANCODE_MAP[e.code];
      if (!xt) return;
      e.preventDefault();
      state.pressedKeys.delete(xt);
      sendInput({ type: "key_up", scancode: encodeSpiceScancode(xt, true) });
    };
    const releaseActiveInputs = () => {
      flushMove();
      for (let button = 1; button <= 3; button++) {
        if (state.pressedButtons & (1 << (button - 1))) {
          state.pressedButtons &= ~(1 << (button - 1));
          sendInput({ type: "mouse_up", button, buttons: state.pressedButtons });
        }
      }
      for (const xt of state.pressedKeys) {
        sendInput({ type: "key_up", scancode: encodeSpiceScancode(xt, true) });
      }
      state.pressedKeys.clear();
    };
    const onBlur = () => releaseActiveInputs();
    state.releaseInputs = releaseActiveInputs;

    canvas.addEventListener("mousemove", onMouseMove);
    canvas.addEventListener("mousedown", onMouseDown);
    window.addEventListener("mouseup", onMouseUp);
    canvas.addEventListener("wheel", onWheel, { passive: false });
    canvas.addEventListener("contextmenu", onContextMenu);
    canvas.addEventListener("keydown", onKeyDown);
    canvas.addEventListener("keyup", onKeyUp);
    window.addEventListener("blur", onBlur);
    canvas.addEventListener("blur", onBlur);

    state.cleanupEvents = () => {
      onBlur();
      state.cleanupEvents = null;
      canvas.removeEventListener("mousemove", onMouseMove);
      canvas.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("mouseup", onMouseUp);
      canvas.removeEventListener("wheel", onWheel);
      canvas.removeEventListener("contextmenu", onContextMenu);
      canvas.removeEventListener("keydown", onKeyDown);
      canvas.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", onBlur);
      canvas.removeEventListener("blur", onBlur);
    };
  }

  window.openEcloudRemoteDesktop = openEcloudRemoteDesktop;
  window.closeEcloudRemoteDesktop = closeEcloudRemoteDesktop;
})();
