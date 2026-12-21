// Wire format: internal/ecloud.PackRemoteVideoFrame. A render ticket belongs
// to one surface and stream lifetime, even if a numeric ID is reused.
function frame(buffer) {
  if (buffer.byteLength <= 24) throw Error('视频帧不完整')
  const header = new DataView(buffer)
  const [x, y, w, h] = [8, 12, 16, 20].map((at) => header.getInt32(at, true))
  return {
    kind: header.getUint8(0),
    key: !!(header.getUint8(1) & 1),
    id: header.getUint16(2, true),
    rect: [x, y, w, h],
    bytes: new Uint8Array(buffer, 24),
  }
}

// AVC Annex B signals profile, constraints and level in the SPS.
function avcCodec(bytes) {
  for (let i = 3; i + 3 < bytes.length; i++) {
    if ((bytes[i] & 31) === 7 && bytes[i - 1] === 1 && !bytes[i - 2] && !bytes[i - 3]) {
      return 'avc1.' + Array.from(bytes.subarray(i + 1, i + 4), (v) => v.toString(16).padStart(2, '0')).join('')
    }
  }
  throw Error('H.264 首帧缺少解码参数，请重新连接')
}

export function createDisplay(canvas, painted, fail) {
  const ctx = canvas.getContext('2d', { alpha: false })
  if (!ctx) throw Error('浏览器无法创建画布')
  const streams = new Map()
  const pending = new Map()
  let next = 0
  function resize(width, height) {
    if (
      !Number.isInteger(width) ||
      !Number.isInteger(height) ||
      width <= 0 ||
      height <= 0 ||
      width > 8192 ||
      height > 8192 ||
      width * height > 8192 * 4320
    )
      throw Error('桌面分辨率超出支持范围')
    if (canvas.width === width && canvas.height === height) return
    clear()
    canvas.width = width
    canvas.height = height
    painted(false)
  }
  function clear() {
    for (const ticket of pending.values()) ticket.image?.close()
    pending.clear()
  }
  function flush() {
    for (const [id, ticket] of pending) {
      if (!ticket.image) break
      pending.delete(id)
      try {
        ctx.drawImage(ticket.image, ...ticket.rect)
        painted(true)
      } finally {
        ticket.image.close()
      }
    }
  }
  function complete(id, image) {
    const ticket = pending.get(id)
    if (!ticket) {
      image.close()
      return
    }
    ticket.image = image
    try {
      flush()
    } catch {
      fail('浏览器无法绘制桌面画面')
    }
  }
  function destroy(id) {
    const stream = streams.get(id)
    if (!stream) return
    streams.delete(id)
    if (stream.decoder && stream.decoder.state !== 'closed') stream.decoder.close()
    for (const [n, t] of pending) {
      if (t.stream === stream) {
        t.image?.close()
        pending.delete(n)
      }
    }
    flush()
  }
  function create(info) {
    if (!Number.isInteger(info.id) || info.id < 0 || info.id > 65535) throw Error('视频流编号无效')
    destroy(info.id)
    if (!['mjpeg', 'h264', 'h265'].includes(info.codec)) throw Error('浏览器不支持此桌面编码')
    if (streams.size >= 48) throw Error('桌面视频流数量超出限制')
    if (!canvas.width) resize(info.x + info.w, info.y + info.h)
    streams.set(info.id, { id: info.id, codec: info.codec })
  }
  function decoderFor(stream, bytes) {
    if (!window.VideoDecoder) throw Error('需要支持 WebCodecs 的浏览器，请通过 HTTPS 或本机地址连接')
    const codec = stream.codec === 'h264' ? avcCodec(bytes) : 'hev1.1.6.L120.90'
    const decoder = new VideoDecoder({
      output: (image) => complete(image.timestamp, image),
      error: () => {
        if (streams.get(stream.id) === stream && stream.decoder === decoder)
          fail('无法解码 ' + stream.codec.toUpperCase() + '，请检查浏览器的编解码支持')
      },
    })
    stream.decoder = decoder
    decoder.configure({ codec, optimizeForLatency: true })
    return decoder
  }
  function receive(buffer) {
    const { kind, key, id, rect, bytes } = frame(buffer)
    const stream = kind === 4 ? null : streams.get(id)
    if (kind !== 4 && (!stream || stream.codec !== ['', 'mjpeg', 'h264', 'h265'][kind]))
      throw Error('视频流与网关描述不匹配')
    if (!canvas.width || rect[2] <= 0 || rect[3] <= 0) throw Error('缺少有效的桌面尺寸')
    if (kind !== 4 && !stream.decoder && !key) return
    if (pending.size >= 48) throw Error('浏览器解码积压，请重新连接')
    const serial = ++next
    pending.set(serial, { stream, rect })
    if (kind === 1 || kind === 4) {
      createImageBitmap(new Blob([bytes], { type: 'image/jpeg' })).then(
        (image) => complete(serial, image),
        () => {
          if (pending.has(serial)) fail('桌面图片解码失败')
        },
      )
      return
    }
    const decoder = stream.decoder || decoderFor(stream, bytes)
    decoder.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp: serial, data: bytes }))
  }
  function close() {
    clear()
    for (const id of streams.keys()) destroy(id)
    canvas.width = canvas.height = 0
  }
  return { resize, create, destroy, receive, close }
}
