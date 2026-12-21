package web

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ctyun-dashboard/internal/auth"
	"ctyun-dashboard/internal/ecloud"
)

// HTTP shutdown does not close hijacked connections. Keep their cancellation
// tied to the dashboard login and the account that authorized the connection.
type remoteConnection struct {
	token, userID, accountID string
	cancel                   context.CancelFunc
}

func (s *Server) cancelRemotes(match func(*remoteConnection) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for remote := range s.remotes {
		if match(remote) {
			remote.cancel()
		}
	}
}

const remoteProtocol = "ctyun.desktop.v1"

// The bundled browser sends its credential in a second protocol offer.
// Never select or echo that offer. Existing clients without a protocol
// still use the original HTTP session contract on this route.
func (s *Server) remoteSession(r *http.Request) (*auth.Session, string) {
	offers := r.Header.Values("Sec-WebSocket-Protocol")
	if len(offers) == 0 {
		return s.sessionFromReq(r, true)
	}
	parts := strings.Split(strings.Join(offers, ","), ",")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) != remoteProtocol || r.URL.Query().Has("token") || r.Header.Get("Authorization") != "" {
		return nil, ""
	}
	tok, ok := strings.CutPrefix(strings.TrimSpace(parts[1]), "session.")
	if !ok || tok == "" {
		return nil, ""
	}
	return s.Auth.VerifySession(tok), tok
}

func (s *Server) handleEcloudRemoteWS(w http.ResponseWriter, r *http.Request, accID string) {
	sess, token := s.remoteSession(r)
	if sess == nil {
		writeJSON(w, 401, map[string]any{"error": "未授权"})
		return
	}
	instanceID := strings.TrimSpace(r.URL.Query().Get("instanceId"))
	if instanceID == "" {
		writeJSON(w, 400, map[string]any{"error": "缺少 instanceId 参数"})
		return
	}
	s.Cfg.Lock()
	acc := s.accountForUpdateLocked(accID, sess)
	if acc == nil {
		s.Cfg.Unlock()
		writeJSON(w, 404, map[string]any{"error": "账号不存在或无权限"})
		return
	}
	if platformOf(acc) != "ecloud" {
		s.Cfg.Unlock()
		writeJSON(w, 400, map[string]any{"error": "仅移动公众云电脑支持 SPICE 远程桌面网关"})
		return
	}
	accName := strOf(acc["name"])
	cli := s.ecloudClientLocked(acc)
	ctx, cancel := context.WithDeadline(r.Context(), time.UnixMilli(sess.ExpiresAt))
	remote := &remoteConnection{token: token, userID: sess.UserID, accountID: accID, cancel: cancel}
	s.mu.Lock()
	if s.remotes == nil {
		s.mu.Unlock()
		s.Cfg.Unlock()
		cancel()
		http.Error(w, "服务正在停止", http.StatusServiceUnavailable)
		return
	}
	s.remotes[remote] = struct{}{}
	s.mu.Unlock()
	s.Cfg.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.remotes, remote)
		s.mu.Unlock()
	}()
	// Close the race with logout or user deletion while waiting for the account lock.
	if s.Auth.VerifySession(token) == nil || ctx.Err() != nil {
		writeJSON(w, 401, map[string]any{"error": "会话已过期"})
		return
	}
	ws, err := upgradeWebSocket(w, r, len(r.Header.Values("Sec-WebSocket-Protocol")) > 0)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer ws.Close()
	context.AfterFunc(ctx, func() { _ = ws.Close() })
	var active atomic.Pointer[ecloud.SpiceSession]
	go func() {
		defer cancel()
		for {
			op, payload, err := ws.ReadMessage(60 * time.Second)
			if err != nil || ctx.Err() != nil {
				return
			}
			if session := active.Load(); session != nil && session.InputsAvailable() && op == srvWSOpText {
				_ = forwardRemoteInput(session, payload)
			}
		}
	}()

	log := func(level, message string) {
		s.AppendLog("EcloudRemote", fmt.Sprintf("[%s] %s", accName, message), level, accName, "ecloud")
	}
	fail := func(message string) {
		if ctx.Err() != nil {
			return
		}
		log("error", message)
		_ = ws.WriteJSON(map[string]string{"type": "status", "stage": "error", "message": message})
		_ = ws.CloseWithReason(1011, message)
	}
	if ws.WriteJSON(map[string]string{"type": "status", "stage": "minting", "message": "正在确认云电脑并申请连接票据…"}) != nil {
		return
	}
	target, err := cli.MintRemoteDesktopParams(instanceID)
	if err != nil {
		fail(fmt.Sprintf("[stage=mint] 获取连接票据失败: %v", err))
		return
	}
	if ctx.Err() != nil {
		return
	}
	label := firstNonEmptyStr(target.MachineName, instanceID)
	log("info", fmt.Sprintf("[stage=mint] 云电脑 [%s] 票据就绪 → CAG=%s:%d (source=%s)", label, target.CAGHost, target.CAGPort, target.GatewaySource))
	if ws.WriteJSON(map[string]string{"type": "status", "stage": "connecting", "message": fmt.Sprintf("正在连接移动云网关 %s:%d…", target.CAGHost, target.CAGPort)}) != nil {
		return
	}
	dialCtx, dialCancel := context.WithTimeout(ctx, 20*time.Second)
	mux, ep, err := ecloud.DialCMSSZTETunnel(dialCtx, target.CAGHost, target.CAGPort, target.PlainText, func(msg string) {
		log("info", msg)
	})
	dialCancel()
	if err != nil {
		fail(fmt.Sprintf("移动云网关连接失败: %v", err))
		return
	}
	defer mux.Close()
	context.AfterFunc(ctx, func() { _ = mux.Close() })

	queue := newRemoteQueue()
	send := func(msg map[string]any) {
		data, err := json.Marshal(msg)
		if err != nil || !queue.add(srvWSOpText, data) {
			cancel()
		}
	}
	events := ecloud.RemoteEvents{
		OnStatus: func(stage, message string) {
			send(map[string]any{"type": "status", "stage": stage, "message": message})
		},
		OnSurface: func(width, height uint32) { send(map[string]any{"type": "surface", "width": width, "height": height}) },
		OnStreamCreate: func(id uint32, codec string, width, height uint32, x, y, w, h int32) {
			send(map[string]any{"type": "stream_create", "id": id, "codec": codec, "width": width, "height": height, "x": x, "y": y, "w": w, "h": h})
		},
		OnStreamDestroy: func(id uint32) { send(map[string]any{"type": "stream_destroy", "id": id}) },
		OnMouseMode:     func(mode uint16) { send(map[string]any{"type": "mouse_mode", "mode": mode}) },
		OnVideoFrame: func(packet []byte) {
			if !queue.add(srvWSOpBinary, packet) {
				cancel()
			}
		},
		OnLog: func(message string) { log("info", message) },
	}
	ecloud.ApplyTargetCredentials(ep, target)
	spice, err := ecloud.StartSpiceSession(mux, ep, events)
	if err != nil {
		fail(fmt.Sprintf("远程桌面通道建立失败: %v", err))
		return
	}
	defer spice.Close()
	if ctx.Err() != nil {
		return
	}
	active.Store(spice)
	log("success", fmt.Sprintf("已连接云电脑 [%s] 远程桌面", label))
	defer log("info", fmt.Sprintf("已断开云电脑 [%s] 远程桌面", label))
	queue.writeTo(ctx, ws, spice.Done())
}

// Keep control events in sequence with the video they describe. Discarding a
// delta frame makes its successors undecodable until the stream's next keyframe.
const maxRemotePackets = 48
const maxRemoteBytes = 32 << 20

type remotePacket struct {
	op   byte
	data []byte
}

type remoteQueue struct {
	mu      sync.Mutex
	ready   chan struct{}
	pending []remotePacket
	bytes   int
	needKey map[uint16]bool
}

func newRemoteQueue() *remoteQueue {
	return &remoteQueue{ready: make(chan struct{}, 1), needKey: make(map[uint16]bool)}
}

func (q *remoteQueue) add(op byte, data []byte) bool {
	if len(data) > maxRemoteBytes {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	var stream uint16
	if op == srvWSOpBinary {
		if len(data) < 24 {
			return false
		}
		stream = binary.LittleEndian.Uint16(data[2:4])
		if data[1]&1 == 0 && (q.needKey[stream] || len(q.pending) >= maxRemotePackets || q.bytes+len(data) > maxRemoteBytes) {
			q.needKey[stream] = true
			return true
		}
	}
	for len(q.pending) >= maxRemotePackets || q.bytes+len(data) > maxRemoteBytes {
		// Evict a delta before any keyframe. Never discard a surface or stream event.
		victim := -1
		for i, p := range q.pending {
			if p.op != srvWSOpBinary {
				continue
			}
			if victim < 0 {
				victim = i
			}
			if p.data[1]&1 == 0 {
				victim = i
				break
			}
		}
		if victim < 0 {
			return false
		}
		id := binary.LittleEndian.Uint16(q.pending[victim].data[2:4])
		q.needKey[id] = true
		kept := q.pending[:victim]
		for i, p := range q.pending[victim:] {
			if p.op == srvWSOpBinary && binary.LittleEndian.Uint16(p.data[2:4]) == id && q.needKey[id] {
				if i == 0 || p.data[1]&1 == 0 {
					q.bytes -= len(p.data)
					continue
				}
				delete(q.needKey, id)
			}
			kept = append(kept, p)
		}
		clear(q.pending[len(kept):])
		q.pending = kept
	}
	if op == srvWSOpBinary && data[1]&1 != 0 {
		delete(q.needKey, stream)
	}
	q.pending = append(q.pending, remotePacket{op, data})
	q.bytes += len(data)
	select {
	case q.ready <- struct{}{}:
	default:
	}
	return true
}

func (q *remoteQueue) pop() remotePacket {
	q.mu.Lock()
	defer q.mu.Unlock()
	// A producer may have replaced the queued frame between receive and lock.
	select {
	case <-q.ready:
	default:
	}
	p := q.pending[0]
	q.bytes -= len(p.data)
	q.pending[0] = remotePacket{}
	q.pending = q.pending[1:]
	if len(q.pending) > 0 {
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
	return p
}

func (q *remoteQueue) writeTo(ctx context.Context, ws *ServerWSConn, done <-chan struct{}) {
	stats := time.NewTicker(2 * time.Second)
	defer stats.Stop()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	var total, frames, bytes uint64
	codec := "waiting"
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			_ = ws.CloseWithReason(1000, "远程桌面连接已结束")
			return
		case <-q.ready:
			packet := q.pop()
			if ws.WriteFrame(packet.op, packet.data) != nil {
				return
			}
			if packet.op == srvWSOpBinary {
				total++
				frames++
				bytes += uint64(len(packet.data))
				switch packet.data[0] {
				case ecloud.RemoteFrameMJPEG:
					codec = "mjpeg"
				case ecloud.RemoteFrameJPEGRect:
					codec = "jpeg"
				case ecloud.RemoteFrameH264:
					codec = "h264"
				case ecloud.RemoteFrameH265:
					codec = "h265"
				}
			}
		case <-stats.C:
			if ws.WriteJSON(map[string]any{"type": "stats", "frames": total, "fps": float64(frames) / 2, "kbps": float64(bytes*8) / 2000, "codec": codec}) != nil {
				return
			}
			frames = 0
			bytes = 0
		case <-ping.C:
			if ws.WriteFrame(srvWSOpPing, []byte("ka")) != nil {
				return
			}
		}
	}
}

func forwardRemoteInput(spice *ecloud.SpiceSession, payload []byte) error {
	var event struct {
		Type          string
		X, Y          uint32
		DX, DY        int32
		Button        uint8
		Buttons, Mods uint16
		DeltaY        int
		Scancode      uint32
	}
	if json.Unmarshal(payload, &event) != nil {
		return nil
	}
	switch event.Type {
	case "mouse_move":
		return spice.SendMousePosition(event.X, event.Y, event.Buttons, 0)
	case "mouse_motion":
		return spice.SendMouseMotion(event.DX, event.DY, event.Buttons)
	case "mouse_down", "mouse_up":
		if event.Button < 1 || event.Button > 5 {
			return nil
		}
		if event.Type == "mouse_down" {
			return spice.SendMousePress(event.Button, event.Buttons)
		}
		return spice.SendMouseRelease(event.Button, event.Buttons)
	case "wheel":
		if event.DeltaY == 0 {
			return nil
		}
		button := uint8(5)
		if event.DeltaY < 0 {
			button = 4
		}
		if err := spice.SendMousePress(button, event.Buttons); err != nil {
			return err
		}
		return spice.SendMouseRelease(button, event.Buttons)
	case "key_down", "key_up":
		if event.Scancode == 0 {
			return nil
		}
		if event.Type == "key_down" {
			return spice.SendKeyDown(event.Scancode)
		}
		return spice.SendKeyUp(event.Scancode)
	case "key_modifiers":
		return spice.SendKeyModifiers(event.Mods)
	case "ctrl_alt_del":
		for _, code := range []uint32{0x1d, 0x38, 0x53e0} {
			if err := spice.SendKeyDown(code); err != nil {
				return err
			}
		}
		for _, code := range []uint32{0xd3e0, 0xb8, 0x9d} {
			if err := spice.SendKeyUp(code); err != nil {
				return err
			}
		}
	}
	return nil
}
