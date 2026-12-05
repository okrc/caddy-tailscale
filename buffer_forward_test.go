package tscaddy

// TestBufferMethodsForward 验证 SetReadBuffer/SetWriteBuffer 会把请求透传给
// 真正实现了它们的内层 conn，而不是一律吞掉返回 nil。
//
// 这个区分很重要：tsnet 走 gVisor 时内层没有这两个方法，返回值只能是 nil；
// 但如果哪天 tsnet 换成真实 socket（或有人把这个包装套在别的 UDPConn 上），
// 一个"永远返回 nil"的实现会让缓冲区设置静默失效，而且测不出来。

import (
	"net"
	"testing"
)

// recordingPacketConn 记录收到的缓冲区设置请求
type recordingPacketConn struct {
	net.PacketConn
	readReqs  []int
	writeReqs []int
}

func (r *recordingPacketConn) SetReadBuffer(n int) error {
	r.readReqs = append(r.readReqs, n)
	return nil
}

func (r *recordingPacketConn) SetWriteBuffer(n int) error {
	r.writeReqs = append(r.writeReqs, n)
	return nil
}

func TestBufferMethodsForward(t *testing.T) {
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer raw.Close()

	rec := &recordingPacketConn{PacketConn: raw}
	shared := &tailscaleSharedPacketConn{PacketConn: rec, key: "fwd"}
	var prod net.PacketConn = &tailscaleFakeClosePacketConn{
		tailscaleSharedPacketConn: shared,
		node:                      &fakeCloseNode{},
	}

	sizer, ok := prod.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	if !ok {
		t.Fatal("production conn does not implement the buffer methods")
	}

	const want = 7 * 1024 * 1024
	if err := sizer.SetReadBuffer(want); err != nil {
		t.Fatalf("SetReadBuffer: %v", err)
	}
	if err := sizer.SetWriteBuffer(want); err != nil {
		t.Fatalf("SetWriteBuffer: %v", err)
	}

	if len(rec.readReqs) != 1 || rec.readReqs[0] != want {
		t.Errorf("read buffer request did not reach inner conn: %v", rec.readReqs)
	}
	if len(rec.writeReqs) != 1 || rec.writeReqs[0] != want {
		t.Errorf("write buffer request did not reach inner conn: %v", rec.writeReqs)
	}
}

// TestBufferMethodsNoOpWhenUnsupported 覆盖 tsnet 的真实情况：
// 内层是 gVisor 的 conn，没有这两个方法，此时必须返回 nil 而不是错误，
// 否则 quic-go 会打那句 "connection doesn't allow setting..." 告警。
func TestBufferMethodsNoOpWhenUnsupported(t *testing.T) {
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer raw.Close()

	// 用一个只暴露最小方法集的包装来模拟 gVisor 的 conn
	var plain net.PacketConn = &minimalConn{PacketConn: raw}

	shared := &tailscaleSharedPacketConn{PacketConn: plain, key: "noop"}
	var prod net.PacketConn = &tailscaleFakeClosePacketConn{
		tailscaleSharedPacketConn: shared,
		node:                      &fakeCloseNode{},
	}

	sizer, ok := prod.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	if !ok {
		t.Fatal("production conn does not implement the buffer methods")
	}
	if err := sizer.SetReadBuffer(1 << 20); err != nil {
		t.Errorf("unsupported inner conn should yield nil, got %v", err)
	}
	if err := sizer.SetWriteBuffer(1 << 20); err != nil {
		t.Errorf("unsupported inner conn should yield nil, got %v", err)
	}
}

// minimalConn 故意不实现缓冲区方法，模拟 gVisor gonet.UDPConn 的方法集
type minimalConn struct{ net.PacketConn }
