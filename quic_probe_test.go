package tscaddy

// TestQUICBufferProbe 精确复现 quic-go 的探测逻辑，用于 A/B 验证修复是否生效。
//
// quic-go 的 setReceiveBuffer/setSendBuffer 只做接口断言：
//
//	conn, ok := c.(interface{ SetReadBuffer(int) error })
//	if !ok { return errors.New("connection doesn't allow setting of receive buffer size. Not a *net.UDPConn?") }
//
// 本测试用与生产完全相同的包装链构造 conn，直接跑这段断言，
// 输出 "PROBE_RESULT: ..." 便于外部比对。

import (
	"fmt"
	"net"
	"testing"
)

// quicProbe 逐字复刻 quic-go v0.64.1 sys_conn_buffers.go 的检查顺序
func quicProbe(c net.PacketConn) error {
	if conn, ok := c.(interface{ SetReadBuffer(int) error }); ok {
		return conn.SetReadBuffer(7 * 1024 * 1024)
	}
	return fmt.Errorf("connection doesn't allow setting of receive buffer size. Not a *net.UDPConn?")
}

func quicProbeSend(c net.PacketConn) error {
	if conn, ok := c.(interface{ SetWriteBuffer(int) error }); ok {
		return conn.SetWriteBuffer(7 * 1024 * 1024)
	}
	return fmt.Errorf("connection doesn't allow setting of send buffer size. Not a *net.UDPConn?")
}

func TestQUICBufferProbe(t *testing.T) {
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer raw.Close()

	shared := &tailscaleSharedPacketConn{PacketConn: raw, key: "probe"}
	var prod net.PacketConn = &tailscaleFakeClosePacketConn{
		tailscaleSharedPacketConn: shared,
		node:                      &fakeCloseNode{},
	}

	recvErr := quicProbe(prod)
	sendErr := quicProbeSend(prod)

	t.Logf("PROBE_RESULT recv=%v send=%v", recvErr, sendErr)

	if recvErr != nil {
		t.Errorf("ReceiveBuffer probe failed: %v", recvErr)
	}
	if sendErr != nil {
		t.Errorf("SendBuffer probe failed: %v", sendErr)
	}
}
