package tscaddy

// TestQUICBufferInterface verifies that the packet connections handed to
// quic-go expose SetReadBuffer/SetWriteBuffer. quic-go probes for exactly
// this interface before sizing UDP buffers:
//
//	conn, ok := c.(interface{ SetReadBuffer(int) error })
//	if !ok { return errors.New("connection doesn't allow setting of receive buffer size...") }
//
// On a Tailscale listener the underlying transport is tsnet, which runs on
// gVisor; there is no kernel socket to size, so the only correct answer is a
// no-op success. If these assertions ever fail again, every HTTP/3 listener
// bound to a Tailscale address will log that warning on startup.

import (
	"net"
	"testing"
)

type bufferSizer interface {
	SetReadBuffer(int) error
	SetWriteBuffer(int) error
}

func TestPacketConnExposesBufferMethods(t *testing.T) {
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer raw.Close()

	// Mirror the real construction path in module.go's listener provider.
	shared := &tailscaleSharedPacketConn{PacketConn: raw, key: "test"}
	fakeClose := &tailscaleFakeClosePacketConn{
		tailscaleSharedPacketConn: shared,
		node:                      &fakeCloseNode{},
	}

	var pc net.PacketConn = fakeClose

	bs, ok := pc.(bufferSizer)
	if !ok {
		t.Fatalf("tailscaleFakeClosePacketConn does not implement SetReadBuffer/SetWriteBuffer; "+
			"quic-go would log %q", "connection doesn't allow setting of receive buffer size")
	}
	if err := bs.SetReadBuffer(7 * 1024 * 1024); err != nil {
		t.Fatalf("SetReadBuffer returned error: %v", err)
	}
	if err := bs.SetWriteBuffer(7 * 1024 * 1024); err != nil {
		t.Fatalf("SetWriteBuffer returned error: %v", err)
	}

	// The inner conn must answer too: the provider returns the fakeCloseConn,
	// but Unwrap exposes the shared conn and quic-go may re-probe it.
	var inner net.PacketConn = shared
	if _, ok := inner.(bufferSizer); !ok {
		t.Fatalf("tailscaleSharedPacketConn does not implement the buffer methods")
	}
}
