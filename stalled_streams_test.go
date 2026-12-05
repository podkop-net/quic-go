package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/utils"
)

// The credit of a relaying connection follows the data as it arrives; what is unread is counted,
// and more of it than the connection's window calls onOverBudget.
func TestRelayCreditFollowsArrival(t *testing.T) {
	rtt := utils.NewRTTStats()
	now := monotime.Now()

	// as quic-go does without relay: 800 of 1000 bytes unread, no new credit for the connection
	plain := newConnectionFlowController(1000, 1000, nil, rtt, utils.DefaultLogger)
	stream := newStreamFlowController(0, plain, 800, 800, 0, rtt, utils.DefaultLogger)
	if err := stream.UpdateHighestReceived(800, false, now); err != nil {
		t.Fatal(err)
	}
	if offset := plain.GetWindowUpdate(now); offset != 0 {
		t.Fatalf("without relay, unread data gave the connection credit: %d", offset)
	}

	cfc := newConnectionFlowController(1000, 1000, nil, rtt, utils.DefaultLogger)
	cfc.relay = true
	var over int
	cfc.onOverBudget = func() { over++ }
	a := newStreamFlowController(0, cfc, 800, 800, 0, rtt, utils.DefaultLogger)
	b := newStreamFlowController(4, cfc, 800, 800, 0, rtt, utils.DefaultLogger)
	if err := a.UpdateHighestReceived(800, false, now); err != nil {
		t.Fatal(err)
	}
	if offset := cfc.GetWindowUpdate(now); offset != 1800 {
		t.Fatalf("the connection's credit after 800 bytes arrived unread: %d, want 1800", offset)
	}
	if cfc.unread != 800 || over != 0 || cfc.overBudget() {
		t.Fatalf("unread %d, over %d after 800 of a window of 1000", cfc.unread, over)
	}
	if err := b.UpdateHighestReceived(300, false, now); err != nil {
		t.Fatal(err)
	}
	if cfc.unread != 1100 || over != 1 || !cfc.overBudget() {
		t.Fatalf("unread %d, over %d after 1100 of a window of 1000", cfc.unread, over)
	}
	if _, connUpdate := a.AddBytesRead(500); connUpdate {
		t.Fatal("a read credited the connection a second time")
	}
	if cfc.unread != 600 || cfc.overBudget() {
		t.Fatalf("unread %d after 500 read", cfc.unread)
	}
	b.Abandon()
	if cfc.unread != 300 {
		t.Fatalf("unread %d after a stream with 300 unread was given up", cfc.unread)
	}
	b.Abandon()
	if cfc.unread != 300 {
		t.Fatalf("unread %d after a second Abandon", cfc.unread)
	}
}

// Over a real connection: streams that read a little and then nothing do not block a new stream;
// once they have not been read for stalledStreamIdle, the ones unread longest are cut until no more
// than the connection's window is unread; a stream read more often than that is never cut. The
// server's side is not relaying.
func TestStalledStreamsCut(t *testing.T) {
	defer func(idle time.Duration) { stalledStreamIdle = idle }(stalledStreamIdle)
	stalledStreamIdle = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ln, err := ListenAddr("127.0.0.1:0", testServerTLS(t), &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	serverConn := make(chan *Conn, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		serverConn <- conn
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				// each stream: one byte from the client, then data without end, as a download
				if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
					return
				}
				chunk := make([]byte, 16<<10)
				for {
					if _, err := stream.Write(chunk); err != nil {
						return
					}
				}
			}()
		}
	}()

	const streamWindow, connWindow = 64 << 10, 160 << 10
	conn, err := DialAddr(ctx, ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}}, &Config{
		InitialStreamReceiveWindow:     streamWindow,
		MaxStreamReceiveWindow:         streamWindow,
		InitialConnectionReceiveWindow: connWindow,
		MaxConnectionReceiveWindow:     connWindow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	if conn.stalled == nil || !conn.connFlowController.relay {
		t.Fatal("the client connection is not relaying")
	}
	open := func() *Stream {
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		return stream
	}

	// four paused downloads, the oldest first: together 4 x 64 KiB, more than the window of 160 KiB
	var paused []*Stream
	for range 4 {
		stream := open()
		if _, err := io.ReadFull(stream, make([]byte, 1024)); err != nil {
			t.Fatal(err)
		}
		paused = append(paused, stream)
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case server := <-serverConn:
		if server.stalled != nil || server.connFlowController.relay {
			t.Fatal("the server's connection is relaying")
		}
	case <-ctx.Done():
		t.Fatal("no server connection")
	}

	// a slow reader: 4 KiB every 100 ms, more often than the idle time
	slow := open()
	var slowRead atomic.Int64
	slowErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 4<<10)
		for {
			n, err := slow.Read(buf)
			slowRead.Add(int64(n))
			if err != nil {
				slowErr <- err
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	// a new download right away, while the paused ones hold their data: 256 KiB, more than the
	// connection's window, which quic-go without relay would not give it
	fresh := open()
	fresh.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(fresh, make([]byte, 256<<10)); err != nil {
		t.Fatalf("a new stream was blocked by the paused ones: %v", err)
	}
	fresh.CancelRead(0)

	time.Sleep(4 * stalledStreamIdle)
	isCut := func(stream *Stream) bool {
		stream.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := stream.Read(make([]byte, 1))
		var streamErr *StreamError
		return errors.As(err, &streamErr) && !streamErr.Remote && streamErr.ErrorCode == 0
	}
	if !isCut(paused[0]) || !isCut(paused[1]) {
		t.Fatal("the paused streams unread longest were not cut")
	}
	if isCut(paused[3]) {
		t.Fatal("the newest paused stream was cut although the rest fit in the window")
	}
	if conn.connFlowController.overBudget() {
		t.Fatalf("still more unread than the window: %d", conn.connFlowController.unread)
	}
	select {
	case err := <-slowErr:
		t.Fatalf("the slow reader was cut: %v", err)
	default:
	}
	if got := slowRead.Load(); got < 16<<10 {
		t.Fatalf("the slow reader read only %d bytes", got)
	}
}

func testServerTLS(t *testing.T) *tls.Config {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"test"}}
}
