package quic

import (
	"sync"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
)

// Streams nobody reads, on a client connection (podkop-engine).
//
// A receiver gives its peer credit for the connection as the application reads (RFC 9000, 4.1).
// A client that relays many streams over one connection (Hysteria2 and TUIC carry every TCP
// connection of a LAN in one QUIC connection to their server) is then blocked for all of them
// once a few streams sit unread: a paused download keeps its data, up to the stream's window, and
// with the windows of the Chrome profile (6 MiB a stream, 15 MiB the connection) the third paused
// download stopped the server for every device, on the servers of apernet, XTLS and SagerNet alike.
//
// A client connection here gives the credit as data arrives instead, so streams that sit unread
// never block the others; each stream stays bounded by its own window. What arrived and is not
// read yet is counted, and while that is more than the connection's window (what the connection
// would hold at most otherwise), the streams unread longest are cut: STOP_SENDING, their data let
// go. Only streams unread for stalledStreamIdle at least: the relay of a slow device reads its
// stream only when the device's socket has room again, about every 1.1-1.3 MB divided by the
// device's rate (half of the router's send buffer towards it). On an OpenWrt VM with the TCP
// settings of a Filogic router (lab/runs/2026-12-05-hy2fc/s6m-512-g1) a device reading at 64 KB/s
// went 20 s without a read, one on a Wi-Fi-like link of 1 Mbit/s 12.6 s, one at 256 KB/s 4 s; 30 s
// keeps devices down to about 45 KB/s. The others are not blocked while a stalled stream waits out
// its time: what it costs is memory, the windows of streams paused less than that ago. A server
// sees an ordinary MAX_DATA and STOP_SENDING (a client sends one on every close).

// stalledStreamIdle: a stream may be cut once its application has not read it for this long.
var stalledStreamIdle = 30 * time.Second

type stalledStreams struct {
	mutex sync.Mutex
	armed bool // a check is running or due
}

// setupStalledStreams makes a client connection relaying (the credit follows the data as it
// arrives) and arms the check of its unread streams.
func (c *Conn) setupStalledStreams() {
	if c.perspective != protocol.PerspectiveClient {
		return
	}
	c.stalled = &stalledStreams{}
	c.connFlowController.relay = true
	c.connFlowController.onOverBudget = c.armStalledCheck
}

// armStalledCheck starts a check unless one is running or due. It is called under the locks of
// the flow controllers: it only starts a timer.
func (c *Conn) armStalledCheck() {
	c.stalled.mutex.Lock()
	defer c.stalled.mutex.Unlock()
	if !c.stalled.armed {
		c.stalled.armed = true
		time.AfterFunc(0, c.checkStalledStreams)
	}
}

// checkStalledStreams cuts the streams unread longest while more is unread than the connection's
// window. When no stream has been unread long enough yet, it stays armed and looks again when the
// first one will have been.
func (c *Conn) checkStalledStreams() {
	for c.ctx.Err() == nil && c.connFlowController.overBudget() {
		victim, wait := c.longestUnreadStream()
		if victim == nil {
			if wait <= 0 {
				// what is unread is not on a stream that can be cut: look again later
				wait = stalledStreamIdle
			}
			time.AfterFunc(wait, c.checkStalledStreams)
			return
		}
		c.logger.Infof("cutting stream %d: not read for %s while the connection holds more unread than its window", victim.StreamID(), wait)
		victim.cut()
	}
	c.stalled.mutex.Lock()
	c.stalled.armed = false
	c.stalled.mutex.Unlock()
}

// longestUnreadStream is the stream with unread data that its application has not read for longest,
// if for stalledStreamIdle at least, and how long that is; else nil and how long until the first
// stream with unread data will have gone that long (0: no stream has unread data).
func (c *Conn) longestUnreadStream() (*ReceiveStream, time.Duration) {
	now := monotime.Now()
	var victim *ReceiveStream
	var longest, wait time.Duration
	for _, stream := range c.streamsMap.bidiStreams() {
		unread, since := stream.receiveStr.unreadSince()
		if unread == 0 {
			continue
		}
		idle := now.Sub(since)
		if idle < stalledStreamIdle {
			if left := stalledStreamIdle - idle; wait == 0 || left < wait {
				wait = left
			}
			continue
		}
		if victim == nil || idle > longest {
			victim, longest = stream.receiveStr, idle
		}
	}
	if victim != nil {
		return victim, longest
	}
	return nil, wait
}

// bidiStreams are the bidirectional streams of the connection, opened by either side: the ones
// that carry a relay's data (stalled_streams.go).
func (m *streamsMap) bidiStreams() []*Stream {
	m.mutex.Lock()
	outgoing, incoming := m.outgoingBidiStreams, m.incomingBidiStreams
	m.mutex.Unlock()
	var streams []*Stream
	if outgoing != nil {
		outgoing.mutex.RLock()
		for _, stream := range outgoing.streams {
			streams = append(streams, stream)
		}
		outgoing.mutex.RUnlock()
	}
	if incoming != nil {
		incoming.mutex.RLock()
		for _, entry := range incoming.streams {
			if entry.stream != nil {
				streams = append(streams, entry.stream)
			}
		}
		incoming.mutex.RUnlock()
	}
	return streams
}
