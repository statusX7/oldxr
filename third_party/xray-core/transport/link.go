package transport

import (
	"net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/stats"
)

// Link is a utility for connecting between an inbound and an outbound proxy handler.
type Link struct {
	Reader buf.Reader
	Writer buf.Writer
}

// DirectLink owns a directly dialed outbound connection. It is optional and
// used only when a dispatcher and an outbound handler both support bypassing
// the generic in-memory transport pipes.
type DirectLink struct {
	Reader        buf.Reader
	Writer        buf.Writer
	Connection    *net.TCPConn
	ReadCounters  []stats.Counter
	WriteCounters []stats.Counter
	closeFunc     func() error
	stateMu       sync.Mutex
	flow          DirectFlow
	closeOnce     sync.Once
	closeErr      error
	ownership     directLinkOwnership // guarded by stateMu; nil flow is not a state
}

type directLinkOwnership uint8

const (
	directLinkOwned directLinkOwnership = iota
	directLinkTransferred
	directLinkClosing
)

// DirectFlow binds per-user rate and traffic state before a socket is handed
// to the owner reactor. Acquire reserves bytes without blocking an event loop.
type DirectFlow interface {
	OwnerEligible() bool
	Acquire(bytes int) (time.Duration, bool)
	AddUplink(bytes int64)
	AddDownlink(bytes int64)
	Release()
}

// ShutdownFlow optionally connects a socket owner to its dispatcher's lifetime.
// Callbacks must be concurrency-safe and non-blocking cancellation requests.
type ShutdownFlow interface {
	OnShutdown(func() error)
}

// NewDirectLink creates a direct link with explicit connection ownership.
func NewDirectLink(reader buf.Reader, writer buf.Writer, closeFunc func() error) *DirectLink {
	return &DirectLink{
		Reader:    reader,
		Writer:    writer,
		closeFunc: closeFunc,
	}
}

// SetConnection exposes an unwrapped TCP connection and its wire counters to
// a supported socket-owner path. Generic callers continue to use Reader and
// Writer and are unaffected.
func (l *DirectLink) SetConnection(conn *net.TCPConn, readCounters, writeCounters []stats.Counter) {
	l.Connection = conn
	l.ReadCounters = readCounters
	l.WriteCounters = writeCounters
}

// SetFlow transfers one connection-lifetime flow reference to the link. The
// reference is released by Close unless TakeFlow transfers it to a socket
// owner first.
func (l *DirectLink) SetFlow(flow DirectFlow) {
	if l == nil {
		if flow != nil {
			flow.Release()
		}
		return
	}
	l.stateMu.Lock()
	if l.ownership != directLinkOwned {
		l.stateMu.Unlock()
		if flow != nil {
			flow.Release()
		}
		return
	}
	previous := l.flow
	l.flow = flow
	l.stateMu.Unlock()
	if previous != nil {
		previous.Release()
	}
}

// Flow returns the current flow without transferring ownership.
func (l *DirectLink) Flow() DirectFlow {
	if l == nil {
		return nil
	}
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.flow
}

// TakeFlow transfers the connection-lifetime reference from the link to its
// caller. A subsequent Close still releases the socket but not the flow.
func (l *DirectLink) TakeFlow() DirectFlow {
	if l == nil {
		return nil
	}
	l.stateMu.Lock()
	if l.ownership != directLinkOwned {
		l.stateMu.Unlock()
		return nil
	}
	flow := l.flow
	l.flow = nil
	l.ownership = directLinkTransferred
	l.stateMu.Unlock()
	return flow
}

// CloseIfFlowOwned arbitrates shutdown against TakeFlow under the same lock.
// Once a protocol has taken the flow, its enrollment owns the original socket
// until the owner endpoints are ready. Closing it in that interval would race
// fd duplication. The flow's late owner close hooks handle that case instead.
func (l *DirectLink) CloseIfFlowOwned() error {
	if l == nil {
		return nil
	}
	l.stateMu.Lock()
	state := l.ownership
	if state == directLinkOwned {
		l.ownership = directLinkClosing
	}
	l.stateMu.Unlock()
	if state == directLinkTransferred {
		return nil
	}
	// Close's Once waits for a concurrent close and publishes its exact result.
	return l.Close()
}

// Close releases the directly owned outbound connection.
func (l *DirectLink) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		l.stateMu.Lock()
		flow := l.flow
		l.flow = nil
		l.ownership = directLinkClosing
		l.stateMu.Unlock()
		// Cancel an optional quota wait without calling a generic writer Close
		// (which may flush). Only closeFunc owns this link's socket lifetime.
		if waiter, ok := l.Writer.(interface{ CancelWriteWait() }); ok {
			waiter.CancelWriteWait()
		}
		if l.closeFunc != nil {
			l.closeErr = l.closeFunc()
		}
		if flow != nil {
			flow.Release()
		}
	})
	return l.closeErr
}
