package mydispatcher

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/stats"
)

type userConnectionLifecycle struct {
	remaining atomic.Int32
	flow      *userIO
}

func newUserConnectionLifecycle(flow *userIO, owners int32) *userConnectionLifecycle {
	lifecycle := &userConnectionLifecycle{flow: flow}
	lifecycle.remaining.Store(owners)
	return lifecycle
}

func (l *userConnectionLifecycle) release() {
	if l == nil || l.flow == nil {
		return
	}
	if l.remaining.Add(-1) == 0 {
		l.flow.Release()
	}
}

type lifecycleWriter struct {
	Writer    buf.Writer
	lifecycle *userConnectionLifecycle
	once      sync.Once
}

func (w *lifecycleWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *lifecycleWriter) Close() error {
	err := common.Close(w.Writer)
	w.once.Do(w.lifecycle.release)
	return err
}

func (w *lifecycleWriter) Interrupt() {
	common.Interrupt(w.Writer)
	w.once.Do(w.lifecycle.release)
}

type SizeStatWriter struct {
	Counter stats.Counter
	Writer  buf.Writer
	runtime *userFlowRuntime
}

type SizeStatReader struct {
	Counter stats.Counter
	Reader  buf.Reader
	runtime *userFlowRuntime
}

func (r *SizeStatReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.runtime != nil {
		if !r.runtime.tryRetain() {
			return nil, io.ErrClosedPipe
		}
		defer r.runtime.release()
	}
	mb, err := r.Reader.ReadMultiBuffer()
	if !mb.IsEmpty() {
		r.Counter.Add(int64(mb.Len()))
	}
	return mb, err
}

func (r *SizeStatReader) Interrupt() {
	common.Interrupt(r.Reader)
}

func (w *SizeStatWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	_, err := w.WriteMultiBufferCounted(mb)
	return err
}

var errUncountedWriter = errors.New("写入器不支持精确字节计数")

// WriteMultiBufferCounted charges only what the next layer accepted, even
// when it returns an error. Pipe admission does not imply remote delivery.
func (w *SizeStatWriter) WriteMultiBufferCounted(mb buf.MultiBuffer) (int64, error) {
	writer, ok := w.Writer.(buf.CountedWriter)
	if !ok {
		buf.ReleaseMulti(mb)
		return 0, errUncountedWriter
	}
	if w.runtime != nil {
		if !w.runtime.tryRetain() {
			buf.ReleaseMulti(mb)
			return 0, io.ErrClosedPipe
		}
		// Close must still be able to unblock the I/O. Keep only the accounting
		// reference alive, without waiting or holding a lock over the write.
		defer w.runtime.release()
	}
	n, err := writer.WriteMultiBufferCounted(mb)
	if n > 0 {
		w.Counter.Add(n)
	}
	return n, err
}

func (w *SizeStatWriter) Close() error {
	return common.Close(w.Writer)
}

func (w *SizeStatWriter) Interrupt() {
	common.Interrupt(w.Writer)
}
