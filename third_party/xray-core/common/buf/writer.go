package buf

import (
	"io"
	"net"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/stats"
)

// BufferToBytesWriter is a Writer that writes alloc.Buffer into underlying writer.
type BufferToBytesWriter struct {
	io.Writer

	counter stats.Counter
	cache   [][]byte
}

// WriteMultiBuffer implements Writer. This method takes ownership of the given buffer.
func (w *BufferToBytesWriter) WriteMultiBuffer(mb MultiBuffer) error {
	_, err := w.WriteMultiBufferCounted(mb)
	return err
}

var errInvalidWriteCount = newError("写入字节计数无效")

// writeAllCounted preserves stream order even for a writer returning a short
// write without an error. Datagram writers must not use this retrying helper.
func writeAllCounted(writer io.Writer, payload []byte) (int64, error) {
	var accepted int64
	for len(payload) > 0 {
		n, err := writer.Write(payload)
		if n < 0 || n > len(payload) {
			return accepted, errInvalidWriteCount
		}
		accepted += int64(n)
		if err != nil {
			return accepted, err
		}
		if n == 0 {
			return accepted, io.ErrShortWrite
		}
		payload = payload[n:]
	}
	return accepted, nil
}

// WriteMultiBufferCounted implements CountedWriter.
func (w *BufferToBytesWriter) WriteMultiBufferCounted(mb MultiBuffer) (accepted int64, err error) {
	defer ReleaseMulti(mb)
	defer func() {
		if w.counter != nil {
			w.counter.Add(accepted)
		}
	}()

	size := int64(mb.Len())
	if size == 0 {
		return 0, nil
	}

	if len(mb) == 1 {
		return writeAllCounted(w.Writer, mb[0].Bytes())
	}

	// Keep the standard library's vectored socket path. Arbitrary wrappers must
	// go through their own Write; net.Buffers' generic fallback assumes that
	// every short write includes an error and can otherwise reorder stream data.
	switch w.Writer.(type) {
	case *net.TCPConn, *net.UnixConn:
	default:
		for _, b := range mb {
			n, writeErr := writeAllCounted(w.Writer, b.Bytes())
			accepted += n
			if writeErr != nil {
				return accepted, writeErr
			}
		}
		return accepted, nil
	}

	if cap(w.cache) < len(mb) {
		w.cache = make([][]byte, 0, len(mb))
	}

	bs := w.cache
	for _, b := range mb {
		bs = append(bs, b.Bytes())
	}

	defer func() {
		for idx := range bs {
			bs[idx] = nil
		}
	}()

	nb := net.Buffers(bs)
	n, writeErr := nb.WriteTo(w.Writer)
	if n < 0 || n > size {
		return 0, errInvalidWriteCount
	}
	if writeErr == nil && n != size {
		writeErr = io.ErrShortWrite
	}
	return n, writeErr
}

// ReadFrom implements io.ReaderFrom.
func (w *BufferToBytesWriter) ReadFrom(reader io.Reader) (int64, error) {
	var sc SizeCounter
	err := Copy(NewReader(reader), w, CountSize(&sc))
	return sc.Size, err
}

// BufferedWriter is a Writer with internal buffer.
type BufferedWriter struct {
	sync.Mutex
	writer   Writer
	buffer   *Buffer
	buffered bool
}

// NewBufferedWriter creates a new BufferedWriter.
func NewBufferedWriter(writer Writer) *BufferedWriter {
	return &BufferedWriter{
		writer:   writer,
		buffer:   New(),
		buffered: true,
	}
}

// WriteByte implements io.ByteWriter.
func (w *BufferedWriter) WriteByte(c byte) error {
	return common.Error2(w.Write([]byte{c}))
}

// Write implements io.Writer.
func (w *BufferedWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}

	w.Lock()
	defer w.Unlock()

	if !w.buffered {
		if writer, ok := w.writer.(io.Writer); ok {
			return writer.Write(b)
		}
	}

	totalBytes := 0
	for len(b) > 0 {
		if w.buffer == nil {
			w.buffer = New()
		}

		nBytes, err := w.buffer.Write(b)
		totalBytes += nBytes
		if err != nil {
			return totalBytes, err
		}
		if !w.buffered || w.buffer.IsFull() {
			if err := w.flushInternal(); err != nil {
				return totalBytes, err
			}
		}
		b = b[nBytes:]
	}

	return totalBytes, nil
}

// WriteMultiBuffer implements Writer. It takes ownership of the given MultiBuffer.
func (w *BufferedWriter) WriteMultiBuffer(b MultiBuffer) error {
	if b.IsEmpty() {
		return nil
	}

	w.Lock()
	defer w.Unlock()

	if !w.buffered {
		return w.writer.WriteMultiBuffer(b)
	}

	reader := MultiBufferContainer{
		MultiBuffer: b,
	}
	defer reader.Close()

	for !reader.MultiBuffer.IsEmpty() {
		if w.buffer == nil {
			w.buffer = New()
		}
		common.Must2(w.buffer.ReadFrom(&reader))
		if w.buffer.IsFull() {
			if err := w.flushInternal(); err != nil {
				return err
			}
		}
	}

	return nil
}

// Flush flushes buffered content into underlying writer.
func (w *BufferedWriter) Flush() error {
	w.Lock()
	defer w.Unlock()

	return w.flushInternal()
}

func (w *BufferedWriter) flushInternal() error {
	if w.buffer.IsEmpty() {
		return nil
	}

	b := w.buffer
	w.buffer = nil

	if writer, ok := w.writer.(io.Writer); ok {
		err := WriteAllBytes(writer, b.Bytes(), nil)
		b.Release()
		return err
	}

	return w.writer.WriteMultiBuffer(MultiBuffer{b})
}

// SetBuffered sets whether the internal buffer is used. If set to false, Flush() will be called to clear the buffer.
func (w *BufferedWriter) SetBuffered(f bool) error {
	w.Lock()
	defer w.Unlock()

	w.buffered = f
	if !f {
		return w.flushInternal()
	}
	return nil
}

// ReadFrom implements io.ReaderFrom.
func (w *BufferedWriter) ReadFrom(reader io.Reader) (int64, error) {
	if err := w.SetBuffered(false); err != nil {
		return 0, err
	}

	var sc SizeCounter
	err := Copy(NewReader(reader), w, CountSize(&sc))
	return sc.Size, err
}

// Close implements io.Closable.
func (w *BufferedWriter) Close() error {
	if err := w.Flush(); err != nil {
		return err
	}
	return common.Close(w.writer)
}

// SequentialWriter is a Writer that writes MultiBuffer sequentially into the underlying io.Writer.
type SequentialWriter struct {
	io.Writer
}

// WriteMultiBuffer implements Writer.
func (w *SequentialWriter) WriteMultiBuffer(mb MultiBuffer) error {
	_, err := w.WriteMultiBufferCounted(mb)
	return err
}

// WriteMultiBufferCounted preserves one Write per buffer, including datagrams.
// A partial write is charged exactly once and its tail is never sent separately.
func (w *SequentialWriter) WriteMultiBufferCounted(mb MultiBuffer) (int64, error) {
	defer ReleaseMulti(mb)
	var accepted int64
	for _, b := range mb {
		payload := b.Bytes()
		n, err := w.Writer.Write(payload)
		if n < 0 || n > len(payload) {
			return accepted, errInvalidWriteCount
		}
		accepted += int64(n)
		if err != nil {
			return accepted, err
		}
		if n != len(payload) {
			return accepted, io.ErrShortWrite
		}
	}
	return accepted, nil
}

type noOpWriter byte

func (w noOpWriter) WriteMultiBuffer(b MultiBuffer) error {
	_, err := w.WriteMultiBufferCounted(b)
	return err
}

func (noOpWriter) WriteMultiBufferCounted(b MultiBuffer) (int64, error) {
	n := int64(b.Len())
	ReleaseMulti(b)
	return n, nil
}

func (noOpWriter) Write(b []byte) (int, error) {
	return len(b), nil
}

func (noOpWriter) ReadFrom(reader io.Reader) (int64, error) {
	b := New()
	defer b.Release()

	totalBytes := int64(0)
	for {
		b.Clear()
		_, err := b.ReadFrom(reader)
		totalBytes += int64(b.Len())
		if err != nil {
			if errors.Cause(err) == io.EOF {
				return totalBytes, nil
			}
			return totalBytes, err
		}
	}
}

var (
	// Discard is a Writer that swallows all contents written in.
	Discard Writer = noOpWriter(0)

	// DiscardBytes is an io.Writer that swallows all contents written in.
	DiscardBytes io.Writer = noOpWriter(0)
)
