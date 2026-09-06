package pipe

import (
	"errors"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

func TestPipeCountedAdmission(t *testing.T) {
	reader, writer := New()
	defer reader.Interrupt()
	defer writer.Close()
	for _, payload := range []string{"abcd", "efgh"} {
		n, err := writer.WriteMultiBufferCounted(buf.MergeBytes(nil, []byte(payload)))
		if n != 4 || err != nil {
			t.Fatalf("admission=%d error=%v", n, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	mb, err := reader.ReadMultiBuffer()
	defer buf.ReleaseMulti(mb)
	got := make([]byte, mb.Len())
	mb.Copy(got)
	if string(got) != "abcdefgh" || err != nil {
		t.Fatalf("graceful tail=%q error=%v", got, err)
	}
	n, err := writer.WriteMultiBufferCounted(buf.MergeBytes(nil, []byte("closed")))
	if n != 0 || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed admission=%d error=%v", n, err)
	}
}

func TestPipeCountedDiscardOverflow(t *testing.T) {
	reader, writer := New(WithSizeLimit(0), DiscardOverflow())
	defer reader.Interrupt()
	defer writer.Close()
	if n, err := writer.WriteMultiBufferCounted(buf.MergeBytes(nil, []byte("first"))); n != 5 || err != nil {
		t.Fatalf("first=%d error=%v", n, err)
	}
	mb := buf.MergeBytes(nil, []byte("dropped"))
	held := mb[0]
	n, err := writer.WriteMultiBufferCounted(mb)
	if n != 0 || err != nil || !held.IsEmpty() {
		t.Fatalf("overflow=%d error=%v retained=%d", n, err, held.Len())
	}
	queued, err := reader.ReadMultiBuffer()
	defer buf.ReleaseMulti(queued)
	if err != nil || queued.Len() != 5 {
		t.Fatalf("queued=%d error=%v", queued.Len(), err)
	}
}

func TestPipeCountedPostTransmissionLength(t *testing.T) {
	reader, writer := New(OnTransmission(func(mb buf.MultiBuffer) buf.MultiBuffer {
		mb[0].Resize(0, 3)
		return mb
	}))
	defer reader.Interrupt()
	defer writer.Close()
	n, err := writer.WriteMultiBufferCounted(buf.MergeBytes(nil, []byte("abcdefgh")))
	if n != 3 || err != nil {
		t.Fatalf("admission=%d error=%v", n, err)
	}
	queued, err := reader.ReadMultiBuffer()
	defer buf.ReleaseMulti(queued)
	if err != nil || queued.Len() != 3 {
		t.Fatalf("queued=%d error=%v", queued.Len(), err)
	}
}
