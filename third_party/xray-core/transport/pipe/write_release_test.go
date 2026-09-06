package pipe

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestPipeBlockedWriteReleasesInput(t *testing.T) {
	reader, writer := New(WithSizeLimit(0))
	defer reader.Interrupt()
	defer writer.Close()
	if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("queued"))); err != nil {
		t.Fatal(err)
	}
	mb := buf.MergeBytes(nil, []byte("pending"))
	pending := mb[0]
	completed := make(chan error, 1)
	go func() { completed <- writer.WriteMultiBuffer(mb) }()
	// Observe this test's writer blocked in select, not merely scheduled. This
	// makes the close-during-full branch deterministic without a runtime hook.
	blocked := false
	stack := make([]byte, 1<<20)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !blocked {
		n := runtime.Stack(stack, true)
		for _, goroutine := range bytes.Split(stack[:n], []byte("\n\n")) {
			if bytes.Contains(goroutine, []byte("[select]:")) &&
				bytes.Contains(goroutine, []byte("TestPipeBlockedWriteReleasesInput.func1")) &&
				bytes.Contains(goroutine, []byte("(*pipe).WriteMultiBuffer")) {
				blocked = true
				break
			}
		}
		if !blocked {
			time.Sleep(time.Millisecond)
		}
	}
	if !blocked {
		t.Fatal("test did not observe the full-pipe writer blocked in select")
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-completed:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("pending write error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pending write did not terminate")
	}
	if !pending.IsEmpty() {
		t.Errorf("unaccepted input retained %d bytes after close", pending.Len())
		pending.Release()
	}
	queued, err := reader.ReadMultiBuffer()
	defer buf.ReleaseMulti(queued)
	if err != nil || queued.Len() != 6 {
		t.Fatalf("already accepted tail lost: len=%d error=%v", queued.Len(), err)
	}
}
