package main

import (
	"errors"
	"testing"
)

type shutdownBackend struct {
	err   error
	calls int
}

func (b *shutdownBackend) Close() error { b.calls++; return b.err }

func TestCloseBackendReportsFailureExit(t *testing.T) {
	for _, failure := range []bool{false, true} {
		b := &shutdownBackend{}
		want := 0
		if failure {
			b.err = errors.New("shutdown not quiescent")
			want = 1
		}
		if got := closeBackend(b); got != want || b.calls != 1 {
			t.Fatalf("exit=%d calls=%d", got, b.calls)
		}
	}
}
