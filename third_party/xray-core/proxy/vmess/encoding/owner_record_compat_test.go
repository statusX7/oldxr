package encoding

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/bitmask"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vmess"
)

var errVMessCompatTimeout = errors.New("injected sniff read timeout")

type vmessCompatTimeoutReader struct {
	wire   []byte
	split  int
	failed bool
}

func (r *vmessCompatTimeoutReader) Read(p []byte) (int, error) {
	if !r.failed {
		if r.split == 0 {
			r.failed = true
			return 0, errVMessCompatTimeout
		}
		if len(p) > r.split {
			p = p[:r.split]
		}
	}
	if len(r.wire) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.wire)
	r.wire = r.wire[n:]
	if !r.failed {
		r.split -= n
	}
	return n, nil
}

func vmessCompatCodec(t *testing.T, option bitmask.Byte, r io.Reader) *OwnerBodyCodec {
	t.Helper()
	id := uuid.New()
	account, err := (&vmess.Account{Id: id.String()}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	s := &ServerSession{isAEADRequest: true}
	copy(s.requestBodyKey[:], []byte("test-body-key-16"))
	copy(s.requestBodyIV[:], []byte("test-body-iv--16"))
	request := &protocol.RequestHeader{Command: protocol.RequestCommandTCP, Security: protocol.SecurityType_AES128_GCM, Option: option,
		User: &protocol.MemoryUser{Account: account}}
	c, err := s.NewOwnerBodyCodec(request, &buf.BufferedReader{Reader: buf.NewReader(r)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func vmessCompatBody(t *testing.T, option bitmask.Byte, wireSize int) ([]byte, []byte, int) {
	t.Helper()
	c := vmessCompatCodec(t, option, bytes.NewReader(nil))
	padding := 0
	if c.requestPadding != nil {
		padding = int(c.requestPadding.NextPaddingLen())
	}
	payload := bytes.Repeat([]byte{0x41}, wireSize-c.requestAuth.Overhead()-padding)
	prefix := make([]byte, c.RequestSizeBytes())
	c.requestSize.(crypto.ChunkSizeEncoder).Encode(uint16(wireSize), prefix)
	wire, err := c.requestAuth.Seal(prefix, payload)
	if err != nil {
		t.Fatal(err)
	}
	wire = append(wire, make([]byte, padding)...)
	return wire, payload, len(prefix)
}

func vmessCompatOptions() []bitmask.Byte {
	base := protocol.RequestOptionChunkStream
	masked := base | protocol.RequestOptionChunkMasking | protocol.RequestOptionGlobalPadding
	return []bitmask.Byte{base, masked, masked | protocol.RequestOptionAuthenticatedLength}
}

func TestOwnerVMessRecordLengthMatchesGeneric(t *testing.T) {
	for _, option := range vmessCompatOptions() {
		for _, size := range []int{4096, 8192, 8193, 16384} {
			t.Run(fmt.Sprintf("options=%d/size=%d", option, size), func(t *testing.T) {
				wire, payload, _ := vmessCompatBody(t, option, size)
				ref := vmessCompatCodec(t, option, bytes.NewReader(wire))
				generic := crypto.NewAuthenticationReader(ref.requestAuth, ref.requestSize, bytes.NewReader(wire), protocol.TransferTypeStream, ref.requestPadding)
				mb, err := generic.ReadMultiBuffer()
				defer buf.ReleaseMulti(mb)
				if err != nil || mb.String() != string(payload) {
					t.Fatalf("generic failed legal record: %v", err)
				}
				c := vmessCompatCodec(t, option, bytes.NewReader(wire))
				got, err := c.readRequestRecord()
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("owner failed legal record: %v", err)
				}
			})
		}
	}
}

func TestOwnerVMessRetainsPartialSniffRecord(t *testing.T) {
	for _, option := range vmessCompatOptions() {
		wire, payload, prefixLen := vmessCompatBody(t, option, 4096)
		for _, split := range []int{1, prefixLen, prefixLen + 13, len(wire) - 3} {
			t.Run(fmt.Sprintf("options=%d/split=%d", option, split), func(t *testing.T) {
				source := &vmessCompatTimeoutReader{wire: wire, split: split}
				c := vmessCompatCodec(t, option, source)
				if _, err := c.readRequestRecord(); !errors.Is(err, errVMessCompatTimeout) {
					t.Fatalf("first read = %v, want timeout", err)
				}
				got, err := c.readRequestRecord()
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("record was lost across temporary sniff timeout: %v", err)
				}
			})
		}
	}
}

func TestOwnerVMessTransfersPartialSniffRecord(t *testing.T) {
	for _, option := range vmessCompatOptions() {
		wire, payload, prefixLen := vmessCompatBody(t, option, 4096)
		for _, split := range []int{1, prefixLen, prefixLen + 13, len(wire) - 3} {
			t.Run(fmt.Sprintf("options=%d/split=%d", option, split), func(t *testing.T) {
				source := &vmessCompatTimeoutReader{wire: wire, split: split}
				c := vmessCompatCodec(t, option, source)
				if _, err := c.readRequestRecord(); !errors.Is(err, errVMessCompatTimeout) {
					t.Fatalf("first read = %v, want timeout", err)
				}
				buffered := c.TakeEncryptedBuffered()
				state := c.TakeRequestReadState()
				if repeated := c.TakeRequestReadState(); len(repeated.Prefix) != 0 || len(repeated.Wire) != 0 || repeated.Size != 0 || repeated.Done {
					t.Fatal("framing state transferred twice")
				}
				remaining := bytes.NewReader(append(buffered, source.wire...))
				if state.Size == 0 {
					prefix := make([]byte, prefixLen)
					n := copy(prefix, state.Prefix)
					if _, err := io.ReadFull(remaining, prefix[n:]); err != nil {
						t.Fatal(err)
					}
					var err error
					state.Size, state.Padding, state.Done, err = c.DecodeRequestSize(prefix)
					if err != nil || state.Done {
						t.Fatalf("transferred prefix: %v", err)
					}
				}
				body := make([]byte, state.Size)
				n := copy(body, state.Wire)
				if _, err := io.ReadFull(remaining, body[n:]); err != nil {
					t.Fatal(err)
				}
				got, err := c.OpenRequest(body, state.Padding)
				if err != nil || !bytes.Equal(got, payload) || remaining.Len() != 0 {
					t.Fatalf("handoff lost wire or consumed nonce twice: %v", err)
				}
			})
		}
	}
}

func TestOwnerVMessEndSurvivesSniffAndHandoff(t *testing.T) {
	for _, option := range vmessCompatOptions() {
		encoder := vmessCompatCodec(t, option, bytes.NewReader(nil))
		padding := 0
		if encoder.requestPadding != nil {
			padding = int(encoder.requestPadding.NextPaddingLen())
		}
		prefix := make([]byte, encoder.RequestSizeBytes())
		encoder.requestSize.(crypto.ChunkSizeEncoder).Encode(uint16(encoder.requestAuth.Overhead()+padding), prefix)
		c := vmessCompatCodec(t, option, bytes.NewReader(prefix))
		for i := 0; i < 2; i++ {
			if _, err := c.readRequestRecord(); err != io.EOF {
				t.Fatalf("termination not retained: %v", err)
			}
		}
		if state := c.TakeRequestReadState(); !state.Done || state.Size != 0 {
			t.Fatal("termination not transferred to owner")
		}
	}
}

func FuzzOwnerVMessPartialRecordCompatibility(f *testing.F) {
	f.Add([]byte("partial-record"), byte(0), uint16(1), false, false)
	f.Add(bytes.Repeat([]byte{0x61}, 9000), byte(1), uint16(31), false, false)
	f.Add([]byte("invalid-tag"), byte(2), uint16(20), true, false)
	f.Add([]byte("truncated"), byte(2), uint16(12), false, true)
	f.Fuzz(func(t *testing.T, payload []byte, optionIndex byte, split uint16, tamper, truncate bool) {
		if len(payload) == 0 || len(payload) > 16000 {
			return
		}
		option := vmessCompatOptions()[int(optionIndex)%3]
		encoder := vmessCompatCodec(t, option, bytes.NewReader(nil))
		padding := 0
		if encoder.requestPadding != nil {
			padding = int(encoder.requestPadding.NextPaddingLen())
		}
		prefix := make([]byte, encoder.RequestSizeBytes())
		encoder.requestSize.(crypto.ChunkSizeEncoder).Encode(uint16(len(payload)+encoder.requestAuth.Overhead()+padding), prefix)
		wire, err := encoder.requestAuth.Seal(prefix, payload)
		if err != nil {
			t.Fatal(err)
		}
		if tamper {
			wire[len(prefix)+len(payload)/2] ^= 1
		}
		wire = append(wire, make([]byte, padding)...)
		if truncate {
			wire = wire[:int(split)%len(wire)]
		}
		ref := vmessCompatCodec(t, option, bytes.NewReader(nil))
		generic := crypto.NewAuthenticationReader(ref.requestAuth, ref.requestSize, bytes.NewReader(wire), protocol.TransferTypeStream, ref.requestPadding)
		mb, refErr := generic.ReadMultiBuffer()
		defer buf.ReleaseMulti(mb)
		cut := 0
		if len(wire) > 0 {
			cut = int(split) % len(wire)
		}
		source := &vmessCompatTimeoutReader{wire: append([]byte(nil), wire...), split: cut}
		codec := vmessCompatCodec(t, option, source)
		got, err := codec.readRequestRecord()
		if errors.Is(err, errVMessCompatTimeout) {
			got, err = codec.readRequestRecord()
		}
		if tamper || truncate {
			// The legacy generic reader can report an empty successful read
			// for a failed small record. Compare authenticated output, not
			// its delayed error surface; owner must reject immediately.
			if err == nil || len(got) != 0 || !mb.IsEmpty() {
				t.Fatalf("invalid record produced output: %v / %v, bytes %d / %d", err, refErr, len(got), mb.Len())
			}
		} else if err != nil || refErr != nil || string(got) != string(payload) || mb.String() != string(payload) {
			t.Fatalf("owner/generic valid output differs: %v / %v, bytes %d / %d", err, refErr, len(got), mb.Len())
		}
	})
}
