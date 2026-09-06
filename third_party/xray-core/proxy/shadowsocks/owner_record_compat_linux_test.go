//go:build linux

package shadowsocks

import (
	"bytes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xcrypto "github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport/internet/owner"
)

// SIP004 bounds the on-wire plaintext length, independently of our local
// buffer size or preferred response-record size.
const testSSProtocolMaxPayload = 0x3fff

func ssCompatAccount(t *testing.T) *MemoryAccount {
	t.Helper()
	a, err := (&Account{Password: "ss-record-compat-test", CipherType: CipherType_AES_128_GCM, IvCheck: true}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	return a.(*MemoryAccount)
}

func ssCompatWire(aead cipher.AEAD, payload []byte) []byte {
	var nonce [12]byte
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(payload)))
	wire := aead.Seal(nil, nonce[:], size[:], nil)
	incrementOwnerNonce(nonce[:])
	return aead.Seal(wire, nonce[:], payload, nil)
}

func ssCompatFlatten(mb buf.MultiBuffer) []byte {
	defer buf.ReleaseMulti(mb)
	var got []byte
	for _, b := range mb {
		got = append(got, b.Bytes()...)
	}
	return got
}

func TestOwnerSSRecordLengthMatchesGeneric(t *testing.T) {
	for _, size := range []int{4096, 8158, 8159, 8192, testSSProtocolMaxPayload} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			payload := bytes.Repeat([]byte{0x5a}, size)
			aead, wire := ownerTestEncryptedRecord(t, payload)
			auth := &xcrypto.AEADAuthenticator{AEAD: aead, NonceGenerator: xcrypto.GenerateAEADNonceWithSize(aead.NonceSize())}
			generic := xcrypto.NewAuthenticationReader(auth, &xcrypto.AEADChunkSizeParser{Auth: auth}, bytes.NewReader(wire), protocol.TransferTypeStream, nil)
			mb, err := generic.ReadMultiBuffer()
			if err != nil || !bytes.Equal(ssCompatFlatten(mb), payload) {
				t.Fatalf("generic legal record failed: %v", err)
			}
			reader := &ownerTCPReader{conn: bytes.NewReader(wire), auth: aead}
			got, err := reader.readRecord()
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("owner rejected legal %d-byte record: %v", size, err)
			}
		})
	}
}

func TestOwnerSSFirstRecordMatchesGeneric(t *testing.T) {
	for _, size := range []int{8158, 8159, testSSProtocolMaxPayload} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			payload := bytes.Repeat([]byte{0x6b}, size)
			copy(payload, []byte{1, 192, 0, 2, 1, 0x1f, 0x90})
			account := ssCompatAccount(t)
			salt := bytes.Repeat([]byte{0x71}, 16)
			subkey := make([]byte, 16)
			hkdfSHA1(account.Key, salt, subkey)
			aead := account.Cipher.(*AEADCipher).AEADAuthCreator(subkey)
			wire := append(append([]byte(nil), salt...), ssCompatWire(aead, payload)...)
			for _, optimized := range []bool{false, true} {
				validator := new(Validator)
				if err := validator.Add(&protocol.MemoryUser{Email: "record@example.invalid", Account: ssCompatAccount(t)}); err != nil {
					t.Fatal(err)
				}
				var header *protocol.RequestHeader
				var reader buf.Reader
				var err error
				if optimized {
					header, reader, err = readOwnerTCPSession(validator, bytes.NewReader(wire))
				} else {
					header, reader, err = ReadTCPSession(validator, bytes.NewReader(wire))
				}
				if err != nil {
					t.Fatalf("owner=%v first record %d bytes: %v", optimized, size, err)
				}
				if header.Address.String() != "192.0.2.1" || header.Port != 8080 {
					t.Fatal("request destination changed")
				}
				mb, err := reader.ReadMultiBuffer()
				if err != nil && err != io.EOF {
					t.Fatal(err)
				}
				if !bytes.Equal(ssCompatFlatten(mb), payload[7:]) {
					t.Fatalf("owner=%v first record payload mismatch", optimized)
				}
				if _, _, _, _, err := validator.Get(wire[:50], protocol.RequestCommandTCP); err != ErrIVNotUnique {
					t.Fatalf("replay was not rejected: %v", err)
				}
			}
		})
	}
}

type ssCompatWindowConn struct {
	ownerTestConn
	window int
}

func (c *ssCompatWindowConn) InboundBuffered() int {
	n := c.ownerTestConn.InboundBuffered()
	if n > c.window {
		return c.window
	}
	return n
}

func TestOwnerSSProtocolRecordAcrossOwnerWindows(t *testing.T) {
	for _, window := range []int{31, 4096, 16384} {
		t.Run(fmt.Sprint(window), func(t *testing.T) {
			payload := bytes.Repeat([]byte{0x42}, testSSProtocolMaxPayload)
			aead, wire := ownerTestEncryptedRecord(t, payload)
			in := &ssCompatWindowConn{ownerTestConn: ownerTestConn{input: wire}, window: window}
			out := new(ownerTestConn)
			flow := new(ownerTestFlow)
			s := &ownerSSSession{decrypt: aead, wantLength: true, inbound: in, outbound: out, flow: flow}
			for n := 0; n < len(wire)/window+4 && len(in.input) > 0; n++ {
				if action := s.processInbound(in); action != owner.None {
					t.Fatalf("legal record closed: %s", s.failure)
				}
			}
			if len(in.input) != 0 || !bytes.Equal(out.output.Bytes(), payload) || flow.uplink != int64(len(payload)) {
				t.Fatalf("record stalled or corrupted: pending=%d sent=%d accounted=%d", len(in.input), out.output.Len(), flow.uplink)
			}
		})
	}
}
