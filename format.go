package lockswap

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// File layout:
//   "LSWP\x01" | u32 len | params JSON | u32 len | recipients JSON | chunks...
//   chunk = u32 len | AES-GCM ciphertext
// Chunk AAD = params JSON | u64 counter | final flag. Recipients are NOT part
// of the AAD, so the lock can be changed without touching the data.

var magic = []byte("LSWP\x01")

const (
	DataAES256 = "aes-256-gcm"
	DataAES128 = "aes-128-gcm"
	ChunkSize  = 64 * 1024
)

type Params struct {
	Alg         string `json:"alg"`
	NoncePrefix []byte `json:"nonce_prefix"`
	ChunkSize   int    `json:"chunk_size"`
}

type Header struct {
	Params    Params
	ParamsRaw []byte
	Recips    []Recipient
}

func dekSize(alg string) (int, error) {
	c, ok := getCipher(alg)
	if !ok {
		return 0, fmt.Errorf("unsupported data algorithm %q (registered: %v)", alg, Ciphers())
	}
	return c.KeySize(), nil
}

func newParams(alg string) (Params, []byte, error) {
	if _, err := dekSize(alg); err != nil {
		return Params{}, nil, err
	}
	p := Params{Alg: alg, NoncePrefix: make([]byte, 4), ChunkSize: ChunkSize}
	rand.Read(p.NoncePrefix)
	raw, _ := json.Marshal(p)
	return p, raw, nil
}

func writeHeader(w io.Writer, paramsRaw []byte, rs []Recipient) error {
	rb, _ := json.Marshal(rs)
	if _, err := w.Write(magic); err != nil {
		return err
	}
	for _, b := range [][]byte{paramsRaw, rb} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		if _, err := w.Write(l[:]); err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}

var ErrNotLockswap = errors.New("not a lockswap file")

func readBlock(r io.Reader, max uint32) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > max {
		return nil, errors.New("header block too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func readHeader(r io.Reader) (*Header, error) {
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != string(magic) {
		return nil, ErrNotLockswap
	}
	h := &Header{}
	var err error
	if h.ParamsRaw, err = readBlock(r, 1<<16); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(h.ParamsRaw, &h.Params); err != nil {
		return nil, err
	}
	if _, err = dekSize(h.Params.Alg); err != nil {
		return nil, err
	}
	if h.Params.ChunkSize <= 0 || h.Params.ChunkSize > 1<<24 || len(h.Params.NoncePrefix) != 4 {
		return nil, errors.New("bad params")
	}
	rb, err := readBlock(r, 1<<24)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(rb, &h.Recips); err != nil {
		return nil, err
	}
	return h, nil
}

func chunkCrypt(dek []byte, p Params, raw []byte, ctr uint64, final bool) (cipherAEAD, []byte, []byte, error) {
	dc, ok := getCipher(p.Alg)
	if !ok {
		return nil, nil, nil, fmt.Errorf("unsupported data algorithm %q", p.Alg)
	}
	g, err := dc.New(dek)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce := make([]byte, 12)
	copy(nonce, p.NoncePrefix)
	binary.BigEndian.PutUint64(nonce[4:], ctr)
	aad := append(append([]byte{}, raw...), make([]byte, 9)...)
	binary.BigEndian.PutUint64(aad[len(raw):], ctr)
	if final {
		aad[len(aad)-1] = 1
	}
	return g, nonce, aad, nil
}

type cipherAEAD interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

func encryptStream(w io.Writer, r io.Reader, dek []byte, p Params, raw []byte) error {
	br := bufio.NewReaderSize(r, p.ChunkSize+1)
	buf := make([]byte, p.ChunkSize)
	for ctr := uint64(0); ; ctr++ {
		n, err := io.ReadFull(br, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		_, perr := br.Peek(1)
		final := perr == io.EOF
		g, nonce, aad, err := chunkCrypt(dek, p, raw, ctr, final)
		if err != nil {
			return err
		}
		ct := g.Seal(nil, nonce, buf[:n], aad)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
		if _, err := w.Write(append(l[:], ct...)); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

// decryptStream authenticates every chunk and detects truncation.
func decryptStream(w io.Writer, r io.Reader, dek []byte, p Params, raw []byte) error {
	br := bufio.NewReaderSize(r, p.ChunkSize+64)
	for ctr := uint64(0); ; ctr++ {
		var l [4]byte
		if _, err := io.ReadFull(br, l[:]); err != nil {
			return errors.New("truncated file")
		}
		n := binary.BigEndian.Uint32(l[:])
		if int64(n) > int64(p.ChunkSize)+16 || n < 16 {
			return errors.New("bad chunk length")
		}
		ct := make([]byte, n)
		if _, err := io.ReadFull(br, ct); err != nil {
			return errors.New("truncated file")
		}
		_, perr := br.Peek(1)
		final := perr == io.EOF
		g, nonce, aad, err := chunkCrypt(dek, p, raw, ctr, final)
		if err != nil {
			return err
		}
		pt, err := g.Open(nil, nonce, ct, aad)
		if err != nil {
			return fmt.Errorf("chunk %d failed authentication (wrong key, tampering or truncation)", ctr)
		}
		if _, err := w.Write(pt); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}
