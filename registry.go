package lockswap

import (
	"crypto/cipher"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// Plugin points. Third parties can add lock schemes, data ciphers and legacy
// input formats without touching this package: implement the interface and call
// the matching Register function (usually from an init func).

// LockScheme is a way to lock (wrap) a data key for a recipient.
type LockScheme interface {
	// Type is the stable identifier written into key files and file headers.
	Type() string
	// QuantumSafe reports whether the scheme is believed to resist quantum attacks.
	QuantumSafe() bool
	// Generate makes a new key pair. bits is a scheme-specific size hint (0 = default).
	// Fill Type, Public and Private; the ID is derived by the caller.
	Generate(bits int) (*KeyFile, error)
	// Wrap locks dek for the public key pub.
	Wrap(pub *KeyFile, dek []byte) (Recipient, error)
	// Unwrap opens a recipient entry with the private key k.
	Unwrap(r Recipient, k *KeyFile) ([]byte, error)
}

// DataCipher is an AEAD used for the data blocks. NonceSize must be 12: the
// framework builds nonces as a 4 byte random prefix plus a 64-bit chunk counter.
type DataCipher interface {
	Name() string
	KeySize() int
	// SecurityBits is the nominal strength, used by policy checks.
	SecurityBits() int
	New(key []byte) (cipher.AEAD, error)
}

// LegacyOptions carries the secrets and settings a legacy decoder may need.
type LegacyOptions struct {
	Pass   string
	KeyHex string
	Iter   int
}

// LegacyFormat reads an old, non-lockswap file format and returns its plaintext.
type LegacyFormat interface {
	Name() string
	Decode(data []byte, o LegacyOptions) ([]byte, error)
}

// FormatFunc adapts a function to LegacyFormat.
func FormatFunc(name string, fn func(data []byte, o LegacyOptions) ([]byte, error)) LegacyFormat {
	return funcFormat{name, fn}
}

type funcFormat struct {
	name string
	fn   func([]byte, LegacyOptions) ([]byte, error)
}

func (f funcFormat) Name() string { return f.name }
func (f funcFormat) Decode(d []byte, o LegacyOptions) ([]byte, error) {
	return f.fn(d, o)
}

var (
	regMu   sync.RWMutex
	locks   = map[string]LockScheme{}
	ciphers = map[string]DataCipher{}
	formats = map[string]LegacyFormat{}
)

func RegisterLock(s LockScheme) error {
	regMu.Lock()
	defer regMu.Unlock()
	if s.Type() == "" || s.Type() == TypePass {
		return errors.New("invalid lock type name")
	}
	if _, dup := locks[s.Type()]; dup {
		return fmt.Errorf("lock %q already registered", s.Type())
	}
	locks[s.Type()] = s
	return nil
}

func RegisterCipher(c DataCipher) error {
	a, err := c.New(make([]byte, c.KeySize()))
	if err != nil {
		return fmt.Errorf("cipher %q: %w", c.Name(), err)
	}
	if a.NonceSize() != 12 {
		return fmt.Errorf("cipher %q: nonce size must be 12, got %d", c.Name(), a.NonceSize())
	}
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := ciphers[c.Name()]; dup {
		return fmt.Errorf("cipher %q already registered", c.Name())
	}
	ciphers[c.Name()] = c
	return nil
}

func RegisterFormat(f LegacyFormat) error {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := formats[f.Name()]; dup {
		return fmt.Errorf("format %q already registered", f.Name())
	}
	formats[f.Name()] = f
	return nil
}

func getLock(t string) (LockScheme, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	s, ok := locks[t]
	return s, ok
}

func getCipher(n string) (DataCipher, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	c, ok := ciphers[n]
	return c, ok
}

func getFormat(n string) (LegacyFormat, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	f, ok := formats[n]
	return f, ok
}

func names[T any](m map[string]T) []string {
	regMu.RLock()
	defer regMu.RUnlock()
	var o []string
	for k := range m {
		o = append(o, k)
	}
	sort.Strings(o)
	return o
}

// Registered names, sorted.
func Locks() []string   { return names(locks) }
func Ciphers() []string { return names(ciphers) }
func Formats() []string { return names(formats) }

// LockQuantumSafe reports (safe, known) for a lock algorithm name found in a header.
func LockQuantumSafe(alg string) (safe, known bool) {
	if alg == TypePass {
		return true, true // symmetric wrap; 256-bit KEK
	}
	if s, ok := getLock(alg); ok {
		return s.QuantumSafe(), true
	}
	return false, false
}
