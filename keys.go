package lockswap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Key types. "rsa-oaep-sha256" is the legacy lock (quantum-vulnerable).
// "x25519-mlkem768" is the hybrid post-quantum lock (X25519 + ML-KEM-768).
const (
	TypeRSA    = "rsa-oaep-sha256"
	TypeHybrid = "x25519-mlkem768"
	TypePass   = "passphrase-pbkdf2-sha256"
)

const passIters = 600000

type KeyFile struct {
	Type    string  `json:"type"`
	ID      string  `json:"id"`
	Public  []byte  `json:"public"`
	Private []byte  `json:"private,omitempty"`
	Enc     *KeyEnc `json:"enc,omitempty"` // passphrase-protected private key
}

// KeyEnc is a private key encrypted under a passphrase (PBKDF2-SHA256 + AES-256-GCM).
type KeyEnc struct {
	Salt  []byte `json:"salt"`
	Iters int    `json:"iters"`
	Blob  []byte `json:"blob"`
}

type Recipient struct {
	Alg     string `json:"alg"`
	KeyID   string `json:"key_id"`
	Eph     []byte `json:"eph,omitempty"`
	KEMCT   []byte `json:"kem_ct,omitempty"`
	Salt    []byte `json:"salt,omitempty"`
	Iters   int    `json:"iters,omitempty"`
	Wrapped []byte `json:"wrapped"`
}

func keyID(typ string, pub []byte) string {
	h := sha256.Sum256(append([]byte(typ+":"), pub...))
	return hex.EncodeToString(h[:8])
}

func GenerateKey(typ string, bits int) (*KeyFile, error) {
	sc, ok := getLock(typ)
	if !ok {
		return nil, fmt.Errorf("unknown key type %q (registered: %v)", typ, Locks())
	}
	k, err := sc.Generate(bits)
	if err != nil {
		return nil, err
	}
	k.Type = typ
	k.ID = keyID(typ, k.Public)
	return k, nil
}

func (k *KeyFile) PublicOnly() *KeyFile {
	return &KeyFile{Type: k.Type, ID: k.ID, Public: k.Public}
}

func loadKey(path string) (*KeyFile, error) { return LoadKey(path, "") }

// LoadKey reads a key file. If the private part is protected and pass is not
// empty it is unlocked; with an empty pass the key stays public-only.
func LoadKey(path, pass string) (*KeyFile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k KeyFile
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if k.ID != keyID(k.Type, k.Public) {
		return nil, fmt.Errorf("%s: key id does not match public key", path)
	}
	if k.Enc != nil && pass != "" {
		u, err := k.Unprotect(pass)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return u, nil
	}
	return &k, nil
}

// SaveKey writes a key file (use mode 0600 for private keys).
func SaveKey(path string, k *KeyFile, mode os.FileMode) error { return saveKey(path, k, mode) }

func saveKey(path string, k *KeyFile, mode os.FileMode) error {
	b, _ := json.MarshalIndent(k, "", "  ")
	return os.WriteFile(path, b, mode)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func sealWrap(kek, dek, aad []byte) ([]byte, error) {
	g, err := gcm(kek)
	if err != nil {
		return nil, err
	}
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	return g.Seal(n, n, dek, aad), nil
}

func openWrap(kek, blob, aad []byte) ([]byte, error) {
	g, err := gcm(kek)
	if err != nil {
		return nil, err
	}
	if len(blob) < g.NonceSize() {
		return nil, errors.New("short wrapped key")
	}
	return g.Open(nil, blob[:g.NonceSize()], blob[g.NonceSize():], aad)
}

func hybridKEK(ss1, ss2, eph, ct, pub []byte) ([]byte, error) {
	info := string(append(append(append([]byte("lockswap/hybrid/v1"), eph...), ct...), pub...))
	return hkdf.Key(sha256.New, append(append([]byte{}, ss1...), ss2...), nil, info, 32)
}

func wrapDEK(pub *KeyFile, dek []byte) (Recipient, error) {
	sc, ok := getLock(pub.Type)
	if !ok {
		return Recipient{}, fmt.Errorf("cannot wrap for %q", pub.Type)
	}
	r, err := sc.Wrap(pub, dek)
	r.Alg, r.KeyID = pub.Type, pub.ID
	return r, err
}

func wrapPass(pass string, dek []byte) (Recipient, error) {
	r := Recipient{Alg: TypePass, KeyID: "passphrase", Iters: passIters, Salt: make([]byte, 16)}
	rand.Read(r.Salt)
	kek, err := pbkdf2.Key(sha256.New, pass, r.Salt, r.Iters, 32)
	if err != nil {
		return r, err
	}
	r.Wrapped, err = sealWrap(kek, dek, []byte("passphrase"))
	return r, err
}

func unwrapDEK(r Recipient, k *KeyFile) ([]byte, error) {
	if k.Private == nil {
		if k.Enc != nil {
			return nil, errors.New("private key is passphrase-protected (set LOCKSWAP_KEY_PASSPHRASE)")
		}
		return nil, errors.New("no private key")
	}
	sc, ok := getLock(r.Alg)
	if !ok {
		return nil, fmt.Errorf("cannot unwrap %q (lock scheme not registered)", r.Alg)
	}
	return sc.Unwrap(r, k)
}

// Unlocker holds the old keys / passphrase used to open existing files.
type Unlocker struct {
	Keys []*KeyFile
	Pass string
}

func (u *Unlocker) unlock(rs []Recipient) ([]byte, error) {
	var lastErr error = errors.New("no matching key or passphrase for this file")
	for _, r := range rs {
		if r.Alg == TypePass {
			if u.Pass == "" {
				continue
			}
			kek, err := pbkdf2.Key(sha256.New, u.Pass, r.Salt, r.Iters, 32)
			if err != nil {
				lastErr = err
				continue
			}
			if dek, err := openWrap(kek, r.Wrapped, []byte("passphrase")); err == nil {
				return dek, nil
			}
			continue
		}
		for _, k := range u.Keys {
			if k.ID != r.KeyID {
				continue
			}
			dek, err := unwrapDEK(r, k)
			if err == nil {
				return dek, nil
			}
			lastErr = err
		}
	}
	return nil, lastErr
}

// Target describes the new lock.
type Target struct {
	Pubs []*KeyFile
	Pass string
}

func (t *Target) recipients(dek []byte) ([]Recipient, error) {
	var out []Recipient
	for _, p := range t.Pubs {
		r, err := wrapDEK(p, dek)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if t.Pass != "" {
		r, err := wrapPass(t.Pass, dek)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("no target key or passphrase given")
	}
	return out, nil
}

func (t *Target) ids() map[string]bool {
	m := map[string]bool{}
	for _, p := range t.Pubs {
		m[p.ID] = true
	}
	if t.Pass != "" {
		m["passphrase"] = true
	}
	return m
}

const keyProtectIters = 600000

// Protect returns a copy of k whose private key is encrypted under pass.
func (k *KeyFile) Protect(pass string) (*KeyFile, error) {
	if pass == "" {
		return nil, errors.New("empty passphrase")
	}
	if k.Private == nil {
		return nil, errors.New("no private key to protect")
	}
	e := &KeyEnc{Salt: make([]byte, 16), Iters: keyProtectIters}
	rand.Read(e.Salt)
	kek, err := pbkdf2.Key(sha256.New, pass, e.Salt, e.Iters, 32)
	if err != nil {
		return nil, err
	}
	if e.Blob, err = sealWrap(kek, k.Private, []byte("lockswap-key:"+k.ID)); err != nil {
		return nil, err
	}
	return &KeyFile{Type: k.Type, ID: k.ID, Public: k.Public, Enc: e}, nil
}

// Unprotect returns a copy of k with the private key decrypted.
func (k *KeyFile) Unprotect(pass string) (*KeyFile, error) {
	if k.Enc == nil {
		return k, nil
	}
	kek, err := pbkdf2.Key(sha256.New, pass, k.Enc.Salt, k.Enc.Iters, 32)
	if err != nil {
		return nil, err
	}
	priv, err := openWrap(kek, k.Enc.Blob, []byte("lockswap-key:"+k.ID))
	if err != nil {
		return nil, errors.New("wrong key passphrase")
	}
	return &KeyFile{Type: k.Type, ID: k.ID, Public: k.Public, Private: priv}, nil
}

type rsaScheme struct{}

func (rsaScheme) Type() string      { return TypeRSA }
func (rsaScheme) QuantumSafe() bool { return false }
func (rsaScheme) Generate(bits int) (*KeyFile, error) {
	if bits == 0 {
		bits = 3072
	}
	if bits < 2048 {
		return nil, errors.New("RSA below 2048 bits refused")
	}
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, err
	}
	k := &KeyFile{}
	if k.Private, err = x509.MarshalPKCS8PrivateKey(priv); err != nil {
		return nil, err
	}
	k.Public, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
	return k, err
}
func (rsaScheme) Wrap(pub *KeyFile, dek []byte) (Recipient, error) {
	var r Recipient
	pk, err := x509.ParsePKIXPublicKey(pub.Public)
	if err != nil {
		return r, err
	}
	rp, ok := pk.(*rsa.PublicKey)
	if !ok {
		return r, errors.New("not an RSA key")
	}
	r.Wrapped, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, rp, dek, []byte(pub.ID))
	return r, err
}
func (rsaScheme) Unwrap(r Recipient, k *KeyFile) ([]byte, error) {
	pk, err := x509.ParsePKCS8PrivateKey(k.Private)
	if err != nil {
		return nil, err
	}
	rp, ok := pk.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return rsa.DecryptOAEP(sha256.New(), nil, rp, r.Wrapped, []byte(k.ID))
}

type hybridScheme struct{}

func (hybridScheme) Type() string      { return TypeHybrid }
func (hybridScheme) QuantumSafe() bool { return true }
func (hybridScheme) Generate(int) (*KeyFile, error) {
	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &KeyFile{
		Private: append(xk.Bytes(), mk.Bytes()...), // 32 + 64 byte seed
		Public:  append(xk.PublicKey().Bytes(), mk.EncapsulationKey().Bytes()...),
	}, nil
}
func (hybridScheme) Wrap(pub *KeyFile, dek []byte) (Recipient, error) {
	var r Recipient
	if len(pub.Public) != 32+mlkem.EncapsulationKeySize768 {
		return r, errors.New("bad hybrid public key length")
	}
	xp, err := ecdh.X25519().NewPublicKey(pub.Public[:32])
	if err != nil {
		return r, err
	}
	ek, err := mlkem.NewEncapsulationKey768(pub.Public[32:])
	if err != nil {
		return r, err
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return r, err
	}
	ss1, err := eph.ECDH(xp)
	if err != nil {
		return r, err
	}
	ss2, ct := ek.Encapsulate()
	r.Eph, r.KEMCT = eph.PublicKey().Bytes(), ct
	kek, err := hybridKEK(ss1, ss2, r.Eph, ct, pub.Public)
	if err != nil {
		return r, err
	}
	r.Wrapped, err = sealWrap(kek, dek, []byte(pub.ID))
	return r, err
}
func (hybridScheme) Unwrap(r Recipient, k *KeyFile) ([]byte, error) {
	if len(k.Private) != 32+mlkem.SeedSize {
		return nil, errors.New("bad hybrid private key length")
	}
	xk, err := ecdh.X25519().NewPrivateKey(k.Private[:32])
	if err != nil {
		return nil, err
	}
	mk, err := mlkem.NewDecapsulationKey768(k.Private[32:])
	if err != nil {
		return nil, err
	}
	ep, err := ecdh.X25519().NewPublicKey(r.Eph)
	if err != nil {
		return nil, err
	}
	ss1, err := xk.ECDH(ep)
	if err != nil {
		return nil, err
	}
	ss2, err := mk.Decapsulate(r.KEMCT)
	if err != nil {
		return nil, err
	}
	kek, err := hybridKEK(ss1, ss2, r.Eph, r.KEMCT, k.Public)
	if err != nil {
		return nil, err
	}
	return openWrap(kek, r.Wrapped, []byte(k.ID))
}

type aesCipher struct {
	name string
	size int
}

func (c aesCipher) Name() string      { return c.name }
func (c aesCipher) KeySize() int      { return c.size }
func (c aesCipher) SecurityBits() int { return c.size * 8 }
func (c aesCipher) New(key []byte) (cipher.AEAD, error) {
	if len(key) != c.size {
		return nil, fmt.Errorf("%s needs a %d byte key", c.name, c.size)
	}
	return gcm(key)
}

func init() {
	for _, s := range []LockScheme{rsaScheme{}, hybridScheme{}} {
		if err := RegisterLock(s); err != nil {
			panic(err)
		}
	}
	for _, c := range []DataCipher{aesCipher{DataAES256, 32}, aesCipher{DataAES128, 16}} {
		if err := RegisterCipher(c); err != nil {
			panic(err)
		}
	}
}
