package lockswap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Legacy formats that convert can read ("the bridge").
const (
	FmtPlain        = "plaintext"      // unencrypted file, just add the new lock
	FmtOpenSSLPBKDF = "openssl-pbkdf2" // openssl enc -aes-256-cbc -pbkdf2 (sha256)
	FmtOpenSSLEVP   = "openssl-evp"    // openssl enc -aes-256-cbc (old, md5 key derivation)
	FmtGCMRaw       = "aes-gcm-raw"    // nonce(12) | ciphertext | tag, with a raw hex key
)

type Legacy struct {
	Format string
	Pass   string
	KeyHex string
	Iter   int
}

func evpBytesToKey(h func() hash.Hash, pass, salt []byte, n int) []byte {
	var out, prev []byte
	for len(out) < n {
		hh := h()
		hh.Write(prev)
		hh.Write(pass)
		hh.Write(salt)
		prev = hh.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func cbcDecrypt(key, iv, ct []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) == 0 || len(ct)%16 != 0 {
		return nil, errors.New("bad ciphertext length")
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(b, iv).CryptBlocks(pt, ct)
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > 16 || pad > len(pt) {
		return nil, errors.New("bad padding (wrong passphrase?)")
	}
	for _, c := range pt[len(pt)-pad:] {
		if int(c) != pad {
			return nil, errors.New("bad padding (wrong passphrase?)")
		}
	}
	return pt[:len(pt)-pad], nil
}

// readLegacy returns the plaintext of a legacy-format file, using the format registry.
func readLegacy(path string, l *Legacy) ([]byte, error) {
	f, ok := getFormat(l.Format)
	if !ok {
		return nil, fmt.Errorf("unknown legacy format %q (registered: %v)", l.Format, Formats())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return f.Decode(b, LegacyOptions{Pass: l.Pass, KeyHex: l.KeyHex, Iter: l.Iter})
}

// opensslSpec describes one `openssl enc` variant.
type opensslSpec struct {
	name   string
	keyLen int
	ctr    bool
	pbkdf2 bool
	digest func() hash.Hash
}

func opensslDecode(sp opensslSpec) func([]byte, LegacyOptions) ([]byte, error) {
	return func(b []byte, l LegacyOptions) ([]byte, error) {
		if l.Pass == "" {
			return nil, errors.New("set LOCKSWAP_LEGACY_PASSPHRASE")
		}
		if len(b) < 16 || string(b[:8]) != "Salted__" {
			return nil, errors.New("not an openssl salted file")
		}
		salt, ct := b[8:16], b[16:]
		var kv []byte
		if sp.pbkdf2 {
			it := l.Iter
			if it == 0 {
				it = 10000
			}
			var err error
			if kv, err = pbkdf2.Key(sp.digest, l.Pass, salt, it, sp.keyLen+16); err != nil {
				return nil, err
			}
		} else {
			kv = evpBytesToKey(sp.digest, []byte(l.Pass), salt, sp.keyLen+16)
		}
		if sp.ctr {
			blk, err := aes.NewCipher(kv[:sp.keyLen])
			if err != nil {
				return nil, err
			}
			pt := make([]byte, len(ct))
			cipher.NewCTR(blk, kv[sp.keyLen:]).XORKeyStream(pt, ct)
			return pt, nil
		}
		return cbcDecrypt(kv[:sp.keyLen], kv[sp.keyLen:sp.keyLen+16], ct)
	}
}

// cbcRaw reads iv(16) | AES-CBC ciphertext (PKCS#7) with a raw hex key.
func cbcRaw(b []byte, l LegacyOptions) ([]byte, error) {
	key, err := hex.DecodeString(l.KeyHex)
	if err != nil {
		return nil, errors.New("bad --legacy-key-hex")
	}
	if len(b) < 32 {
		return nil, errors.New("file too short")
	}
	return cbcDecrypt(key, b[:16], b[16:])
}

// Extra legacy format names (see README for the full table).
const (
	FmtOpenSSLPBKDF512  = "openssl-pbkdf2-sha512"    // aes-256-cbc -pbkdf2 -md sha512
	FmtOpenSSLAES128PB  = "openssl-aes128-pbkdf2"    // aes-128-cbc -pbkdf2
	FmtOpenSSLAES192PB  = "openssl-aes192-pbkdf2"    // aes-192-cbc -pbkdf2
	FmtOpenSSLCTRPB     = "openssl-aes256ctr-pbkdf2" // aes-256-ctr -pbkdf2
	FmtOpenSSLAES128EVP = "openssl-aes128-evp"       // aes-128-cbc, md5 key derivation
	FmtOpenSSLEVPSHA256 = "openssl-evp-sha256"       // aes-256-cbc, sha256 key derivation (openssl 1.1 -md sha256)
	FmtCBCRaw           = "aes-cbc-raw"              // iv(16) | ciphertext, PKCS#7, raw hex key (16/24/32 bytes)
)

func init() {
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	must(RegisterFormat(FormatFunc(FmtPlain, func(b []byte, _ LegacyOptions) ([]byte, error) { return b, nil })))
	for _, sp := range []opensslSpec{
		{FmtOpenSSLPBKDF, 32, false, true, sha256.New},
		{FmtOpenSSLEVP, 32, false, false, md5.New},
		{FmtOpenSSLPBKDF512, 32, false, true, sha512.New},
		{FmtOpenSSLAES128PB, 16, false, true, sha256.New},
		{FmtOpenSSLAES192PB, 24, false, true, sha256.New},
		{FmtOpenSSLCTRPB, 32, true, true, sha256.New},
		{FmtOpenSSLAES128EVP, 16, false, false, md5.New},
		{FmtOpenSSLEVPSHA256, 32, false, false, sha256.New},
	} {
		must(RegisterFormat(FormatFunc(sp.name, opensslDecode(sp))))
	}
	must(RegisterFormat(FormatFunc(FmtCBCRaw, cbcRaw)))
	must(RegisterFormat(FormatFunc(FmtGCMRaw, func(b []byte, l LegacyOptions) ([]byte, error) {
		key, err := hex.DecodeString(l.KeyHex)
		if err != nil {
			return nil, errors.New("bad --legacy-key-hex")
		}
		g, err := gcm(key)
		if err != nil {
			return nil, err
		}
		if len(b) < 12+16 {
			return nil, errors.New("file too short")
		}
		return g.Open(nil, b[:12], b[12:], nil)
	})))
}

func convertFile(src, dst string, l *Legacy, t *Target, alg string, verify *Unlocker, dry bool) Result {
	res := Result{Path: src, From: l.Format, To: "lockswap/" + alg}
	if f, err := os.Open(src); err == nil {
		_, herr := readHeader(f)
		f.Close()
		if herr == nil {
			res.Status = "skipped-already-lockswap"
			return res
		}
	}
	pt, err := readLegacy(src, l)
	if err != nil {
		res.Status, res.Detail = "failed-decode", err.Error()
		return res
	}
	if dry {
		res.Status = "would-convert"
		return res
	}
	n, err := dekSize(alg)
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	dek := make([]byte, n)
	fillRandom(dek)
	rs, err := t.recipients(dek)
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	p, raw, _ := newParams(alg)
	var buf bytes.Buffer
	writeHeader(&buf, raw, rs)
	if err := encryptStream(&buf, bytes.NewReader(pt), dek, p, raw); err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	res.Status = "converted-unverified"
	if verify != nil {
		br := bytes.NewReader(buf.Bytes())
		h, err := readHeader(br)
		var out bytes.Buffer
		if err == nil {
			var d []byte
			if d, err = verify.unlock(h.Recips); err == nil {
				err = decryptStream(&out, br, d, h.Params, h.ParamsRaw)
			}
		}
		if err != nil || !bytes.Equal(out.Bytes(), pt) {
			res.Status, res.Detail = "failed-verify", fmt.Sprint(err)
			return res
		}
		res.Status = "converted-verified"
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lockswap-*")
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, &buf)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dst)
	}
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
	}
	return res
}

func convertTree(src, out string, l *Legacy, t *Target, alg string, verify *Unlocker, dry bool, flt *Filter, on func(Result)) ([]Result, error) {
	info, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		dst := out
		if dst == "" {
			return nil, errors.New("--out required")
		}
		r := convertFile(src, dst, l, t, alg, verify, dry)
		emit(on, r)
		return []Result{r}, nil
	}
	var rs []Result
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if !flt.Match(rel) || strings.Contains(filepath.Base(p), ".lockswap-") {
			return nil
		}
		r := convertFile(p, filepath.Join(out, rel)+".lsw", l, t, alg, verify, dry)
		emit(on, r)
		rs = append(rs, r)
		return nil
	})
	return rs, err
}
