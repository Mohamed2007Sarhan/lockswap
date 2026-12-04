package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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

// readLegacy returns the plaintext of a legacy-format file.
func readLegacy(path string, l *Legacy) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	switch l.Format {
	case FmtPlain:
		return b, nil
	case FmtOpenSSLPBKDF, FmtOpenSSLEVP:
		if l.Pass == "" {
			return nil, errors.New("set LOCKSWAP_LEGACY_PASSPHRASE")
		}
		if len(b) < 16 || string(b[:8]) != "Salted__" {
			return nil, errors.New("not an openssl salted file")
		}
		salt, ct := b[8:16], b[16:]
		var kv []byte
		if l.Format == FmtOpenSSLPBKDF {
			it := l.Iter
			if it == 0 {
				it = 10000
			}
			kv, err = pbkdf2.Key(sha256.New, l.Pass, salt, it, 48)
			if err != nil {
				return nil, err
			}
		} else {
			kv = evpBytesToKey(md5.New, []byte(l.Pass), salt, 48)
		}
		return cbcDecrypt(kv[:32], kv[32:48], ct)
	case FmtGCMRaw:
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
	}
	return nil, fmt.Errorf("unknown legacy format %q", l.Format)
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

func convertTree(src, out string, l *Legacy, t *Target, alg string, verify *Unlocker, dry bool) ([]Result, error) {
	info, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		dst := out
		if dst == "" {
			return nil, errors.New("--out required")
		}
		return []Result{convertFile(src, dst, l, t, alg, verify, dry)}, nil
	}
	var rs []Result
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		rs = append(rs, convertFile(p, filepath.Join(out, rel)+".lsw", l, t, alg, verify, dry))
		return nil
	})
	return rs, err
}
