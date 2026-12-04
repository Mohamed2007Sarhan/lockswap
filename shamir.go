package lockswap

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Shamir secret sharing over GF(256). Use it to split a private key file into n
// shares so that any k of them restore it and fewer than k reveal nothing.
// Share text: LSS1.<k>.<x>.<base64(secret-check4 | y bytes)>. The first 4 bytes of the
// sealed payload are a SHA-256 check of the secret, so wrong or mixed shares are detected.

func gfMulSlow(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func gfInv(a byte) byte {
	// a^254 in GF(2^8)
	r, b := byte(1), a
	for e := 254; e > 0; e >>= 1 {
		if e&1 != 0 {
			r = gfMulSlow(r, b)
		}
		b = gfMulSlow(b, b)
	}
	return r
}

func evalPoly(coef []byte, x byte) byte {
	var y byte
	for i := len(coef) - 1; i >= 0; i-- {
		y = gfMulSlow(y, x) ^ coef[i]
	}
	return y
}

// SplitSecret splits secret into n shares, any k of which recover it. 2 <= k <= n <= 255.
func SplitSecret(secret []byte, n, k int) ([]string, error) {
	if k < 2 || n < k || n > 255 {
		return nil, errors.New("need 2 <= threshold <= shares <= 255")
	}
	if len(secret) == 0 {
		return nil, errors.New("empty secret")
	}
	chk := sha256.Sum256(secret)
	payload := append(append([]byte(nil), chk[:4]...), secret...)
	ys := make([][]byte, n)
	for i := range ys {
		ys[i] = make([]byte, len(payload))
	}
	coef := make([]byte, k)
	for pos, s := range payload {
		coef[0] = s
		if _, err := rand.Read(coef[1:]); err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			ys[i][pos] = evalPoly(coef, byte(i+1))
		}
	}
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("LSS1.%d.%d.%s", k, i+1, base64.RawStdEncoding.EncodeToString(ys[i]))
	}
	return out, nil
}

// CombineShares recovers the secret from at least k distinct shares.
func CombineShares(shares []string) ([]byte, error) {
	type sh struct {
		x byte
		y []byte
	}
	var parts []sh
	k := 0
	seen := map[byte]bool{}
	for _, s := range shares {
		f := strings.Split(strings.TrimSpace(s), ".")
		if len(f) != 4 || f[0] != "LSS1" {
			return nil, errors.New("not a lockswap share")
		}
		kk, err1 := strconv.Atoi(f[1])
		xx, err2 := strconv.Atoi(f[2])
		y, err3 := base64.RawStdEncoding.DecodeString(f[3])
		if err1 != nil || err2 != nil || err3 != nil || xx < 1 || xx > 255 || len(y) < 5 {
			return nil, errors.New("corrupt share")
		}
		if k != 0 && kk != k {
			return nil, errors.New("shares come from different splits")
		}
		k = kk
		if seen[byte(xx)] {
			continue
		}
		seen[byte(xx)] = true
		if len(parts) > 0 && len(parts[0].y) != len(y) {
			return nil, errors.New("shares have different lengths")
		}
		parts = append(parts, sh{byte(xx), y})
	}
	if len(parts) < k || k == 0 {
		return nil, fmt.Errorf("need %d distinct shares, got %d", k, len(parts))
	}
	parts = parts[:k]
	payload := make([]byte, len(parts[0].y))
	for pos := range payload {
		var acc byte
		for i, pi := range parts {
			num, den := byte(1), byte(1)
			for j, pj := range parts {
				if i == j {
					continue
				}
				num = gfMulSlow(num, pj.x)
				den = gfMulSlow(den, pi.x^pj.x)
			}
			acc ^= gfMulSlow(pi.y[pos], gfMulSlow(num, gfInv(den)))
		}
		payload[pos] = acc
	}
	secret := payload[4:]
	chk := sha256.Sum256(secret)
	if string(chk[:4]) != string(payload[:4]) {
		return nil, errors.New("shares do not reconstruct a valid secret (wrong, mixed or corrupted shares)")
	}
	return secret, nil
}
