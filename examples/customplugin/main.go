// Example: extend lockswap with your own data cipher and legacy format, then use them.
//
//	go run ./examples/customplugin
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"fmt"
	"log"

	ls "github.com/Mohamed2007Sarhan/lockswap"
)

// aes192 is a data cipher plugin. Any AEAD with a 12 byte nonce works.
type aes192 struct{}

func (aes192) Name() string      { return "aes-192-gcm" }
func (aes192) KeySize() int      { return 24 }
func (aes192) SecurityBits() int { return 192 }
func (aes192) New(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func main() {
	// 1. Register plugins once, e.g. in an init func.
	if err := ls.RegisterCipher(aes192{}); err != nil {
		log.Fatal(err)
	}
	// A legacy format is just "bytes in, plaintext out".
	err := ls.RegisterFormat(ls.FormatFunc("base64-text", func(b []byte, _ ls.LegacyOptions) ([]byte, error) {
		return base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	}))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("ciphers:", ls.Ciphers(), "formats:", ls.Formats())

	// 2. Use them like built-ins.
	key, _ := ls.GenerateKey(ls.TypeHybrid, 0)
	e := &ls.Engine{
		DataAlg: "aes-192-gcm",
		Target:  &ls.Target{Pubs: []*ls.KeyFile{key.PublicOnly()}},
		Old:     &ls.Unlocker{Keys: []*ls.KeyFile{key}},
	}
	var locked, plain bytes.Buffer
	if err := e.Encrypt(&locked, bytes.NewReader([]byte("custom cipher works"))); err != nil {
		log.Fatal(err)
	}
	if err := e.Decrypt(&plain, &locked); err != nil {
		log.Fatal(err)
	}
	fmt.Println(plain.String())
}
