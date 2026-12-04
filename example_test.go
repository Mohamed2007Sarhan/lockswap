package lockswap_test

import (
	"bytes"
	"fmt"

	ls "github.com/Mohamed2007Sarhan/lockswap"
)

// Lock data to a post-quantum key, then open it again.
func Example() {
	key, _ := ls.GenerateKey(ls.TypeHybrid, 0)
	e := &ls.Engine{
		Target: &ls.Target{Pubs: []*ls.KeyFile{key.PublicOnly()}},
		Old:    &ls.Unlocker{Keys: []*ls.KeyFile{key}},
	}
	var locked, plain bytes.Buffer
	_ = e.Encrypt(&locked, bytes.NewReader([]byte("hello")))
	_ = e.Decrypt(&plain, &locked)
	fmt.Println(plain.String())
	// Output: hello
}

// Inspect the locks of a file and see which ones a quantum computer breaks.
func ExampleInspect() {
	rsa, _ := ls.GenerateKey(ls.TypeRSA, 2048)
	e := &ls.Engine{Target: &ls.Target{Pubs: []*ls.KeyFile{rsa.PublicOnly()}}}
	var b bytes.Buffer
	_ = e.Encrypt(&b, bytes.NewReader([]byte("x")))
	info, _ := ls.Inspect(&b)
	fmt.Println(info.DataCipher, info.Locks[0].Alg, "quantum-safe:", info.Locks[0].QuantumSafe)
	// Output: aes-256-gcm rsa-oaep-sha256 quantum-safe: false
}
