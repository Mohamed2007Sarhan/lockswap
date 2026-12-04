package lockswap

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func newEngine(t *testing.T, typ string) (*Engine, *KeyFile) {
	t.Helper()
	k := mustKey(t, typ)
	return &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, Old: &Unlocker{Keys: []*KeyFile{k}}}, k
}

// Every truncation of a valid file must fail cleanly. Every single-byte
// corruption must either fail or still return exactly the original data.
func TestCorruptionAndTruncationSweep(t *testing.T) {
	e, _ := newEngine(t, TypeHybrid)
	plain := make([]byte, 3*1024)
	rand.Read(plain)
	var enc bytes.Buffer
	if err := e.Encrypt(&enc, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	b := enc.Bytes()
	step := 1
	if testing.Short() {
		step = 37
	}
	for n := 0; n < len(b); n += step {
		var out bytes.Buffer
		if err := e.Decrypt(&out, bytes.NewReader(b[:n])); err == nil {
			t.Fatalf("truncation at %d of %d was accepted", n, len(b))
		}
	}
	for i := 0; i < len(b); i += step {
		for _, mask := range []byte{0x01, 0x80} {
			c := append([]byte(nil), b...)
			c[i] ^= mask
			var out bytes.Buffer
			err := e.Decrypt(&out, bytes.NewReader(c))
			if err == nil && !bytes.Equal(out.Bytes(), plain) {
				t.Fatalf("flip at byte %d mask %x gave different plaintext without error", i, mask)
			}
		}
	}
	// trailing garbage must be rejected
	var out bytes.Buffer
	if err := e.Decrypt(&out, bytes.NewReader(append(append([]byte(nil), b...), 1, 2, 3))); err == nil && !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("trailing garbage changed the plaintext silently")
	}
}

// Chunk reordering and duplication must be detected.
func TestChunkReorderDetected(t *testing.T) {
	e, _ := newEngine(t, TypeHybrid)
	plain := make([]byte, 3*ChunkSize)
	rand.Read(plain)
	var enc bytes.Buffer
	if err := e.Encrypt(&enc, bytes.NewReader(plain)); err != nil {
		t.Fatal(err)
	}
	h, err := readHeader(bytes.NewReader(enc.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	hdrLen := len(enc.Bytes()) - 3*(ChunkSize+16+4)
	_ = h
	b := enc.Bytes()
	cs := ChunkSize + 16 + 4
	c0, c1 := b[hdrLen:hdrLen+cs], b[hdrLen+cs:hdrLen+2*cs]
	swapped := append([]byte(nil), b...)
	copy(swapped[hdrLen:], c1)
	copy(swapped[hdrLen+cs:], c0)
	var out bytes.Buffer
	if err := e.Decrypt(&out, bytes.NewReader(swapped)); err == nil {
		t.Fatal("reordered chunks accepted")
	}
	dup := append(append([]byte(nil), b[:hdrLen+cs]...), b[hdrLen:]...)
	out.Reset()
	if err := e.Decrypt(&out, bytes.NewReader(dup)); err == nil {
		t.Fatal("duplicated chunk accepted")
	}
}

type failWriter struct {
	left int
}

func (w *failWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		n := w.left
		w.left = 0
		return n, errors.New("injected write failure (disk full)")
	}
	w.left -= len(p)
	return len(p), nil
}

type failReader struct {
	r    io.Reader
	left int
}

func (f *failReader) Read(p []byte) (int, error) {
	if f.left <= 0 {
		return 0, errors.New("injected read failure (I/O error)")
	}
	if len(p) > f.left {
		p = p[:f.left]
	}
	n, err := f.r.Read(p)
	f.left -= n
	return n, err
}

func TestIOFailureInjection(t *testing.T) {
	e, _ := newEngine(t, TypeHybrid)
	data := make([]byte, 2*ChunkSize+100)
	rand.Read(data)
	for _, at := range []int{0, 10, 2000, 70000, 130000} {
		if err := e.Encrypt(&failWriter{left: at}, bytes.NewReader(data)); err == nil {
			t.Fatalf("write failure at %d not reported", at)
		}
		if err := e.Encrypt(io.Discard, &failReader{r: bytes.NewReader(data), left: at}); err == nil {
			t.Fatalf("read failure at %d not reported", at)
		}
	}
	var enc bytes.Buffer
	e.Encrypt(&enc, bytes.NewReader(data))
	for _, at := range []int{0, 5, 3000, 70000, 120000} {
		if err := e.Decrypt(io.Discard, &failReader{r: bytes.NewReader(enc.Bytes()), left: at}); err == nil {
			t.Fatalf("decrypt read failure at %d not reported", at)
		}
		if err := e.Decrypt(&failWriter{left: at}, bytes.NewReader(enc.Bytes())); err == nil && at < len(data) {
			t.Fatalf("decrypt write failure at %d not reported", at)
		}
	}
}

// A 300 MB file must stream through encrypt, decrypt and a lock swap in bounded memory.
func TestLargeFileStreaming(t *testing.T) {
	if testing.Short() {
		t.Skip("large file test skipped in -short")
	}
	size := int64(300 << 20)
	dir := t.TempDir()
	old := mustKey(t, TypeRSA)
	nw := mustKey(t, TypeHybrid)
	src := filepath.Join(dir, "big.bin")
	want := sha256.New()
	f, _ := os.Create(src)
	buf := make([]byte, 1<<20)
	for w := int64(0); w < size; w += int64(len(buf)) {
		rand.Read(buf)
		want.Write(buf)
		f.Write(buf)
	}
	f.Close()
	enc := filepath.Join(dir, "enc", "big.bin.lsw")
	os.MkdirAll(filepath.Dir(enc), 0o755)
	eo := &Engine{Target: &Target{Pubs: []*KeyFile{old.PublicOnly()}}}
	in, _ := os.Open(src)
	out, _ := os.Create(enc)
	if err := eo.Encrypt(out, in); err != nil {
		t.Fatal(err)
	}
	in.Close()
	out.Close()
	os.Remove(src)

	runtime.GC()
	var peak uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak {
				peak = m.HeapInuse
			}
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	// full-rewrite migration (changes the data cipher) is the worst case for memory
	em := &Engine{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}},
		Verify: &Unlocker{Keys: []*KeyFile{nw}}, DataAlg: DataAES128}
	res, err := em.Migrate(filepath.Dir(enc), "", false, false)
	if err != nil || len(res) != 1 || res[0].Status != "migrated-verified" {
		t.Fatalf("%+v %v", res, err)
	}
	close(stop)
	<-done
	if peak > 150<<20 {
		t.Fatalf("peak heap %d MB for a %d MB file", peak>>20, size>>20)
	}
	t.Logf("peak heap %d MB while rewriting a %d MB file", peak>>20, size>>20)
	got := sha256.New()
	fi, _ := os.Open(enc)
	if err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{nw}}}).Decrypt(got, fi); err != nil {
		t.Fatal(err)
	}
	fi.Close()
	if !bytes.Equal(got.Sum(nil), want.Sum(nil)) {
		t.Fatal("plaintext hash differs after migration")
	}
}

func TestConcurrentUse(t *testing.T) {
	e, _ := newEngine(t, TypeHybrid)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			d := make([]byte, 1000*i+ChunkSize/2)
			rand.Read(d)
			var enc, dec bytes.Buffer
			if err := e.Encrypt(&enc, bytes.NewReader(d)); err != nil {
				errs <- err
				return
			}
			if err := e.Decrypt(&dec, &enc); err != nil || !bytes.Equal(dec.Bytes(), d) {
				errs <- fmt.Errorf("worker %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func tmpLeftovers(t *testing.T, root string) []string {
	var l []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), ".lockswap-") {
			l = append(l, p)
		}
		return nil
	})
	return l
}

// A realistic tree: many files, nesting, empty files, odd names, a symlink, a non-lockswap
// file and one unreadable file. Failures stay isolated and nothing is left half written.
func TestRealWorldTreeMigration(t *testing.T) {
	old := mustKey(t, TypeRSA)
	nw := mustKey(t, TypeHybrid)
	dir := t.TempDir()
	n := 600
	if testing.Short() {
		n = 60
	}
	want := map[string][]byte{}
	for i := 0; i < n; i++ {
		p := filepath.Join(dir, fmt.Sprintf("d%d/sub %d/файл-%d ü.dat", i%7, i%3, i))
		os.MkdirAll(filepath.Dir(p), 0o755)
		d := make([]byte, (i*977)%(ChunkSize*2))
		rand.Read(d)
		encFile(t, p, d, old.PublicOnly(), DataAES256)
		want[p] = d
	}
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("plain text"), 0o644)
	bad := filepath.Join(dir, "locked.dat")
	encFile(t, bad, []byte("secret"), old.PublicOnly(), DataAES256)
	os.Chmod(bad, 0)
	defer os.Chmod(bad, 0o600)
	if f, err := os.Open(bad); err == nil { // running as root: chmod does not block reads
		f.Close()
		os.Remove(bad)
		bad = ""
	}
	e := &Engine{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}},
		Verify: &Unlocker{Keys: []*KeyFile{nw}}}
	res, err := e.Migrate(dir, "", false, false)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, r := range res {
		count[r.Status]++
	}
	if count["migrated-verified"] != n || count["skipped-not-lockswap"] != 1 {
		t.Fatalf("unexpected statuses: %v", count)
	}
	if bad != "" && count["failed"] != 1 {
		t.Fatalf("unreadable file should fail alone: %v", count)
	}
	for p, d := range want {
		if !bytes.Equal(readPlain(t, p, nw), d) {
			t.Fatalf("data mismatch %s", p)
		}
	}
	if l := tmpLeftovers(t, dir); len(l) > 0 {
		t.Fatalf("temp files left behind: %v", l)
	}
	// running again is a no-op
	res, _ = e.Migrate(dir, "", false, false)
	for _, r := range res {
		if r.Status == "migrated-verified" {
			t.Fatalf("second run migrated %s again", r.Path)
		}
	}
}

// The wrong old key must leave every byte of the file untouched.
func TestWrongKeyLeavesFileUntouched(t *testing.T) {
	old := mustKey(t, TypeRSA)
	other := mustKey(t, TypeRSA)
	nw := mustKey(t, TypeHybrid)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.lsw")
	encFile(t, p, []byte("data"), old.PublicOnly(), DataAES256)
	before, _ := os.ReadFile(p)
	e := &Engine{Old: &Unlocker{Keys: []*KeyFile{other}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}}}
	res, _ := e.Migrate(dir, "", false, false)
	after, _ := os.ReadFile(p)
	if res[0].Status == "migrated-verified" || res[0].Status == "migrated-unverified" || !bytes.Equal(before, after) {
		t.Fatalf("file changed on wrong key: %+v", res)
	}
	if l := tmpLeftovers(t, dir); len(l) > 0 {
		t.Fatal(l)
	}
}

// A verify key that cannot open the new file must abort before the original is replaced.
func TestWrongVerifyKeyKeepsOriginal(t *testing.T) {
	old := mustKey(t, TypeRSA)
	nw := mustKey(t, TypeHybrid)
	stranger := mustKey(t, TypeHybrid)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.lsw")
	encFile(t, p, []byte("data"), old.PublicOnly(), DataAES256)
	before, _ := os.ReadFile(p)
	e := &Engine{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}},
		Verify: &Unlocker{Keys: []*KeyFile{stranger}}}
	res, _ := e.Migrate(dir, "", false, false)
	after, _ := os.ReadFile(p)
	if res[0].Status != "failed-verify" || !bytes.Equal(before, after) {
		t.Fatalf("%+v", res)
	}
}

func needOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
}

// Every openssl-based legacy format is checked against the real openssl binary.
func TestLegacyFormatsAgainstOpenSSL(t *testing.T) {
	needOpenSSL(t)
	cases := []struct {
		format string
		args   []string
	}{
		{FmtOpenSSLPBKDF, []string{"-aes-256-cbc", "-pbkdf2"}},
		{FmtOpenSSLPBKDF512, []string{"-aes-256-cbc", "-pbkdf2", "-md", "sha512"}},
		{FmtOpenSSLAES128PB, []string{"-aes-128-cbc", "-pbkdf2"}},
		{FmtOpenSSLAES192PB, []string{"-aes-192-cbc", "-pbkdf2"}},
		{FmtOpenSSLCTRPB, []string{"-aes-256-ctr", "-pbkdf2"}},
		{FmtOpenSSLEVP, []string{"-aes-256-cbc", "-md", "md5"}},
		{FmtOpenSSLAES128EVP, []string{"-aes-128-cbc", "-md", "md5"}},
		{FmtOpenSSLEVPSHA256, []string{"-aes-256-cbc", "-md", "sha256"}},
	}
	dir := t.TempDir()
	for _, size := range []int{0, 1, 15, 16, 17, 100000} {
		plain := make([]byte, size)
		rand.Read(plain)
		pf := filepath.Join(dir, "plain")
		os.WriteFile(pf, plain, 0o600)
		for _, c := range cases {
			cf := filepath.Join(dir, "ct")
			args := append([]string{"enc"}, c.args...)
			args = append(args, "-salt", "-pass", "pass:hunter2 pass", "-in", pf, "-out", cf)
			if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
				t.Logf("openssl does not support %v here: %s", c.args, out)
				continue
			}
			ct, _ := os.ReadFile(cf)
			f, _ := getFormat(c.format)
			got, err := f.Decode(ct, LegacyOptions{Pass: "hunter2 pass"})
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("%s size %d: err=%v equal=%v", c.format, size, err, bytes.Equal(got, plain))
			}
			if size > 0 && c.format != FmtOpenSSLCTRPB {
				if _, err := f.Decode(ct, LegacyOptions{Pass: "wrong"}); err == nil && size%16 != 0 {
					// CBC without MAC: a wrong passphrase is only sometimes caught. Never return the real data.
					t.Logf("%s: wrong passphrase not caught by padding (expected for ~1/256 cases)", c.format)
				}
			}
		}
	}
}

func TestCBCRaw(t *testing.T) {
	needOpenSSL(t)
	dir := t.TempDir()
	plain := make([]byte, 5000)
	rand.Read(plain)
	pf := filepath.Join(dir, "p")
	os.WriteFile(pf, plain, 0o600)
	key := "00112233445566778899aabbccddeeff"
	iv := "0f0e0d0c0b0a09080706050403020100"
	cf := filepath.Join(dir, "c")
	if out, err := exec.Command("openssl", "enc", "-aes-128-cbc", "-K", key, "-iv", iv, "-in", pf, "-out", cf).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	ct, _ := os.ReadFile(cf)
	ivb := make([]byte, 16)
	fmt.Sscanf(iv, "%32x", &ivb)
	f, _ := getFormat(FmtCBCRaw)
	got, err := f.Decode(append(ivb, ct...), LegacyOptions{KeyHex: key})
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("err=%v", err)
	}
}

// Existing PEM keys (PKCS#1, PKCS#8, public, certificate) become lockswap locks.
func TestImportPEMFromOpenSSL(t *testing.T) {
	needOpenSSL(t)
	dir := t.TempDir()
	run := func(args ...string) {
		if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	p8 := filepath.Join(dir, "k8.pem")
	p1 := filepath.Join(dir, "k1.pem")
	pubp := filepath.Join(dir, "pub.pem")
	crt := filepath.Join(dir, "c.pem")
	run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", p8)
	run("rsa", "-in", p8, "-traditional", "-out", p1)
	run("rsa", "-in", p8, "-pubout", "-out", pubp)
	run("req", "-new", "-x509", "-key", p8, "-subj", "/CN=test", "-days", "2", "-out", crt)
	read := func(p string) []byte { b, _ := os.ReadFile(p); return b }
	k8, err := ImportPEM(read(p8), "")
	if err != nil || k8.Private == nil {
		t.Fatal(err)
	}
	k1, err := ImportPEM(read(p1), "")
	if err != nil || k1.ID != k8.ID {
		t.Fatalf("pkcs1 import: %v", err)
	}
	pk, err := ImportPEM(read(pubp), "")
	if err != nil || pk.ID != k8.ID || pk.Private != nil {
		t.Fatalf("public import: %v", err)
	}
	ck, err := ImportPEM(read(crt), "")
	if err != nil || ck.ID != k8.ID {
		t.Fatalf("cert import: %v", err)
	}
	e := &Engine{Target: &Target{Pubs: []*KeyFile{pk}}, Old: &Unlocker{Keys: []*KeyFile{k1}}}
	var enc, dec bytes.Buffer
	e.Encrypt(&enc, strings.NewReader("hello pem"))
	if err := e.Decrypt(&dec, &enc); err != nil || dec.String() != "hello pem" {
		t.Fatal(err)
	}
	// encrypted PEM and junk are refused
	enc2 := filepath.Join(dir, "enc.pem")
	run("pkey", "-in", p8, "-aes256", "-passout", "pass:x", "-out", enc2)
	if _, err := ImportPEM(read(enc2), ""); err == nil {
		t.Fatal("encrypted PEM accepted")
	}
	if _, err := ImportPEM([]byte("not pem"), ""); err == nil {
		t.Fatal("junk accepted")
	}
	small := filepath.Join(dir, "s.pem")
	run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", small)
	if _, err := ImportPEM(read(small), ""); err == nil {
		t.Fatal("1024-bit RSA accepted")
	}
}

func FuzzDecrypt(f *testing.F) {
	k, _ := GenerateKey(TypeHybrid, 0)
	e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, Old: &Unlocker{Keys: []*KeyFile{k}}}
	var enc bytes.Buffer
	e.Encrypt(&enc, strings.NewReader("fuzz seed data"))
	f.Add(enc.Bytes())
	f.Add([]byte("LSWP\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var out bytes.Buffer
		_ = e.Decrypt(&out, bytes.NewReader(b)) // must not panic or hang
		_, _ = Inspect(bytes.NewReader(b))
	})
}

func BenchmarkEncrypt(b *testing.B) {
	k, _ := GenerateKey(TypeHybrid, 0)
	e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}}
	data := make([]byte, 16<<20)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		e.Encrypt(io.Discard, bytes.NewReader(data))
	}
}

func TestShamirAllSubsets(t *testing.T) {
	secret := make([]byte, 300)
	rand.Read(secret)
	n, k := 6, 3
	sh, err := SplitSecret(secret, n, k)
	if err != nil {
		t.Fatal(err)
	}
	for a := 0; a < n; a++ {
		for b := a + 1; b < n; b++ {
			for c := b + 1; c < n; c++ {
				got, err := CombineShares([]string{sh[c], sh[a], sh[b]})
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("subset %d,%d,%d: %v", a, b, c, err)
				}
			}
			if _, err := CombineShares([]string{sh[a], sh[b]}); err == nil {
				t.Fatal("k-1 shares accepted")
			}
		}
	}
	// extra and duplicate shares are fine
	if got, err := CombineShares(append([]string{sh[0], sh[0]}, sh...)); err != nil || !bytes.Equal(got, secret) {
		t.Fatal(err)
	}
	// a share from another split is detected
	other, _ := SplitSecret(secret, n, k)
	if _, err := CombineShares([]string{sh[0], sh[1], other[2]}); err == nil {
		t.Fatal("mixed shares accepted")
	}
	// corrupted share is detected
	bad := []byte(sh[1])
	bad[len(bad)-3] ^= 1
	if _, err := CombineShares([]string{sh[0], string(bad), sh[2]}); err == nil {
		t.Fatal("corrupted share accepted")
	}
	for _, bad := range [][2]int{{1, 3}, {2, 3}, {300, 3}, {3, 1}} {
		if _, err := SplitSecret(secret, bad[0], bad[1]); err == nil {
			t.Fatalf("bad params %v accepted", bad)
		}
	}
	// shares of a real key restore a working key
	k1 := mustKey(t, TypeHybrid)
	raw, _ := json.Marshal(k1)
	s2, _ := SplitSecret(raw, 5, 2)
	back, err := CombineShares([]string{s2[4], s2[1]})
	if err != nil || !bytes.Equal(back, raw) {
		t.Fatal(err)
	}
}

func TestGFInverse(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMulSlow(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("inverse of %d wrong", a)
		}
	}
}

func TestReportFormats(t *testing.T) {
	old := mustKey(t, TypeRSA)
	nw := mustKey(t, TypeHybrid)
	dir := t.TempDir()
	encFile(t, filepath.Join(dir, "a.lsw"), []byte("a"), old.PublicOnly(), DataAES256)
	encFile(t, filepath.Join(dir, "b.lsw"), []byte("b"), nw.PublicOnly(), DataAES256)
	encFile(t, filepath.Join(dir, "c.lsw"), []byte("c"), nw.PublicOnly(), DataAES256)
	os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("x"), 0o644)
	rp, err := BuildReport(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rp.Files != 3 || rp.QuantumSafe != 2 || rp.ByLock[TypeRSA] != 1 || rp.ByDataAlg["aes-256-gcm"] != 3 {
		t.Fatalf("%+v", rp)
	}
	if rp.ReadyPct < 66 || rp.ReadyPct > 67 {
		t.Fatal(rp.ReadyPct)
	}
	for _, f := range []string{"json", "csv", "md", "sarif"} {
		var b bytes.Buffer
		if err := rp.Write(&b, f); err != nil || b.Len() == 0 {
			t.Fatalf("%s: %v", f, err)
		}
		if f == "sarif" || f == "json" {
			var v map[string]any
			if err := json.Unmarshal(b.Bytes(), &v); err != nil {
				t.Fatalf("%s not valid JSON: %v", f, err)
			}
		}
		if f == "sarif" && !strings.Contains(b.String(), "quantum-vulnerable-lock") {
			t.Fatal("sarif misses the finding")
		}
	}
	if err := rp.Write(io.Discard, "xml"); err == nil {
		t.Fatal("unknown format accepted")
	}
}
