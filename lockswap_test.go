package lockswap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func encFile(t *testing.T, path string, data []byte, pub *KeyFile, alg string) {
	t.Helper()
	n, _ := dekSize(alg)
	dek := make([]byte, n)
	rand.Read(dek)
	tg := &Target{Pubs: []*KeyFile{pub}}
	rs, err := tg.recipients(dek)
	if err != nil {
		t.Fatal(err)
	}
	p, raw, _ := newParams(alg)
	var b bytes.Buffer
	writeHeader(&b, raw, rs)
	if err := encryptStream(&b, bytes.NewReader(data), dek, p, raw); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, b.Bytes(), 0o600)
}

func readPlain(t *testing.T, path string, k *KeyFile) []byte {
	t.Helper()
	f, _ := os.Open(path)
	defer f.Close()
	h, err := readHeader(f)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := (&Unlocker{Keys: []*KeyFile{k}}).unlock(h.Recips)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := decryptStream(&b, f, dek, h.Params, h.ParamsRaw); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestMigrateRSAToHybrid(t *testing.T) {
	old, _ := GenerateKey(TypeRSA, 2048)
	nw, _ := GenerateKey(TypeHybrid, 0)
	dir := t.TempDir()
	sizes := []int{0, 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 7}
	want := map[string][]byte{}
	for i, n := range sizes {
		d := make([]byte, n)
		rand.Read(d)
		p := filepath.Join(dir, "sub", string(rune('a'+i)))
		os.MkdirAll(filepath.Dir(p), 0o755)
		encFile(t, p, d, old.PublicOnly(), DataAES128)
		want[p] = d
	}
	os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("hi"), 0o644)
	o := &Options{
		Old:    &Unlocker{Keys: []*KeyFile{old}},
		Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}},
		Verify: &Unlocker{Keys: []*KeyFile{nw}}, DataAlg: DataAES256, Src: dir,
	}
	rs, err := walk(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Status != "migrated-verified" && r.Status != "skipped-not-lockswap" {
			t.Fatalf("%+v", r)
		}
	}
	for p, d := range want {
		if !bytes.Equal(readPlain(t, p, nw), d) {
			t.Fatalf("mismatch %s", p)
		}
	}
	// second run is a no-op
	rs, _ = walk(o)
	for _, r := range rs {
		if r.Status == "migrated-verified" {
			t.Fatal("not idempotent")
		}
	}
}

func TestRewrapKeepsDataAndOldKeyFails(t *testing.T) {
	old, _ := GenerateKey(TypeRSA, 2048)
	nw, _ := GenerateKey(TypeHybrid, 0)
	p := filepath.Join(t.TempDir(), "f")
	encFile(t, p, []byte("secret"), old.PublicOnly(), DataAES256)
	before, _ := os.ReadFile(p)
	o := &Options{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}}, Src: p}
	if r := migrateFile(p, p, o); r.Status != "migrated-unverified" {
		t.Fatalf("%+v", r)
	}
	after, _ := os.ReadFile(p)
	if bytes.Equal(before, after) {
		t.Fatal("file unchanged")
	}
	f, _ := os.Open(p)
	h, _ := readHeader(f)
	if _, err := (&Unlocker{Keys: []*KeyFile{old}}).unlock(h.Recips); err == nil {
		t.Fatal("old key still opens file")
	}
}

func TestTamperAndTruncate(t *testing.T) {
	k, _ := GenerateKey(TypeHybrid, 0)
	p := filepath.Join(t.TempDir(), "f")
	d := make([]byte, 3*ChunkSize)
	encFile(t, p, d, k.PublicOnly(), DataAES256)
	b, _ := os.ReadFile(p)
	// truncate at a chunk boundary
	f, _ := os.Open(p)
	h, _ := readHeader(f)
	off, _ := f.Seek(0, 1)
	f.Close()
	cut := append([]byte{}, b[:int(off)+4+ChunkSize+16]...)
	os.WriteFile(p, cut, 0o600)
	fo, _ := os.Open(p)
	h, _ = readHeader(fo)
	dek, _ := (&Unlocker{Keys: []*KeyFile{k}}).unlock(h.Recips)
	if err := decryptStream(&bytes.Buffer{}, fo, dek, h.Params, h.ParamsRaw); err == nil {
		t.Fatal("truncation not detected")
	}
	b[len(b)-5] ^= 1
	os.WriteFile(p, b, 0o600)
	fo, _ = os.Open(p)
	h, _ = readHeader(fo)
	if err := decryptStream(&bytes.Buffer{}, fo, dek, h.Params, h.ParamsRaw); err == nil {
		t.Fatal("tamper not detected")
	}
}

func TestPassphraseLegacy(t *testing.T) {
	nw, _ := GenerateKey(TypeHybrid, 0)
	dek := make([]byte, 32)
	rand.Read(dek)
	r, _ := wrapPass("old pass", dek)
	got, err := (&Unlocker{Pass: "old pass"}).unlock([]Recipient{r})
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatal("pass unwrap")
	}
	_ = nw
}

func TestStagedLifecycleAndConflict(t *testing.T) {
	old, _ := GenerateKey(TypeRSA, 2048)
	nw, _ := GenerateKey(TypeHybrid, 0)
	root := t.TempDir()
	src, stg, st := filepath.Join(root, "src"), filepath.Join(root, "stg"), filepath.Join(root, "st.json")
	os.MkdirAll(src, 0o755)
	d := make([]byte, 100000)
	rand.Read(d)
	encFile(t, filepath.Join(src, "a"), d, old.PublicOnly(), DataAES128)
	encFile(t, filepath.Join(src, "b"), d, old.PublicOnly(), DataAES256)
	s, _ := loadState(st, src, stg)
	so := &StageOpts{
		Opts:   &Options{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}}, DataAlg: DataAES256, Src: src},
		Verify: &Unlocker{Keys: []*KeyFile{nw}}, Alg: DataAES256,
	}
	if err := runStage(s, st, so); err != nil {
		t.Fatal(err)
	}
	if s.Entries["a"].Status != "staged-verified" || s.Entries["b"].Status != "staged-verified" {
		t.Fatalf("%+v", stateSummary(s))
	}
	// source changes after staging -> conflict, never overwritten
	encFile(t, filepath.Join(src, "b"), []byte("changed"), old.PublicOnly(), DataAES256)
	// simulate crash/resume: reload state from disk
	s, _ = loadState(st, src, stg)
	runCutover(s, st)
	if s.Entries["a"].Status != "cutover-done" || s.Entries["b"].Status != "conflict-src-changed" {
		t.Fatalf("%+v", stateSummary(s))
	}
	if !bytes.Equal(readPlain(t, filepath.Join(src, "a"), nw), d) {
		t.Fatal("cutover data wrong")
	}
	// purge refuses when the live file was altered
	os.WriteFile(filepath.Join(src, "a"), []byte("garbage"), 0o600)
	rs, _ := runPurge(s, st, so.Verify, true)
	if len(rs) != 1 || rs[0].Status != "refused-live-file-differs" {
		t.Fatalf("%+v", rs)
	}
	if _, err := os.Stat(filepath.Join(src, "a.legacy")); err != nil {
		t.Fatal("legacy copy must survive a refused purge")
	}
}

func TestConvertOpenSSLPBKDF2(t *testing.T) {
	nw, _ := GenerateKey(TypeHybrid, 0)
	dir := t.TempDir()
	salt := []byte("12345678")
	kv, _ := pbkdf2.Key(sha256.New, "pw", salt, 10000, 48)
	pt := []byte("legacy secret data")
	pad := 16 - len(pt)%16
	padded := append(append([]byte{}, pt...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	b, _ := aes.NewCipher(kv[:32])
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(b, kv[32:48]).CryptBlocks(ct, padded)
	in := filepath.Join(dir, "in")
	os.WriteFile(in, append(append([]byte("Salted__"), salt...), ct...), 0o600)
	l := &Legacy{Format: FmtOpenSSLPBKDF, Pass: "pw"}
	out := filepath.Join(dir, "out")
	r := convertFile(in, out, l, &Target{Pubs: []*KeyFile{nw.PublicOnly()}}, DataAES256, &Unlocker{Keys: []*KeyFile{nw}}, false)
	if r.Status != "converted-verified" {
		t.Fatalf("%+v", r)
	}
	if !bytes.Equal(readPlain(t, out, nw), pt) {
		t.Fatal("mismatch")
	}
	l.Pass = "wrong"
	if r := convertFile(in, out+"2", l, &Target{Pubs: []*KeyFile{nw.PublicOnly()}}, DataAES256, nil, false); r.Status != "failed-decode" {
		t.Fatalf("wrong passphrase accepted: %+v", r)
	}
}

func FuzzReadHeader(f *testing.F) {
	f.Add(append([]byte("LSWP\x01"), 0, 0, 0, 2, '{', '}', 0, 0, 0, 2, '[', ']'))
	f.Fuzz(func(t *testing.T, b []byte) { readHeader(bytes.NewReader(b)) })
}
