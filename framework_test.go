package lockswap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustKey(t *testing.T, typ string) *KeyFile {
	t.Helper()
	bits := 0
	if typ == TypeRSA {
		bits = 2048
	}
	k, err := GenerateKey(typ, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEngineRoundTrip(t *testing.T) {
	k := mustKey(t, TypeHybrid)
	for _, n := range []int{0, 1, ChunkSize, 2*ChunkSize + 5} {
		d := make([]byte, n)
		rand.Read(d)
		var enc, dec bytes.Buffer
		e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, Old: &Unlocker{Keys: []*KeyFile{k}}}
		if err := e.Encrypt(&enc, bytes.NewReader(d)); err != nil {
			t.Fatal(err)
		}
		info, err := Inspect(bytes.NewReader(enc.Bytes()))
		if err != nil || len(info.Locks) != 1 || !info.Locks[0].QuantumSafe {
			t.Fatalf("%+v %v", info, err)
		}
		if err := e.Decrypt(&dec, &enc); err != nil || !bytes.Equal(dec.Bytes(), d) {
			t.Fatalf("n=%d err=%v", n, err)
		}
	}
}

type aes192 struct{}

func (aes192) Name() string      { return "test-aes-192-gcm" }
func (aes192) KeySize() int      { return 24 }
func (aes192) SecurityBits() int { return 192 }
func (aes192) New(k []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

type badNonce struct{ aes192 }

func (badNonce) Name() string { return "test-bad-nonce" }
func (badNonce) New(k []byte) (cipher.AEAD, error) {
	b, _ := aes.NewCipher(k)
	return cipher.NewGCMWithNonceSize(b, 16)
}

func TestCipherPlugin(t *testing.T) {
	if err := RegisterCipher(aes192{}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterCipher(aes192{}); err == nil {
		t.Fatal("duplicate registration must fail")
	}
	if err := RegisterCipher(badNonce{}); err == nil {
		t.Fatal("non-12-byte nonce must be refused")
	}
	k := mustKey(t, TypeHybrid)
	e := &Engine{DataAlg: "test-aes-192-gcm", Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, Old: &Unlocker{Keys: []*KeyFile{k}}}
	var enc, dec bytes.Buffer
	if err := e.Encrypt(&enc, strings.NewReader("plugin data")); err != nil {
		t.Fatal(err)
	}
	if err := e.Decrypt(&dec, &enc); err != nil || dec.String() != "plugin data" {
		t.Fatal(err, dec.String())
	}
}

func TestFormatPlugin(t *testing.T) {
	err := RegisterFormat(FormatFunc("test-reverse", func(b []byte, _ LegacyOptions) ([]byte, error) {
		o := make([]byte, len(b))
		for i := range b {
			o[len(b)-1-i] = b[i]
		}
		return o, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.rev"), []byte("olleh"), 0o644)
	k := mustKey(t, TypeHybrid)
	e := &Engine{Target: &Target{Pubs: []*KeyFile{k.PublicOnly()}}, Verify: &Unlocker{Keys: []*KeyFile{k}},
		Legacy: &Legacy{Format: "test-reverse"}}
	rs, err := e.Convert(dir, filepath.Join(dir, "out"), false)
	if err != nil || len(rs) != 1 || rs[0].Status != "converted-verified" {
		t.Fatalf("%+v %v", rs, err)
	}
	if got := readPlain(t, filepath.Join(dir, "out", "a.rev.lsw"), k); string(got) != "hello" {
		t.Fatal(string(got))
	}
}

type xorLock struct{}

func (xorLock) Type() string      { return "test-unsafe-xor" }
func (xorLock) QuantumSafe() bool { return false }
func (xorLock) Generate(int) (*KeyFile, error) {
	b := make([]byte, 32)
	rand.Read(b)
	return &KeyFile{Public: b, Private: b}, nil
}
func (xorLock) Wrap(p *KeyFile, dek []byte) (Recipient, error) {
	w := make([]byte, len(dek))
	for i := range dek {
		w[i] = dek[i] ^ p.Public[i]
	}
	return Recipient{Wrapped: w}, nil
}
func (xorLock) Unwrap(r Recipient, k *KeyFile) ([]byte, error) {
	d := make([]byte, len(r.Wrapped))
	for i := range d {
		d[i] = r.Wrapped[i] ^ k.Private[i]
	}
	return d, nil
}

func TestLockPluginMigrates(t *testing.T) {
	if err := RegisterLock(xorLock{}); err != nil {
		t.Fatal(err)
	}
	old := mustKey(t, "test-unsafe-xor")
	nw := mustKey(t, TypeHybrid)
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	encFile(t, p, []byte("secret"), old.PublicOnly(), DataAES256)
	rs, _ := (&Engine{}).Scan(dir)
	if rs[0].Status != "quantum-vulnerable-lock" {
		t.Fatalf("%+v", rs)
	}
	e := &Engine{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}},
		Verify: &Unlocker{Keys: []*KeyFile{nw}}}
	out, err := e.Migrate(dir, "", false, false)
	if err != nil || out[0].Status != "migrated-verified" {
		t.Fatalf("%+v %v", out, err)
	}
	if string(readPlain(t, p, nw)) != "secret" {
		t.Fatal("data lost")
	}
}

func TestUnknownLockIsFlagged(t *testing.T) {
	h := &Header{Params: Params{Alg: DataAES256}, Recips: []Recipient{{Alg: "never-registered", KeyID: "x"}}}
	if st, _ := classify(h); st != "unknown-lock" {
		t.Fatal(st)
	}
}

func TestProtectedKey(t *testing.T) {
	k := mustKey(t, TypeHybrid)
	p, err := k.Protect("correct horse")
	if err != nil || p.Private != nil || p.Enc == nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "k.json")
	SaveKey(path, p, 0o600)
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(`"private"`)) {
		t.Fatal("plain private key leaked into protected file")
	}
	if _, err := LoadKey(path, "wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	u, err := LoadKey(path, "correct horse")
	if err != nil || !bytes.Equal(u.Private, k.Private) {
		t.Fatal(err)
	}
	// without the passphrase the key cannot unlock, with a clear message
	f := filepath.Join(dir, "f")
	encFile(t, f, []byte("x"), k.PublicOnly(), DataAES256)
	np, _ := LoadKey(path, "")
	if _, err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{np}}}).VerifyFile(f); err == nil || !strings.Contains(err.Error(), "LOCKSWAP_KEY_PASSPHRASE") {
		t.Fatalf("unhelpful error: %v", err)
	}
	if _, err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{u}}}).VerifyFile(f); err != nil {
		t.Fatal(err)
	}
}

func TestChangeLocksAddRemove(t *testing.T) {
	a, b := mustKey(t, TypeRSA), mustKey(t, TypeHybrid)
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	data := make([]byte, 3*ChunkSize+1)
	rand.Read(data)
	encFile(t, p, data, a.PublicOnly(), DataAES256)
	before, _ := os.ReadFile(p)
	h0, _ := readHeader(bytes.NewReader(before))
	bodyOff := len(before) - bodyLen(t, before)

	// add
	e := &Engine{Old: &Unlocker{Keys: []*KeyFile{a}}, Target: &Target{Pubs: []*KeyFile{b.PublicOnly()}}}
	if r := e.ChangeLocks(p, nil, true); r.Status != "would-change" {
		t.Fatal(r)
	}
	if r := e.ChangeLocks(p, nil, false); r.Status != "locks-changed" {
		t.Fatal(r)
	}
	if r := e.ChangeLocks(p, nil, false); r.Status != "skipped-current" {
		t.Fatal("not idempotent", r)
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before[bodyOff:], after[len(after)-len(before[bodyOff:]):]) {
		t.Fatal("data blocks changed")
	}
	if string(readPlain(t, p, a)) != string(data) || string(readPlain(t, p, b)) != string(data) {
		t.Fatal("both keys must open the file")
	}
	// remove the RSA lock
	rm := &Engine{Old: &Unlocker{Keys: []*KeyFile{b}}}
	if r := rm.ChangeLocks(p, []string{a.ID}, false); r.Status != "locks-changed" {
		t.Fatal(r)
	}
	if _, err := (&Engine{Old: &Unlocker{Keys: []*KeyFile{a}}}).VerifyFile(p); err == nil {
		t.Fatal("removed key still opens file")
	}
	// never remove the last lock
	if r := rm.ChangeLocks(p, []string{b.ID}, false); r.Status != "refused" {
		t.Fatal(r)
	}
	_ = h0
}

func bodyLen(t *testing.T, b []byte) int {
	t.Helper()
	r := bytes.NewReader(b)
	if _, err := readHeader(r); err != nil {
		t.Fatal(err)
	}
	return r.Len()
}

func TestPolicyAudit(t *testing.T) {
	rsa, hyb := mustKey(t, TypeRSA), mustKey(t, TypeHybrid)
	dir := t.TempDir()
	encFile(t, filepath.Join(dir, "old.bin"), []byte("a"), rsa.PublicOnly(), DataAES128)
	encFile(t, filepath.Join(dir, "new.bin"), []byte("b"), hyb.PublicOnly(), DataAES256)
	os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("hi"), 0o644)
	pol := &Policy{RequireQuantumSafe: true, MinDataKeyBits: 256, ForbidPlaintext: true, ForbidLocks: []string{TypeRSA}}
	vs, err := Audit(dir, pol, nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]int{}
	for _, v := range vs {
		by[filepath.Base(v.Path)]++
		if filepath.Base(v.Path) == "new.bin" {
			t.Fatalf("compliant file flagged: %+v", v)
		}
	}
	if by["old.bin"] < 3 || by["plain.txt"] != 1 {
		t.Fatalf("%v %+v", by, vs)
	}
	// filter excludes plaintext
	vs, _ = Audit(dir, pol, &Filter{Exclude: []string{"*.txt"}})
	for _, v := range vs {
		if strings.HasSuffix(v.Path, ".txt") {
			t.Fatal("exclude ignored")
		}
	}
	if (&Policy{MinLocks: 2}).Check(&Header{Params: Params{Alg: DataAES256}, Recips: make([]Recipient, 1)})[0].Rule != "min_locks" {
		t.Fatal("min_locks")
	}
}

func TestFilter(t *testing.T) {
	f := &Filter{Include: []string{"*.dat", "keep/*"}, Exclude: []string{"*.tmp", "keep/skip*"}}
	for rel, want := range map[string]bool{"a.dat": true, "x/y/a.dat": true, "a.tmp": false, "b.txt": false, "keep/z": true, "keep/skipme": false} {
		if f.Match(rel) != want {
			t.Errorf("%s want %v", rel, want)
		}
	}
	var nilF *Filter
	if !nilF.Match("anything") {
		t.Fatal("nil filter must match all")
	}
}

func TestPlanPipelineAndRollback(t *testing.T) {
	root := t.TempDir()
	old, nw := mustKey(t, TypeRSA), mustKey(t, TypeHybrid)
	SaveKey(filepath.Join(root, "old.key.json"), old, 0o600)
	SaveKey(filepath.Join(root, "new.pub.json"), nw.PublicOnly(), 0o644)
	SaveKey(filepath.Join(root, "new.key.json"), nw, 0o600)
	data := filepath.Join(root, "data")
	os.MkdirAll(filepath.Join(data, "sub"), 0o755)
	want := map[string][]byte{}
	for _, n := range []string{"a.dat", "sub/b.dat", "skip.tmp"} {
		d := make([]byte, 1000)
		rand.Read(d)
		encFile(t, filepath.Join(data, n), d, old.PublicOnly(), DataAES128)
		want[n] = d
	}
	plan := &Plan{Src: "data", Stage: "stage", State: "state.json", OldKeys: []string{"old.key.json"},
		To: []string{"new.pub.json"}, VerifyKeys: []string{"new.key.json"}, Filter: &Filter{Exclude: []string{"*.tmp"}},
		Log: "log.jsonl", Policy: &Policy{RequireQuantumSafe: true}}
	pb, _ := json.Marshal(plan)
	pf := filepath.Join(root, "plan.json")
	os.WriteFile(pf, pb, 0o644)

	pl, err := LoadPlan(pf)
	if err != nil {
		t.Fatal(err)
	}
	vs, _ := pl.Audit()
	files := map[string]bool{}
	for _, v := range vs {
		files[v.Path] = true
	}
	if len(files) != 2 {
		t.Fatalf("pre-migration audit should flag 2 files: %+v", vs)
	}
	p, err := pl.Pipeline(Secrets{})
	if err != nil {
		t.Fatal(err)
	}
	sum, err := p.RunStage()
	if err != nil || sum["staged-verified"] != 2 {
		t.Fatalf("%v %v", sum, err)
	}
	if _, err := p.RunCutover(); err != nil {
		t.Fatal(err)
	}
	// rollback: originals come back, old key opens them again, .legacy gone
	rs, err := p.RunRollback()
	if err != nil || len(rs) != 2 {
		t.Fatalf("%+v %v", rs, err)
	}
	for n, d := range want {
		if string(readPlain(t, filepath.Join(data, n), old)) != string(d) {
			t.Fatal("rollback lost data", n)
		}
		if _, err := os.Stat(filepath.Join(data, n) + ".legacy"); err == nil {
			t.Fatal(".legacy left behind", n)
		}
	}
	// stage + cutover again, then purge
	if sum, err = p.RunStage(); err != nil || sum["staged-verified"] != 2 {
		t.Fatalf("restage: %v %v", sum, err)
	}
	p.RunCutover()
	if rs, _ := p.RunPurge(false); rs[0].Status != "would-purge" {
		t.Fatalf("%+v", rs)
	}
	if rs, _ := p.RunPurge(true); rs[0].Status != "purged" {
		t.Fatalf("%+v", rs)
	}
	// after purge there is nothing to roll back
	if rs, _ := p.RunRollback(); len(rs) != 0 {
		t.Fatalf("rolled back a purged file: %+v", rs)
	}
	for n, d := range want {
		if strings.HasSuffix(n, ".tmp") {
			continue
		}
		if string(readPlain(t, filepath.Join(data, n), nw)) != string(d) {
			t.Fatal("data lost after purge", n)
		}
	}
	if vs, _ := pl.Audit(); len(vs) != 0 {
		t.Fatalf("post-migration audit must be clean: %+v", vs)
	}
	lg, _ := os.ReadFile(filepath.Join(root, "log.jsonl"))
	if !bytes.Contains(lg, []byte("staged-verified")) {
		t.Fatal("audit log missing entries")
	}
}

func TestPlanValidation(t *testing.T) {
	bad := []string{
		`{"src":"a","stage":"b","state":"c","to":["x"],"old_keys":["y"]}`,                                     // no verify keys
		`{"src":"a","stage":"b","state":"c","to":["x"],"verify_keys":["v"]}`,                                  // no old keys or format
		`{"src":"a","stage":"b","state":"c","to":["x"],"verify_keys":["v"],"from_format":"nope"}`,             // unknown format
		`{"src":"a","stage":"b","state":"c","to":["x"],"verify_keys":["v"],"old_keys":["y"],"data_alg":"zz"}`, // unknown cipher
		`{"src":"a","stage":"b","state":"c","to":["x"],"verify_keys":["v"],"old_keys":["y"],"surprise":true}`, // unknown field
	}
	for i, b := range bad {
		f := filepath.Join(t.TempDir(), "p.json")
		os.WriteFile(f, []byte(b), 0o644)
		if _, err := LoadPlan(f); err == nil {
			t.Errorf("plan %d should be rejected", i)
		}
	}
}

func TestPipelineRefusesStageInsideSrc(t *testing.T) {
	d := t.TempDir()
	p := &Pipeline{Engine: &Engine{Verify: &Unlocker{}}, Src: d, Stage: filepath.Join(d, "stage"), StatePath: filepath.Join(d, "s.json")}
	if _, err := p.RunStage(); err == nil {
		t.Fatal("stage inside src must be refused")
	}
}

func TestDualKeepsOldLockValid(t *testing.T) {
	root := t.TempDir()
	old, nw := mustKey(t, TypeRSA), mustKey(t, TypeHybrid)
	src := filepath.Join(root, "src")
	os.MkdirAll(src, 0o755)
	encFile(t, filepath.Join(src, "f"), []byte("dual"), old.PublicOnly(), DataAES256)
	e := &Engine{Old: &Unlocker{Keys: []*KeyFile{old}}, Target: &Target{Pubs: []*KeyFile{nw.PublicOnly()}},
		Verify: &Unlocker{Keys: []*KeyFile{nw}}}
	p := &Pipeline{Engine: e, Src: src, Stage: filepath.Join(root, "stg"), StatePath: filepath.Join(root, "s.json"), Dual: true}
	if _, err := p.RunStage(); err != nil {
		t.Fatal(err)
	}
	p.RunCutover()
	f := filepath.Join(src, "f")
	if string(readPlain(t, f, old)) != "dual" || string(readPlain(t, f, nw)) != "dual" {
		t.Fatal("both locks must open the file in dual mode")
	}
	// Engine.Target must not be mutated by dual mode
	if len(e.Target.Pubs) != 1 {
		t.Fatal("dual mode mutated the engine target")
	}
}

func TestRegistryListsBuiltins(t *testing.T) {
	has := func(l []string, s string) bool {
		for _, x := range l {
			if x == s {
				return true
			}
		}
		return false
	}
	if !has(Locks(), TypeRSA) || !has(Locks(), TypeHybrid) || !has(Ciphers(), DataAES256) || !has(Formats(), FmtOpenSSLPBKDF) {
		t.Fatal(Locks(), Ciphers(), Formats())
	}
}
