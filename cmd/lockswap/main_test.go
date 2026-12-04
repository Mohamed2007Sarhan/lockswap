package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bin string

func TestMain(m *testing.M) {
	d, _ := os.MkdirTemp("", "lsbin")
	bin = filepath.Join(d, "lockswap")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		os.Stderr.Write(out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(d)
	os.Exit(code)
}

type env struct {
	t   *testing.T
	dir string
	env []string
}

func (e *env) run(args ...string) (string, string, int) {
	e.t.Helper()
	c := exec.Command(bin, args...)
	c.Dir = e.dir
	c.Env = append(os.Environ(), e.env...)
	var so, se bytes.Buffer
	c.Stdout, c.Stderr = &so, &se
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatal(err)
	}
	return so.String(), se.String(), code
}

func (e *env) ok(args ...string) string {
	e.t.Helper()
	o, se, c := e.run(args...)
	if c != 0 {
		e.t.Fatalf("lockswap %v exited %d\nstdout: %s\nstderr: %s", args, c, o, se)
	}
	return o
}

func (e *env) write(name, s string) string {
	p := filepath.Join(e.dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(s), 0o644)
	return p
}

func newEnv(t *testing.T) *env { return &env{t: t, dir: t.TempDir()} }

func TestCLIBasics(t *testing.T) {
	e := newEnv(t)
	if !strings.Contains(e.ok("version"), "lockswap 2.") {
		t.Fatal("version")
	}
	var l map[string][]string
	json.Unmarshal([]byte(e.ok("list")), &l)
	if len(l["locks"]) < 2 || len(l["data_ciphers"]) < 2 || len(l["legacy_formats"]) < 4 {
		t.Fatalf("%v", l)
	}
	if _, _, c := e.run(); c != 2 {
		t.Fatal("no args must exit 2")
	}
	if _, _, c := e.run("encrypt"); c != 2 {
		t.Fatal("missing flags must exit 2")
	}
	if _, _, c := e.run("nonsense"); c != 2 {
		t.Fatal("unknown command must exit 2")
	}
}

func TestCLIEncryptDecryptProtectedKey(t *testing.T) {
	e := newEnv(t)
	e.env = []string{"LOCKSWAP_KEY_PASSPHRASE=pw1"}
	e.ok("keygen", "--type", "x25519-mlkem768", "--out", "k", "--protect")
	raw, _ := os.ReadFile(filepath.Join(e.dir, "k.key.json"))
	if strings.Contains(string(raw), `"private"`) {
		t.Fatal("protected key file holds a plain private key")
	}
	e.write("m.txt", "hello world")
	e.ok("encrypt", "--in", "m.txt", "--out", "m.lsw", "--to", "k.pub.json")
	e.ok("decrypt", "--in", "m.lsw", "--out", "m.out", "--key", "k.key.json")
	if b, _ := os.ReadFile(filepath.Join(e.dir, "m.out")); string(b) != "hello world" {
		t.Fatal(string(b))
	}
	// wrong or missing key passphrase fails and leaves no output
	e.env = []string{"LOCKSWAP_KEY_PASSPHRASE=nope"}
	if _, _, c := e.run("decrypt", "--in", "m.lsw", "--out", "bad.out", "--key", "k.key.json"); c == 0 {
		t.Fatal("wrong passphrase accepted")
	}
	e.env = []string{"LOCKSWAP_KEY_PASSPHRASE="}
	if _, _, c := e.run("decrypt", "--in", "m.lsw", "--out", "bad.out", "--key", "k.key.json"); c == 0 {
		t.Fatal("missing passphrase accepted")
	}
	if _, err := os.Stat(filepath.Join(e.dir, "bad.out")); err == nil {
		t.Fatal("failed decrypt left an output file")
	}
	var info map[string]any
	json.Unmarshal([]byte(e.ok("inspect", "--in", "m.lsw", "--json")), &info)
	if info["data_cipher"] != "aes-256-gcm" {
		t.Fatalf("%v", info)
	}
	// tampered file: verify must fail
	b, _ := os.ReadFile(filepath.Join(e.dir, "m.lsw"))
	b[len(b)-1] ^= 1
	os.WriteFile(filepath.Join(e.dir, "t.lsw"), b, 0o600)
	e.env = []string{"LOCKSWAP_KEY_PASSPHRASE=pw1"}
	if _, _, c := e.run("verify", "--in", "t.lsw", "--key", "k.key.json"); c != 1 {
		t.Fatalf("tampered file verify exit %d", c)
	}
	e.ok("verify", "--in", "m.lsw", "--key", "k.key.json")
}

func TestCLIFleetWorkflow(t *testing.T) {
	e := newEnv(t)
	e.ok("keygen", "--type", "rsa-oaep-sha256", "--bits", "2048", "--out", "old")
	e.ok("keygen", "--type", "x25519-mlkem768", "--out", "new")
	for _, n := range []string{"a.txt", "d/b.txt", "d/skip.tmp"} {
		e.write("plain/"+n, "content of "+n)
		e.ok("encrypt", "--in", "plain/"+n, "--out", "data/"+n+".lsw", "--to", "old.pub.json", "--data-alg", "aes-128-gcm")
	}
	var scan []map[string]string
	json.Unmarshal([]byte(e.ok("scan", "--src", "data")), &scan)
	if len(scan) != 3 || scan[0]["status"] != "quantum-vulnerable-lock" {
		t.Fatalf("%v", scan)
	}
	e.write("policy.json", `{"require_quantum_safe":true,"min_data_key_bits":256}`)
	if _, _, c := e.run("audit", "--src", "data", "--policy", "policy.json"); c != 3 {
		t.Fatalf("audit exit %d, want 3", c)
	}
	// plan workflow
	e.ok("plan", "init", "--file", "plan.json")
	plan := `{"src":"data","stage":"stage","state":"state.json","old_keys":["old.key.json"],"to":["new.pub.json"],
	 "verify_keys":["new.key.json"],"data_alg":"aes-256-gcm","filter":{"exclude":["*.tmp.lsw"]},
	 "policy":{"require_quantum_safe":true,"min_data_key_bits":256},"log":"log.jsonl"}`
	e.write("plan.json", plan)
	e.ok("plan", "validate", "--file", "plan.json")
	if _, _, c := e.run("plan", "run", "--file", "plan.json", "--phase", "audit"); c != 3 {
		t.Fatalf("plan audit before migration exit %d", c)
	}
	e.ok("plan", "run", "--file", "plan.json", "--phase", "stage")
	// staging must not touch originals
	if _, _, c := e.run("audit", "--src", "data", "--policy", "policy.json"); c != 3 {
		t.Fatal("stage changed the originals")
	}
	e.ok("plan", "run", "--file", "plan.json", "--phase", "cutover")
	// the excluded file stays on the old lock, so the audit still sees exactly it
	// (.legacy copies still hold the old lock until purge, and audit rightly reports them)
	_, _, c := e.run("audit", "--src", "data", "--policy", "policy.json", "--exclude", "*.tmp.lsw", "--exclude", "*.legacy")
	if c != 0 {
		t.Fatal("migrated files must pass the policy")
	}
	if _, _, c := e.run("audit", "--src", "data", "--policy", "policy.json", "--exclude", "*.tmp.lsw"); c != 3 {
		t.Fatal("audit must report leftover .legacy copies")
	}
	// rollback, then redo
	e.ok("plan", "run", "--file", "plan.json", "--phase", "rollback")
	if _, _, c := e.run("audit", "--src", "data", "--policy", "policy.json", "--exclude", "*.tmp.lsw", "--exclude", "*.legacy"); c != 3 {
		t.Fatal("rollback did not restore the old lock")
	}
	e.ok("plan", "run", "--file", "plan.json", "--phase", "stage")
	e.ok("plan", "run", "--file", "plan.json", "--phase", "cutover")
	// purge without --confirm-purge keeps .legacy
	e.ok("plan", "run", "--file", "plan.json", "--phase", "purge")
	if _, err := os.Stat(filepath.Join(e.dir, "data/a.txt.lsw.legacy")); err != nil {
		t.Fatal("purge without confirm deleted .legacy")
	}
	e.ok("plan", "run", "--file", "plan.json", "--phase", "purge", "--confirm-purge")
	if _, err := os.Stat(filepath.Join(e.dir, "data/a.txt.lsw.legacy")); err == nil {
		t.Fatal(".legacy not purged")
	}
	e.ok("decrypt", "--in", "data/d/b.txt.lsw", "--out", "b.out", "--key", "new.key.json")
	if b, _ := os.ReadFile(filepath.Join(e.dir, "b.out")); string(b) != "content of d/b.txt" {
		t.Fatal(string(b))
	}
	if lg, _ := os.ReadFile(filepath.Join(e.dir, "log.jsonl")); !bytes.Contains(lg, []byte(`"time"`)) {
		t.Fatal("no audit log")
	}
	// lock add / remove on the migrated tree
	e.ok("keygen", "--type", "x25519-mlkem768", "--out", "escrow")
	e.ok("lock", "add", "--src", "data/a.txt.lsw", "--key", "new.key.json", "--to", "escrow.pub.json")
	e.ok("verify", "--in", "data/a.txt.lsw", "--key", "escrow.key.json")
	var ki map[string]any
	json.Unmarshal([]byte(e.ok("key", "info", "--key", "new.pub.json")), &ki)
	id, _ := ki["id"].(string)
	e.ok("lock", "remove", "--src", "data/a.txt.lsw", "--key", "escrow.key.json", "--id", id)
	if _, _, c := e.run("verify", "--in", "data/a.txt.lsw", "--key", "new.key.json"); c != 1 {
		t.Fatal("removed lock still opens")
	}
	if _, _, c := e.run("lock", "remove", "--src", "data/a.txt.lsw", "--key", "escrow.key.json", "--id", "ffff"); c != 0 {
		// removing an unknown id is a no-op
		t.Fatal("unknown id should be a no-op")
	}
}

func TestCLIConvertOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	e := newEnv(t)
	e.write("legacy/x.txt", "legacy text")
	c := exec.Command("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "pass:pw", "-in", "legacy/x.txt", "-out", "legacy/x.enc")
	c.Dir = e.dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Skip("openssl enc failed: " + string(out))
	}
	os.Remove(filepath.Join(e.dir, "legacy/x.txt"))
	e.ok("keygen", "--out", "new")
	e.env = []string{"LOCKSWAP_LEGACY_PASSPHRASE=pw"}
	e.ok("convert", "--src", "legacy", "--out", "out", "--from-format", "openssl-pbkdf2", "--to", "new.pub.json", "--verify-key", "new.key.json")
	e.ok("decrypt", "--in", "out/x.enc.lsw", "--out", "x.out", "--key", "new.key.json")
	if b, _ := os.ReadFile(filepath.Join(e.dir, "x.out")); string(b) != "legacy text" {
		t.Fatal(string(b))
	}
}

func TestCLIKeySplitCombineAndReport(t *testing.T) {
	e := newEnv(t)
	e.ok("keygen", "--type", "x25519-mlkem768", "--out", "k")
	e.ok("keygen", "--type", "rsa-oaep-sha256", "--bits", "2048", "--out", "r")
	e.write("d/a.txt", "alpha")
	e.ok("encrypt", "--in", "d/a.txt", "--out", "d/a.lsw", "--to", "k.pub.json")
	e.ok("encrypt", "--in", "d/a.txt", "--out", "d/b.lsw", "--to", "r.pub.json")

	e.ok("key", "split", "--key", "k.key.json", "--shares", "5", "--threshold", "3", "--out", "sh")
	e.ok("key", "combine", "--share", "sh.5.share", "--share", "sh.2.share", "--share", "sh.4.share", "--out", "restored.key.json")
	a, _ := os.ReadFile(filepath.Join(e.dir, "k.key.json"))
	b, _ := os.ReadFile(filepath.Join(e.dir, "restored.key.json"))
	if !bytes.Equal(a, b) {
		t.Fatal("restored key differs")
	}
	e.ok("decrypt", "--in", "d/a.lsw", "--out", "a.out", "--key", "restored.key.json")
	if _, _, c := e.run("key", "combine", "--share", "sh.1.share", "--share", "sh.2.share", "--out", "x.json"); c == 0 {
		t.Fatal("2 of 3 shares accepted")
	}

	var rp map[string]any
	if err := json.Unmarshal([]byte(e.ok("report", "--src", "d")), &rp); err != nil || rp["files"].(float64) != 2 {
		t.Fatalf("%v %v", rp, err)
	}
	e.ok("report", "--src", "d", "--format", "sarif", "--out", "r.sarif")
	if s, _ := os.ReadFile(filepath.Join(e.dir, "r.sarif")); !strings.Contains(string(s), "quantum-vulnerable-lock") {
		t.Fatal("sarif output wrong")
	}
	if md := e.ok("report", "--src", "d", "--format", "md"); !strings.Contains(md, "Quantum-ready: 50.0%") {
		t.Fatal(md)
	}
}
