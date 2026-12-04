// lockswap: change the lock on encrypted data, keep the data.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var randReader io.Reader = rand.Reader

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, "lockswap: "+f+"\n", a...); os.Exit(1) }

func loadKeys(paths []string) []*KeyFile {
	var ks []*KeyFile
	for _, p := range paths {
		k, err := loadKey(p)
		if err != nil {
			die("%v", err)
		}
		ks = append(ks, k)
	}
	return ks
}

const usage = `lockswap: swap encryption algorithms and migrate data from an old lock to a new one.

  keygen   --type rsa-oaep-sha256|x25519-mlkem768 --out NAME [--bits 3072]
  encrypt  --in F --out F --to PUB [--to PUB2] [--data-alg aes-256-gcm]
  decrypt  --in F --out F --key PRIV
  inspect  --in F
  scan     --src DIR        list files by lock type, flag quantum-vulnerable ones
  convert  --src PATH --out DIR --from-format FMT --to NEWPUB [--verify-key NEWPRIV]
           bridge legacy data into the new lock. FMT: plaintext | openssl-pbkdf2 |
           openssl-evp | aes-gcm-raw (--legacy-key-hex). Legacy passphrase: LOCKSWAP_LEGACY_PASSPHRASE
  run      --src DIR --stage DIR --state FILE --verify-key NEWPRIV --phase stage|cutover|purge|status
           staged, resumable migration. stage: write+verify new copies (originals untouched; add
           --old-key/--to, or --from-format for legacy data; --dual keeps the old lock valid too).
           cutover: swap in, old file kept as NAME.legacy. purge --confirm-purge: delete .legacy
           only after the live file re-verifies. Re-run any phase after a crash to resume.
  migrate  --src PATH (--out DIR | --in-place) --old-key PRIV --to NEWPUB
           [--verify-key NEWPRIV] [--data-alg aes-256-gcm] [--dry-run] [--keep-old]

Passphrases are read from env: LOCKSWAP_PASSPHRASE (old), LOCKSWAP_NEW_PASSPHRASE (new).`

func main() {
	if len(os.Args) < 2 {
		fmt.Println(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var stageDir, statePath, phase string
	var dual, confirmPurge bool
	var in, out, typ, src, dataAlg, legacyFmt, legacyKeyHex string
	var legacyIter int
	var bits int
	var to, keys, oldKeys, verifyKeys multi
	var dry, inPlace, keepOld bool
	fs.StringVar(&in, "in", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&typ, "type", TypeHybrid, "")
	fs.StringVar(&src, "src", "", "")
	fs.StringVar(&dataAlg, "data-alg", "", "")
	fs.StringVar(&legacyFmt, "from-format", "", "")
	fs.StringVar(&legacyKeyHex, "legacy-key-hex", "", "")
	fs.IntVar(&legacyIter, "legacy-iter", 0, "")
	fs.StringVar(&stageDir, "stage", "", "")
	fs.StringVar(&statePath, "state", "", "")
	fs.StringVar(&phase, "phase", "", "")
	fs.BoolVar(&dual, "dual", false, "")
	fs.BoolVar(&confirmPurge, "confirm-purge", false, "")
	fs.IntVar(&bits, "bits", 0, "")
	fs.Var(&to, "to", "")
	fs.Var(&keys, "key", "")
	fs.Var(&oldKeys, "old-key", "")
	fs.Var(&verifyKeys, "verify-key", "")
	fs.BoolVar(&dry, "dry-run", false, "")
	fs.BoolVar(&inPlace, "in-place", false, "")
	fs.BoolVar(&keepOld, "keep-old", false, "")
	fs.Parse(args)

	switch cmd {
	case "keygen":
		if out == "" {
			die("--out NAME required")
		}
		k, err := GenerateKey(typ, bits)
		if err != nil {
			die("%v", err)
		}
		if err := saveKey(out+".key.json", k, 0o600); err != nil {
			die("%v", err)
		}
		if err := saveKey(out+".pub.json", k.PublicOnly(), 0o644); err != nil {
			die("%v", err)
		}
		fmt.Printf("wrote %s.key.json (SECRET) and %s.pub.json, key id %s\n", out, out, k.ID)

	case "encrypt":
		alg := dataAlg
		if alg == "" {
			alg = DataAES256
		}
		t := &Target{Pubs: loadKeys(to), Pass: os.Getenv("LOCKSWAP_NEW_PASSPHRASE")}
		n, err := dekSize(alg)
		if err != nil {
			die("%v", err)
		}
		dek := make([]byte, n)
		fillRandom(dek)
		rs, err := t.recipients(dek)
		if err != nil {
			die("%v", err)
		}
		p, raw, _ := newParams(alg)
		fi, err := os.Open(in)
		if err != nil {
			die("%v", err)
		}
		defer fi.Close()
		fo, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			die("%v", err)
		}
		defer fo.Close()
		if err := writeHeader(fo, raw, rs); err != nil {
			die("%v", err)
		}
		if err := encryptStream(fo, fi, dek, p, raw); err != nil {
			die("%v", err)
		}

	case "decrypt":
		u := &Unlocker{Keys: loadKeys(keys), Pass: os.Getenv("LOCKSWAP_PASSPHRASE")}
		fi, err := os.Open(in)
		if err != nil {
			die("%v", err)
		}
		defer fi.Close()
		h, err := readHeader(fi)
		if err != nil {
			die("%v", err)
		}
		dek, err := u.unlock(h.Recips)
		if err != nil {
			die("%v", err)
		}
		fo, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			die("%v", err)
		}
		defer fo.Close()
		if err := decryptStream(fo, fi, dek, h.Params, h.ParamsRaw); err != nil {
			os.Remove(out)
			die("%v", err)
		}

	case "inspect":
		fi, err := os.Open(in)
		if err != nil {
			die("%v", err)
		}
		defer fi.Close()
		h, err := readHeader(fi)
		if err != nil {
			die("%v", err)
		}
		fmt.Println("data cipher:", h.Params.Alg)
		for _, r := range h.Recips {
			fmt.Printf("lock: %s key_id=%s\n", r.Alg, r.KeyID)
		}

	case "scan":
		rs, err := scanTree(src)
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)

	case "convert":
		if src == "" || out == "" || legacyFmt == "" {
			die("need --src, --out and --from-format")
		}
		alg := dataAlg
		if alg == "" {
			alg = DataAES256
		}
		l := &Legacy{Format: legacyFmt, Pass: os.Getenv("LOCKSWAP_LEGACY_PASSPHRASE"), KeyHex: legacyKeyHex, Iter: legacyIter}
		t := &Target{Pubs: loadKeys(to), Pass: os.Getenv("LOCKSWAP_NEW_PASSPHRASE")}
		var vu *Unlocker
		if len(verifyKeys) > 0 {
			vu = &Unlocker{Keys: loadKeys(verifyKeys), Pass: t.Pass}
		}
		rs, err := convertTree(src, out, l, t, alg, vu, dry)
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		for _, r := range rs {
			if strings.HasPrefix(r.Status, "failed") {
				os.Exit(1)
			}
		}

	case "run":
		if src == "" || stageDir == "" || statePath == "" || phase == "" {
			die("need --src, --stage, --state and --phase stage|cutover|purge|status")
		}
		if len(verifyKeys) == 0 && phase != "status" && phase != "cutover" {
			die("--verify-key is required: nothing is staged or purged without verification")
		}
		if a, _ := filepath.Abs(stageDir); strings.HasPrefix(a+"/", mustAbs(src)+"/") {
			die("--stage must be outside --src")
		}
		st, err := loadState(statePath, src, stageDir)
		if err != nil {
			die("%v", err)
		}
		var vu *Unlocker
		if len(verifyKeys) > 0 {
			vu = &Unlocker{Keys: loadKeys(verifyKeys), Pass: os.Getenv("LOCKSWAP_NEW_PASSPHRASE")}
		}
		switch phase {
		case "stage":
			pubs := loadKeys(to)
			olds := loadKeys(oldKeys)
			if dual { // transition stage: old lock stays valid next to the new one
				for _, k := range olds {
					pubs = append(pubs, k.PublicOnly())
				}
			}
			o := &Options{Old: &Unlocker{Keys: olds, Pass: os.Getenv("LOCKSWAP_PASSPHRASE")},
				Target: &Target{Pubs: pubs, Pass: os.Getenv("LOCKSWAP_NEW_PASSPHRASE")}, DataAlg: dataAlg, Src: src}
			so := &StageOpts{Opts: o, Verify: vu, Alg: dataAlg}
			if so.Alg == "" {
				so.Alg = DataAES256
			}
			if legacyFmt != "" {
				so.Legacy = &Legacy{Format: legacyFmt, Pass: os.Getenv("LOCKSWAP_LEGACY_PASSPHRASE"), KeyHex: legacyKeyHex, Iter: legacyIter}
			}
			if err := runStage(st, statePath, so); err != nil {
				die("%v", err)
			}
		case "cutover":
			if err := runCutover(st, statePath); err != nil {
				die("%v", err)
			}
		case "purge":
			rs, err := runPurge(st, statePath, vu, confirmPurge)
			if err != nil {
				die("%v", err)
			}
			printJSON(rs)
		case "status":
		default:
			die("unknown phase %q", phase)
		}
		printJSON(stateSummary(st))
		if n := len(st.Entries); n > 0 {
			for rel, e := range st.Entries {
				if strings.HasPrefix(e.Status, "failed") || strings.HasPrefix(e.Status, "conflict") {
					fmt.Fprintf(os.Stderr, "%s: %s %s\n", rel, e.Status, e.Detail)
					defer os.Exit(1)
				}
			}
		}

	case "migrate":
		if src == "" || (out == "" && !inPlace) || (out != "" && inPlace) {
			die("need --src and exactly one of --out DIR or --in-place")
		}
		o := &Options{
			Old:     &Unlocker{Keys: loadKeys(oldKeys), Pass: os.Getenv("LOCKSWAP_PASSPHRASE")},
			Target:  &Target{Pubs: loadKeys(to), Pass: os.Getenv("LOCKSWAP_NEW_PASSPHRASE")},
			DataAlg: dataAlg, DryRun: dry, KeepOld: keepOld, Src: src, Out: out,
		}
		if len(verifyKeys) > 0 {
			o.Verify = &Unlocker{Keys: loadKeys(verifyKeys), Pass: os.Getenv("LOCKSWAP_NEW_PASSPHRASE")}
		}
		rs, err := walk(o)
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		for _, r := range rs {
			if strings.HasPrefix(r.Status, "failed") {
				os.Exit(1)
			}
		}
	default:
		fmt.Println(usage)
		os.Exit(2)
	}
}

func mustAbs(p string) string { a, _ := filepath.Abs(p); return a }
