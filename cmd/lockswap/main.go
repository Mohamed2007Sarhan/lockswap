// lockswap: change the lock on encrypted data, keep the data.
// This is the CLI. The framework lives in the root package:
// import "github.com/Mohamed2007Sarhan/lockswap"
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	ls "github.com/Mohamed2007Sarhan/lockswap"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func die(f string, a ...any) { fmt.Fprintf(os.Stderr, "lockswap: "+f+"\n", a...); os.Exit(1) }

func usageErr(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "lockswap: "+f+"\n(run 'lockswap help' for usage)\n", a...)
	os.Exit(2)
}

const usage = `lockswap ` + ls.Version + `: swap encryption locks and migrate data from an old lock to a new one.

KEYS
  keygen   --type TYPE --out NAME [--bits N] [--protect]   new key pair (NAME.key.json secret, NAME.pub.json)
  key info|protect|unprotect --key FILE [--out FILE]        show a key, or add/remove passphrase protection
FILES
  encrypt  --in F --out F --to PUB [--to PUB2] [--data-alg ALG]
  decrypt  --in F --out F --key PRIV
  inspect  --in F [--json]                                  header, locks, quantum safety
  verify   --in F|DIR --key PRIV                            decrypt and check every chunk, write nothing
  lock add    --src F|DIR --key OLDPRIV --to NEWPUB         add a lock, keep the others
  key      import --pem FILE --out NAME             import an existing RSA PEM key/cert as a lock (key info|protect|unprotect too)
  key      split --key K --shares N --threshold K --out P | combine --share F.. --out K   Shamir key escrow
  report   --src DIR [--format json|csv|md|sarif] [--out FILE]   post-quantum readiness inventory
  lock remove --src F|DIR --key PRIV --id KEYID [--id ..]   remove a lock by key id (never the last one)
FLEET
  scan     --src DIR                                        classify files by lock (quantum-vulnerable, ...)
  audit    --src DIR --policy FILE | --plan FILE            check files against a policy (exit 3 on violations)
  migrate  --src PATH (--out DIR | --in-place) --key OLDPRIV --to NEWPUB
           [--verify-key NEWPRIV] [--data-alg ALG] [--dry-run] [--keep-old]
  convert  --src PATH --out DIR --from-format FMT --to NEWPUB [--verify-key NEWPRIV]
           legacy data into the new lock. Passphrase: LOCKSWAP_LEGACY_PASSPHRASE
  run      --src DIR --stage DIR --state FILE --verify-key NEWPRIV
           --phase stage|cutover|purge|rollback|status
           [--key OLDPRIV --to NEWPUB | --from-format FMT] [--dual] [--confirm-purge]
  plan     init [--file plan.json] | validate|show|status --file F |
           run --file F --phase stage|cutover|purge|rollback|status|audit [--confirm-purge]
FRAMEWORK
  list                                                      registered lock schemes, data ciphers, legacy formats
  version

COMMON FLAGS
  --include GLOB / --exclude GLOB   (repeatable) filter files in tree operations
  --log FILE                        append one JSON line per file result (audit trail)
  --json                            machine-readable output where it matters

SECRETS (environment only, never flags)
  LOCKSWAP_PASSPHRASE (old lock)  LOCKSWAP_NEW_PASSPHRASE (new lock)
  LOCKSWAP_LEGACY_PASSPHRASE (legacy files)  LOCKSWAP_KEY_PASSPHRASE (protected key files)

EXIT CODES  0 ok, 1 failure, 2 usage error, 3 audit violations found`

type opts struct {
	in, out, typ, src, dataAlg, legacyFmt, legacyKeyHex, stageDir, statePath, phase string
	file, policyPath, logPath, keyPath, pemPath, format                             string
	legacyIter, bits, shares, threshold                                             int
	dual, confirmPurge, dry, inPlace, keepOld, jsonOut, protect                     bool
	to, keys, verifyKeys, include, exclude, ids, shareList                          multi
}

func (o *opts) register(fs *flag.FlagSet) {
	fs.StringVar(&o.in, "in", "", "")
	fs.StringVar(&o.out, "out", "", "")
	fs.StringVar(&o.typ, "type", ls.TypeHybrid, "")
	fs.StringVar(&o.src, "src", "", "")
	fs.StringVar(&o.dataAlg, "data-alg", "", "")
	fs.StringVar(&o.legacyFmt, "from-format", "", "")
	fs.StringVar(&o.legacyKeyHex, "legacy-key-hex", "", "")
	fs.IntVar(&o.legacyIter, "legacy-iter", 0, "")
	fs.StringVar(&o.stageDir, "stage", "", "")
	fs.StringVar(&o.statePath, "state", "", "")
	fs.StringVar(&o.phase, "phase", "", "")
	fs.StringVar(&o.file, "file", "", "")
	fs.StringVar(&o.policyPath, "policy", "", "")
	fs.StringVar(&o.logPath, "log", "", "")
	fs.StringVar(&o.pemPath, "pem", "", "")
	fs.StringVar(&o.format, "format", "json", "")
	fs.IntVar(&o.shares, "shares", 0, "")
	fs.IntVar(&o.threshold, "threshold", 0, "")
	fs.Var(&o.shareList, "share", "")
	fs.StringVar(&o.keyPath, "plan", "", "")
	fs.BoolVar(&o.dual, "dual", false, "")
	fs.BoolVar(&o.confirmPurge, "confirm-purge", false, "")
	fs.BoolVar(&o.dry, "dry-run", false, "")
	fs.BoolVar(&o.inPlace, "in-place", false, "")
	fs.BoolVar(&o.keepOld, "keep-old", false, "")
	fs.BoolVar(&o.jsonOut, "json", false, "")
	fs.BoolVar(&o.protect, "protect", false, "")
	fs.IntVar(&o.bits, "bits", 0, "")
	fs.Var(&o.to, "to", "")
	fs.Var(&o.keys, "key", "")
	fs.Var(&o.keys, "old-key", "")
	fs.Var(&o.verifyKeys, "verify-key", "")
	fs.Var(&o.include, "include", "")
	fs.Var(&o.exclude, "exclude", "")
	fs.Var(&o.ids, "id", "")
}

func (o *opts) filter() *ls.Filter {
	if len(o.include) == 0 && len(o.exclude) == 0 {
		return nil
	}
	return &ls.Filter{Include: o.include, Exclude: o.exclude}
}

func (o *opts) onResult() func(ls.Result) {
	if o.logPath == "" {
		return nil
	}
	return (&ls.JSONLLog{Path: o.logPath}).Write
}

func secrets() ls.Secrets {
	return ls.Secrets{Old: os.Getenv("LOCKSWAP_PASSPHRASE"), New: os.Getenv("LOCKSWAP_NEW_PASSPHRASE"),
		Legacy: os.Getenv("LOCKSWAP_LEGACY_PASSPHRASE"), KeyPass: os.Getenv("LOCKSWAP_KEY_PASSPHRASE")}
}

func loadKeys(paths []string) []*ls.KeyFile {
	var ks []*ls.KeyFile
	for _, p := range paths {
		k, err := ls.LoadKey(p, os.Getenv("LOCKSWAP_KEY_PASSPHRASE"))
		if err != nil {
			die("%v", err)
		}
		ks = append(ks, k)
	}
	return ks
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func exitOnFailed(rs []ls.Result) {
	bad := 0
	for _, r := range rs {
		if strings.HasPrefix(r.Status, "failed") || strings.HasPrefix(r.Status, "refused") || strings.HasPrefix(r.Status, "conflict") {
			bad++
		}
	}
	if bad > 0 {
		fmt.Fprintf(os.Stderr, "lockswap: %d file(s) failed or were refused\n", bad)
		os.Exit(1)
	}
}

func summarize(rs []ls.Result) {
	m := map[string]int{}
	for _, r := range rs {
		m[r.Status]++
	}
	fmt.Fprintf(os.Stderr, "summary: %v\n", m)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println(usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Println(usage)
		return
	case "version", "--version":
		fmt.Println("lockswap", ls.Version)
		return
	case "list":
		printJSON(map[string][]string{"locks": ls.Locks(), "data_ciphers": ls.Ciphers(), "legacy_formats": ls.Formats()})
		return
	}
	// two-word commands: key X, lock X, plan X
	sub := ""
	if (cmd == "key" || cmd == "lock" || cmd == "plan") && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var o opts
	o.register(fs)
	fs.Parse(args)
	run(cmd, sub, &o)
}

// createTemp makes a private temp file next to the final output, creating the directory if needed.
func createTemp(out string) *os.File {
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		die("%v", err)
	}
	f, err := os.CreateTemp(filepath.Dir(out), ".lockswap-*")
	if err != nil {
		die("%v", err)
	}
	return f
}

func run(cmd, sub string, o *opts) {
	sec := secrets()
	switch cmd {
	case "keygen":
		if o.out == "" {
			usageErr("--out NAME required")
		}
		k, err := ls.GenerateKey(o.typ, o.bits)
		if err != nil {
			die("%v", err)
		}
		priv := k
		if o.protect {
			if sec.KeyPass == "" {
				die("--protect needs LOCKSWAP_KEY_PASSPHRASE in the environment")
			}
			if priv, err = k.Protect(sec.KeyPass); err != nil {
				die("%v", err)
			}
		}
		if err := ls.SaveKey(o.out+".key.json", priv, 0o600); err != nil {
			die("%v", err)
		}
		if err := ls.SaveKey(o.out+".pub.json", k.PublicOnly(), 0o644); err != nil {
			die("%v", err)
		}
		fmt.Printf("wrote %s.key.json (SECRET%s) and %s.pub.json, key id %s\n", o.out, map[bool]string{true: ", passphrase-protected"}[o.protect], o.out, k.ID)

	case "key":
		if sub == "split" {
			if len(o.keys) != 1 || o.out == "" || o.shares == 0 || o.threshold == 0 {
				usageErr("key split needs --key FILE --shares N --threshold K --out PREFIX")
			}
			b, err := os.ReadFile(o.keys[0])
			if err != nil {
				die("%v", err)
			}
			sh, err := ls.SplitSecret(b, o.shares, o.threshold)
			if err != nil {
				die("%v", err)
			}
			for i, s := range sh {
				if err := os.WriteFile(fmt.Sprintf("%s.%d.share", o.out, i+1), []byte(s+"\n"), 0o600); err != nil {
					die("%v", err)
				}
			}
			fmt.Printf("wrote %d shares %s.N.share, any %d restore the key. Give each to a different person or place.\n", o.shares, o.out, o.threshold)
			return
		}
		if sub == "combine" {
			if len(o.shareList) == 0 || o.out == "" {
				usageErr("key combine needs --share FILE (repeat) and --out FILE")
			}
			var sh []string
			for _, p := range o.shareList {
				b, err := os.ReadFile(p)
				if err != nil {
					die("%v", err)
				}
				sh = append(sh, string(b))
			}
			sec, err := ls.CombineShares(sh)
			if err != nil {
				die("%v", err)
			}
			if err := os.WriteFile(o.out, sec, 0o600); err != nil {
				die("%v", err)
			}
			if _, err := ls.LoadKey(o.out, ""); err != nil {
				die("restored data is not a valid key file: %v", err)
			}
			fmt.Println("restored", o.out)
			return
		}
		if sub == "import" {
			if o.pemPath == "" || o.out == "" {
				usageErr("key import needs --pem FILE and --out NAME")
			}
			b, err := os.ReadFile(o.pemPath)
			if err != nil {
				die("%v", err)
			}
			k, err := ls.ImportPEM(b, sec.KeyPass)
			if err != nil {
				die("%v", err)
			}
			pub := k.PublicOnly()
			if err := ls.SaveKey(o.out+".pub.json", pub, 0o644); err != nil {
				die("%v", err)
			}
			if k.Private != nil {
				if err := ls.SaveKey(o.out+".key.json", k, 0o600); err != nil {
					die("%v", err)
				}
			}
			fmt.Println("imported", k.Type, k.ID)
			return
		}
		if len(o.keys) != 1 {
			usageErr("key %s needs exactly one --key FILE", sub)
		}
		k, err := ls.LoadKey(o.keys[0], "")
		if err != nil {
			die("%v", err)
		}
		switch sub {
		case "info":
			safe, known := ls.LockQuantumSafe(k.Type)
			printJSON(map[string]any{"type": k.Type, "id": k.ID, "has_private": k.Private != nil || k.Enc != nil,
				"protected": k.Enc != nil, "quantum_safe": safe, "scheme_registered": known, "public_bytes": len(k.Public)})
		case "protect":
			if o.out == "" || sec.KeyPass == "" {
				usageErr("key protect needs --out FILE and LOCKSWAP_KEY_PASSPHRASE")
			}
			if k.Enc != nil {
				die("key is already protected")
			}
			p, err := k.Protect(sec.KeyPass)
			if err != nil {
				die("%v", err)
			}
			if err := ls.SaveKey(o.out, p, 0o600); err != nil {
				die("%v", err)
			}
			fmt.Println("wrote protected key", o.out)
		case "unprotect":
			if o.out == "" || sec.KeyPass == "" {
				usageErr("key unprotect needs --out FILE and LOCKSWAP_KEY_PASSPHRASE")
			}
			u, err := ls.LoadKey(o.keys[0], sec.KeyPass)
			if err != nil {
				die("%v", err)
			}
			if err := ls.SaveKey(o.out, u, 0o600); err != nil {
				die("%v", err)
			}
			fmt.Println("wrote unprotected key", o.out)
		default:
			usageErr("key needs info, protect, unprotect, import, split or combine")
		}

	case "encrypt":
		if o.in == "" || o.out == "" || len(o.to) == 0 {
			usageErr("encrypt needs --in, --out and --to")
		}
		e := &ls.Engine{Target: &ls.Target{Pubs: loadKeys(o.to), Pass: sec.New}, DataAlg: o.dataAlg}
		fi, err := os.Open(o.in)
		if err != nil {
			die("%v", err)
		}
		defer fi.Close()
		fo := createTemp(o.out)
		defer os.Remove(fo.Name())
		if err := e.Encrypt(fo, fi); err != nil {
			fo.Close()
			die("%v", err)
		}
		if err := fo.Close(); err != nil {
			die("%v", err)
		}
		os.Chmod(fo.Name(), 0o600)
		if err := os.Rename(fo.Name(), o.out); err != nil {
			die("%v", err)
		}

	case "decrypt":
		if o.in == "" || o.out == "" {
			usageErr("decrypt needs --in and --out")
		}
		e := &ls.Engine{Old: &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old}}
		fi, err := os.Open(o.in)
		if err != nil {
			die("%v", err)
		}
		defer fi.Close()
		// write to a temp file; only a fully authenticated stream becomes the output
		tmp := createTemp(o.out)
		defer os.Remove(tmp.Name())
		if err := e.Decrypt(tmp, fi); err != nil {
			tmp.Close()
			die("%v", err)
		}
		if err := tmp.Close(); err != nil {
			die("%v", err)
		}
		os.Chmod(tmp.Name(), 0o600)
		if err := os.Rename(tmp.Name(), o.out); err != nil {
			die("%v", err)
		}

	case "inspect":
		if o.in == "" {
			usageErr("inspect needs --in")
		}
		info, err := ls.InspectFile(o.in)
		if err != nil {
			die("%v", err)
		}
		if o.jsonOut {
			printJSON(info)
			return
		}
		fmt.Println("data cipher:", info.DataCipher)
		for _, l := range info.Locks {
			q := "quantum-safe"
			if !l.Known {
				q = "unknown scheme"
			} else if !l.QuantumSafe {
				q = "QUANTUM-VULNERABLE"
			}
			fmt.Printf("lock: %s key_id=%s (%s)\n", l.Alg, l.KeyID, q)
		}

	case "verify":
		p := o.in
		if p == "" {
			p = o.src
		}
		if p == "" || len(o.keys) == 0 && sec.Old == "" {
			usageErr("verify needs --in FILE|DIR and --key PRIV (or LOCKSWAP_PASSPHRASE)")
		}
		e := &ls.Engine{Old: &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old}, Filter: o.filter()}
		st, err := os.Stat(p)
		if err != nil {
			die("%v", err)
		}
		var rs []ls.Result
		check := func(path string) {
			h, err := e.VerifyFile(path)
			r := ls.Result{Path: path, Status: "verified", Detail: "sha256 " + h}
			if err != nil {
				r.Status, r.Detail = "failed-verify", err.Error()
			}
			rs = append(rs, r)
		}
		if !st.IsDir() {
			check(p)
		} else {
			res, err := e.Scan(p)
			if err != nil {
				die("%v", err)
			}
			for _, r := range res {
				check(r.Path)
			}
		}
		printJSON(rs)
		exitOnFailed(rs)

	case "lock":
		if o.src == "" || len(o.keys) == 0 && sec.Old == "" {
			usageErr("lock %s needs --src and --key", sub)
		}
		e := &ls.Engine{Old: &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old}, Filter: o.filter(), OnResult: o.onResult()}
		var remove []string
		switch sub {
		case "add":
			if len(o.to) == 0 && sec.New == "" {
				usageErr("lock add needs --to PUB")
			}
			e.Target = &ls.Target{Pubs: loadKeys(o.to), Pass: sec.New}
		case "remove":
			if len(o.ids) == 0 {
				usageErr("lock remove needs --id KEYID")
			}
			remove = o.ids
		default:
			usageErr("lock needs add or remove")
		}
		st, err := os.Stat(o.src)
		if err != nil {
			die("%v", err)
		}
		var rs []ls.Result
		if st.IsDir() {
			rs, err = e.ChangeLocksTree(o.src, remove, o.dry)
		} else {
			rs = []ls.Result{e.ChangeLocks(o.src, remove, o.dry)}
		}
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		exitOnFailed(rs)

	case "scan":
		if o.src == "" {
			usageErr("scan needs --src")
		}
		rs, err := (&ls.Engine{Filter: o.filter()}).Scan(o.src)
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		summarize(rs)

	case "report":
		if o.src == "" {
			usageErr("report needs --src [--format json|csv|md|sarif] [--out FILE]")
		}
		rp, err := ls.BuildReport(o.src, o.filter())
		if err != nil {
			die("%v", err)
		}
		var w io.Writer = os.Stdout
		if o.out != "" {
			f, err := os.Create(o.out)
			if err != nil {
				die("%v", err)
			}
			defer f.Close()
			w = f
		}
		if err := rp.Write(w, o.format); err != nil {
			die("%v", err)
		}

	case "audit":
		var pol *ls.Policy
		src := o.src
		flt := o.filter()
		var err error
		switch {
		case o.keyPath != "":
			pl, err2 := ls.LoadPlan(o.keyPath)
			if err2 != nil {
				die("%v", err2)
			}
			if pl.Policy == nil {
				die("plan has no policy")
			}
			pol, src = pl.Policy, pl.Src
			if flt == nil {
				flt = pl.Filter
			}
		case o.policyPath != "":
			if pol, err = ls.LoadPolicy(o.policyPath); err != nil {
				die("%v", err)
			}
		default:
			usageErr("audit needs --policy FILE or --plan FILE")
		}
		if src == "" {
			usageErr("audit needs --src DIR")
		}
		vs, err := ls.Audit(src, pol, flt)
		if err != nil {
			die("%v", err)
		}
		printJSON(vs)
		if len(vs) > 0 {
			fmt.Fprintf(os.Stderr, "lockswap: %d policy violation(s)\n", len(vs))
			os.Exit(3)
		}

	case "convert":
		if o.src == "" || o.out == "" || o.legacyFmt == "" || len(o.to) == 0 {
			usageErr("convert needs --src, --out, --from-format and --to")
		}
		e := &ls.Engine{
			Target:   &ls.Target{Pubs: loadKeys(o.to), Pass: sec.New},
			DataAlg:  o.dataAlg,
			Legacy:   &ls.Legacy{Format: o.legacyFmt, Pass: sec.Legacy, KeyHex: o.legacyKeyHex, Iter: o.legacyIter},
			Filter:   o.filter(),
			OnResult: o.onResult(),
		}
		if len(o.verifyKeys) > 0 {
			e.Verify = &ls.Unlocker{Keys: loadKeys(o.verifyKeys), Pass: sec.New}
		}
		rs, err := e.Convert(o.src, o.out, o.dry)
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		summarize(rs)
		exitOnFailed(rs)

	case "migrate":
		if o.src == "" || (o.out == "" && !o.inPlace) || (o.out != "" && o.inPlace) {
			usageErr("migrate needs --src and exactly one of --out DIR or --in-place")
		}
		if len(o.to) == 0 && sec.New == "" {
			usageErr("migrate needs --to NEWPUB")
		}
		e := &ls.Engine{
			Old:      &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old},
			Target:   &ls.Target{Pubs: loadKeys(o.to), Pass: sec.New},
			DataAlg:  o.dataAlg,
			Filter:   o.filter(),
			OnResult: o.onResult(),
		}
		if len(o.verifyKeys) > 0 {
			e.Verify = &ls.Unlocker{Keys: loadKeys(o.verifyKeys), Pass: sec.New}
		}
		rs, err := e.Migrate(o.src, o.out, o.dry, o.keepOld)
		if err != nil {
			die("%v", err)
		}
		printJSON(rs)
		summarize(rs)
		exitOnFailed(rs)

	case "run":
		if o.src == "" || o.stageDir == "" || o.statePath == "" || o.phase == "" {
			usageErr("run needs --src, --stage, --state and --phase stage|cutover|purge|rollback|status")
		}
		if len(o.verifyKeys) == 0 && (o.phase == "stage" || o.phase == "purge") {
			usageErr("--verify-key is required: nothing is staged or purged without verification")
		}
		e := &ls.Engine{
			Old:      &ls.Unlocker{Keys: loadKeys(o.keys), Pass: sec.Old},
			Target:   &ls.Target{Pubs: loadKeys(o.to), Pass: sec.New},
			DataAlg:  o.dataAlg,
			Filter:   o.filter(),
			OnResult: o.onResult(),
		}
		if len(o.verifyKeys) > 0 {
			e.Verify = &ls.Unlocker{Keys: loadKeys(o.verifyKeys), Pass: sec.New}
		}
		if o.legacyFmt != "" {
			e.Legacy = &ls.Legacy{Format: o.legacyFmt, Pass: sec.Legacy, KeyHex: o.legacyKeyHex, Iter: o.legacyIter}
		}
		runPhase(&ls.Pipeline{Engine: e, Src: o.src, Stage: o.stageDir, StatePath: o.statePath, Dual: o.dual}, o.phase, o.confirmPurge)

	case "plan":
		runPlan(sub, o)

	default:
		fmt.Println(usage)
		os.Exit(2)
	}
}

func runPhase(p *ls.Pipeline, phase string, confirm bool) {
	var rs []ls.Result
	var sum map[string]int
	var err error
	switch phase {
	case "stage":
		if p.Engine.Target == nil || len(p.Engine.Target.Pubs) == 0 && p.Engine.Target.Pass == "" {
			usageErr("stage needs --to NEWPUB")
		}
		sum, err = p.RunStage()
	case "cutover":
		sum, err = p.RunCutover()
	case "purge":
		rs, err = p.RunPurge(confirm)
		if err == nil {
			printJSON(rs)
			if !confirm {
				fmt.Fprintln(os.Stderr, "dry report only: add --confirm-purge to delete .legacy files")
			}
		}
		sum, _ = p.Status()
	case "rollback":
		rs, err = p.RunRollback()
		if err == nil {
			printJSON(rs)
		}
		sum, _ = p.Status()
	case "status":
		sum, err = p.Status()
	default:
		usageErr("unknown phase %q", phase)
	}
	if err != nil {
		die("%v", err)
	}
	printJSON(sum)
	fails, _ := p.Failures()
	for _, f := range fails {
		fmt.Fprintf(os.Stderr, "%s: %s %s\n", f.Path, f.Status, f.Detail)
	}
	if len(fails) > 0 {
		os.Exit(1)
	}
	for _, r := range rs {
		if strings.HasPrefix(r.Status, "refused") || strings.HasPrefix(r.Status, "failed") {
			os.Exit(1)
		}
	}
}

func runPlan(sub string, o *opts) {
	file := o.file
	if file == "" {
		file = "lockswap-plan.json"
	}
	if sub == "init" {
		if _, err := os.Stat(file); err == nil {
			die("%s already exists", file)
		}
		b, _ := json.MarshalIndent(ls.SamplePlan(), "", "  ")
		if err := os.WriteFile(file, append(b, '\n'), 0o644); err != nil {
			die("%v", err)
		}
		fmt.Println("wrote", file, "- edit it, then: lockswap plan validate --file", file)
		return
	}
	pl, err := ls.LoadPlan(file)
	if err != nil {
		die("%v", err)
	}
	switch sub {
	case "validate":
		if _, err := pl.Pipeline(secrets()); err != nil {
			die("%v", err)
		}
		fmt.Println("plan ok:", file)
	case "show":
		printJSON(pl)
	case "status":
		runPhase(mustPipeline(pl), "status", false)
	case "run":
		if o.phase == "audit" {
			vs, err := pl.Audit()
			if err != nil {
				die("%v", err)
			}
			printJSON(vs)
			if len(vs) > 0 {
				os.Exit(3)
			}
			return
		}
		if o.phase == "" {
			usageErr("plan run needs --phase stage|cutover|purge|rollback|status|audit")
		}
		runPhase(mustPipeline(pl), o.phase, o.confirmPurge)
	default:
		usageErr("plan needs init, validate, show, status or run")
	}
}

func mustPipeline(pl *ls.Plan) *ls.Pipeline {
	p, err := pl.Pipeline(secrets())
	if err != nil {
		die("%v", err)
	}
	return p
}
