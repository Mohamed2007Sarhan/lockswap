package lockswap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Version of the framework and CLI.
const Version = "2.2.1"

// Engine is the high-level entry point of the framework. Fill the fields you
// need for an operation and call its methods. All methods are safe to call
// repeatedly; file writes are atomic (temp file then rename).
type Engine struct {
	Old      *Unlocker    // keys/passphrase that open existing files
	Target   *Target      // the new lock
	DataAlg  string       // data cipher for new files; "" = aes-256-gcm (migrate: keep current)
	Verify   *Unlocker    // if set, every written file is decrypted with this and compared
	Legacy   *Legacy      // legacy input format for Convert
	Filter   *Filter      // include/exclude globs for tree operations
	OnResult func(Result) // called after every file; use for progress or audit logs
}

func (e *Engine) options(src, out string, dry, keepOld bool) *Options {
	return &Options{Old: e.Old, Target: e.Target, DataAlg: e.DataAlg, Verify: e.Verify,
		DryRun: dry, KeepOld: keepOld, Src: src, Out: out, Filter: e.Filter, OnResult: e.OnResult}
}

// Encrypt reads plaintext from r and writes a lockswap file to w, locked to e.Target.
func (e *Engine) Encrypt(w io.Writer, r io.Reader) error {
	alg := e.DataAlg
	if alg == "" {
		alg = DataAES256
	}
	n, err := dekSize(alg)
	if err != nil {
		return err
	}
	if e.Target == nil {
		return errors.New("no target lock")
	}
	dek := make([]byte, n)
	fillRandom(dek)
	rs, err := e.Target.recipients(dek)
	if err != nil {
		return err
	}
	p, raw, err := newParams(alg)
	if err != nil {
		return err
	}
	if err := writeHeader(w, raw, rs); err != nil {
		return err
	}
	return encryptStream(w, r, dek, p, raw)
}

// Decrypt opens a lockswap stream with e.Old and writes the plaintext to w.
// Nothing is trusted until the last chunk authenticates: write to a temp file if that matters.
func (e *Engine) Decrypt(w io.Writer, r io.Reader) error {
	h, err := readHeader(r)
	if err != nil {
		return err
	}
	if e.Old == nil {
		return errors.New("no keys to unlock with")
	}
	dek, err := e.Old.unlock(h.Recips)
	if err != nil {
		return err
	}
	return decryptStream(w, r, dek, h.Params, h.ParamsRaw)
}

// Migrate re-locks files from e.Old to e.Target. out == "" means in place.
func (e *Engine) Migrate(src, out string, dryRun, keepOld bool) ([]Result, error) {
	if e.Old == nil || e.Target == nil {
		return nil, errors.New("Migrate needs Old and Target")
	}
	return walk(e.options(src, out, dryRun, keepOld))
}

// Convert reads legacy-format files (e.Legacy) and writes lockswap files into out.
func (e *Engine) Convert(src, out string, dryRun bool) ([]Result, error) {
	if e.Legacy == nil || e.Target == nil {
		return nil, errors.New("Convert needs Legacy and Target")
	}
	alg := e.DataAlg
	if alg == "" {
		alg = DataAES256
	}
	return convertTree(src, out, e.Legacy, e.Target, alg, e.Verify, dryRun, e.Filter, e.OnResult)
}

// Scan classifies every lockswap file under root.
func (e *Engine) Scan(root string) ([]Result, error) { return scanTree(root, e.Filter) }

// LockInfo describes one lock (recipient) in a file header.
type LockInfo struct {
	Alg         string `json:"alg"`
	KeyID       string `json:"key_id"`
	QuantumSafe bool   `json:"quantum_safe"`
	Known       bool   `json:"known"`
}

// Info is the readable header of a lockswap file.
type Info struct {
	DataCipher string     `json:"data_cipher"`
	ChunkSize  int        `json:"chunk_size"`
	Locks      []LockInfo `json:"locks"`
}

// Inspect reads only the header of a lockswap stream.
func Inspect(r io.Reader) (*Info, error) {
	h, err := readHeader(r)
	if err != nil {
		return nil, err
	}
	return infoOf(h), nil
}

func infoOf(h *Header) *Info {
	in := &Info{DataCipher: h.Params.Alg, ChunkSize: h.Params.ChunkSize}
	for _, r := range h.Recips {
		s, k := LockQuantumSafe(r.Alg)
		in.Locks = append(in.Locks, LockInfo{r.Alg, r.KeyID, s, k})
	}
	return in
}

// InspectFile is Inspect on a path.
func InspectFile(path string) (*Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Inspect(f)
}

// VerifyFile decrypts a file with e.Old and checks every chunk. It returns the plaintext SHA-256.
func (e *Engine) VerifyFile(path string) (string, error) {
	if e.Old == nil {
		return "", errors.New("no keys to verify with")
	}
	return hashPlain(path, e.Old)
}

// ChangeLocks adds locks (e.Target) to a file and/or removes locks by key id,
// in place, without touching the data blocks. The result must keep at least one lock.
func (e *Engine) ChangeLocks(path string, remove []string, dryRun bool) Result {
	res := Result{Path: path}
	fail := func(st string, err error) Result { res.Status, res.Detail = st, err.Error(); return res }
	f, err := os.Open(path)
	if err != nil {
		return fail("failed", err)
	}
	defer f.Close()
	st, _ := f.Stat()
	h, err := readHeader(f)
	if errors.Is(err, ErrNotLockswap) {
		res.Status = "skipped-not-lockswap"
		return res
	}
	if err != nil {
		return fail("failed", err)
	}
	res.From = describe(h)
	rm := map[string]bool{}
	for _, id := range remove {
		rm[id] = true
	}
	var keep []Recipient
	have := map[string]bool{}
	for _, r := range h.Recips {
		if !rm[r.KeyID] {
			keep = append(keep, r)
			have[r.KeyID] = true
		}
	}
	dek, err := e.Old.unlock(h.Recips)
	if err != nil {
		return fail("failed-unlock", err)
	}
	var add []Recipient
	if e.Target != nil && (len(e.Target.Pubs) > 0 || e.Target.Pass != "") {
		all, err := e.Target.recipients(dek)
		if err != nil {
			return fail("failed", err)
		}
		for _, r := range all {
			if !have[r.KeyID] {
				add = append(add, r)
			}
		}
	}
	if len(add) == 0 && len(keep) == len(h.Recips) {
		res.Status = "skipped-current"
		return res
	}
	final := append(keep, add...)
	if len(final) == 0 {
		return fail("refused", errors.New("this would leave the file with no lock"))
	}
	res.To = describe(&Header{Params: h.Params, Recips: final})
	if dryRun {
		res.Status = "would-change"
		return res
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".lockswap-*")
	if err != nil {
		return fail("failed", err)
	}
	defer os.Remove(tmp.Name())
	err = writeHeader(tmp, h.ParamsRaw, final)
	if err == nil {
		_, err = io.Copy(tmp, f)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail("failed", err)
	}
	os.Chmod(tmp.Name(), st.Mode().Perm())
	// verify the new file still opens to the same data before replacing
	nu := e.Verify
	if nu == nil {
		nu = e.Old
	}
	a, e1 := hashPlain(path, e.Old)
	b, e2 := hashPlain(tmp.Name(), nu)
	if e1 != nil || e2 != nil || a != b {
		return fail("failed-verify", fmt.Errorf("old=%v new=%v match=%v", e1, e2, a == b))
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fail("failed", err)
	}
	res.Status = "locks-changed"
	emit(e.OnResult, res)
	return res
}

// ChangeLocksTree applies ChangeLocks to every file under root.
func (e *Engine) ChangeLocksTree(root string, remove []string, dryRun bool) ([]Result, error) {
	files, err := listFiles(root, e.Filter)
	if err != nil {
		return nil, err
	}
	var out []Result
	for _, rel := range files {
		out = append(out, e.ChangeLocks(filepath.Join(root, rel), remove, dryRun))
	}
	return out, nil
}

// Pipeline is the staged, resumable migration (stage, cutover, purge, rollback).
type Pipeline struct {
	Engine    *Engine
	Src       string
	Stage     string // staging dir, must be outside Src
	StatePath string
	Dual      bool // keep the old lock valid next to the new one while staging
}

func (p *Pipeline) state() (*State, error) {
	if p.Src == "" || p.Stage == "" || p.StatePath == "" {
		return nil, errors.New("pipeline needs Src, Stage and StatePath")
	}
	sa, _ := filepath.Abs(p.Src)
	ta, _ := filepath.Abs(p.Stage)
	if ta == sa || strings.HasPrefix(ta+string(filepath.Separator), sa+string(filepath.Separator)) {
		return nil, errors.New("Stage must be outside Src")
	}
	return loadState(p.StatePath, p.Src, p.Stage)
}

// RunStage writes verified new copies into Stage. Originals are untouched.
func (p *Pipeline) RunStage() (map[string]int, error) {
	e := p.Engine
	if e.Verify == nil {
		return nil, errors.New("Verify is required: nothing is staged without verification")
	}
	s, err := p.state()
	if err != nil {
		return nil, err
	}
	t := e.Target
	if p.Dual && e.Old != nil {
		nt := &Target{Pass: t.Pass, Pubs: append([]*KeyFile{}, t.Pubs...)}
		for _, k := range e.Old.Keys {
			nt.Pubs = append(nt.Pubs, k.PublicOnly())
		}
		t = nt
	}
	o := e.options(p.Src, "", false, false)
	o.Target = t
	alg := e.DataAlg
	if alg == "" {
		alg = DataAES256
	}
	so := &StageOpts{Opts: o, Verify: e.Verify, Alg: alg, Legacy: e.Legacy}
	if err := runStage(s, p.StatePath, so); err != nil {
		return nil, err
	}
	return stateSummary(s), nil
}

// RunCutover swaps staged files in. The old file is kept as NAME.legacy.
func (p *Pipeline) RunCutover() (map[string]int, error) {
	s, err := p.state()
	if err != nil {
		return nil, err
	}
	if err := runCutover(s, p.StatePath); err != nil {
		return nil, err
	}
	return stateSummary(s), nil
}

// RunPurge deletes .legacy files after the live file re-verifies. Without confirm it only reports.
func (p *Pipeline) RunPurge(confirm bool) ([]Result, error) {
	if p.Engine.Verify == nil {
		return nil, errors.New("Verify is required for purge")
	}
	s, err := p.state()
	if err != nil {
		return nil, err
	}
	return runPurge(s, p.StatePath, p.Engine.Verify, confirm)
}

// RunRollback restores the originals of every cut-over file that has not been purged.
func (p *Pipeline) RunRollback() ([]Result, error) {
	s, err := p.state()
	if err != nil {
		return nil, err
	}
	return runRollback(s, p.StatePath)
}

// Status summarises the journal: counts per state.
func (p *Pipeline) Status() (map[string]int, error) {
	s, err := p.state()
	if err != nil {
		return nil, err
	}
	return stateSummary(s), nil
}

// Failures lists journal entries that failed or conflict.
func (p *Pipeline) Failures() ([]Result, error) {
	s, err := p.state()
	if err != nil {
		return nil, err
	}
	var out []Result
	for rel, e := range s.Entries {
		if strings.HasPrefix(e.Status, "failed") || strings.HasPrefix(e.Status, "conflict") {
			out = append(out, Result{Path: filepath.Join(p.Src, rel), Status: e.Status, Detail: e.Detail})
		}
	}
	return out, nil
}
