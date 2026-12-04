package lockswap

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type Result struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type Options struct {
	Old      *Unlocker
	Target   *Target
	DataAlg  string // "" keeps the file's current algorithm
	Verify   *Unlocker
	DryRun   bool
	KeepOld  bool
	Src, Out string
	Filter   *Filter
	OnResult func(Result)
}

func describe(h *Header) string {
	var a []string
	for _, r := range h.Recips {
		a = append(a, r.Alg)
	}
	return strings.Join(a, "+") + "/" + h.Params.Alg
}

func sameIDs(h *Header, want map[string]bool) bool {
	if len(h.Recips) != len(want) {
		return false
	}
	for _, r := range h.Recips {
		if !want[r.KeyID] {
			return false
		}
	}
	return true
}

func hashPlain(path string, u *Unlocker) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h, err := readHeader(f)
	if err != nil {
		return "", err
	}
	dek, err := u.unlock(h.Recips)
	if err != nil {
		return "", err
	}
	hs := sha256.New()
	if err := decryptStream(hs, f, dek, h.Params, h.ParamsRaw); err != nil {
		return "", err
	}
	return hex.EncodeToString(hs.Sum(nil)), nil
}

func migrateFile(src, dst string, o *Options) Result {
	res := Result{Path: src}
	f, err := os.Open(src)
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	defer f.Close()
	st, _ := f.Stat()
	h, err := readHeader(f)
	if errors.Is(err, ErrNotLockswap) {
		res.Status = "skipped-not-lockswap"
		return res
	}
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	res.From = describe(h)
	targetAlg := o.DataAlg
	if targetAlg == "" {
		targetAlg = h.Params.Alg
	}
	if sameIDs(h, o.Target.ids()) && targetAlg == h.Params.Alg {
		res.Status = "skipped-current"
		return res
	}
	dek, err := o.Old.unlock(h.Recips)
	if err != nil {
		res.Status, res.Detail = "failed-unlock", err.Error()
		return res
	}
	var newAlg []string
	for _, p := range o.Target.Pubs {
		newAlg = append(newAlg, p.Type)
	}
	if o.Target.Pass != "" {
		newAlg = append(newAlg, TypePass)
	}
	res.To = strings.Join(newAlg, "+") + "/" + targetAlg
	if o.DryRun {
		res.Status = "would-migrate"
		return res
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lockswap-*")
	if err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if targetAlg == h.Params.Alg {
		// Fast path: only the lock changes, data bytes are copied untouched.
		rs, err := o.Target.recipients(dek)
		if err == nil {
			err = writeHeader(tmp, h.ParamsRaw, rs)
		}
		if err == nil {
			_, err = io.Copy(tmp, f)
		}
		if err != nil {
			tmp.Close()
			res.Status, res.Detail = "failed", err.Error()
			return res
		}
	} else {
		// Data cipher changes too: decrypt and re-encrypt with a fresh key.
		nd, _ := dekSize(targetAlg)
		newDEK := make([]byte, nd)
		fillRandom(newDEK)
		p, raw, err := newParams(targetAlg)
		var rs []Recipient
		if err == nil {
			rs, err = o.Target.recipients(newDEK)
		}
		if err == nil {
			err = writeHeader(tmp, raw, rs)
		}
		if err == nil {
			pr, pw := io.Pipe()
			go func() { pw.CloseWithError(decryptStream(pw, f, dek, h.Params, h.ParamsRaw)) }()
			err = encryptStream(tmp, pr, newDEK, p, raw)
			pr.CloseWithError(err)
		}
		if err != nil {
			tmp.Close()
			res.Status, res.Detail = "failed", err.Error()
			return res
		}
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	os.Chmod(tmpName, st.Mode().Perm())

	verified := false
	if o.Verify != nil {
		a, err1 := hashPlain(src, o.Old)
		b, err2 := hashPlain(tmpName, o.Verify)
		if err1 != nil || err2 != nil || a != b {
			res.Status = "failed-verify"
			res.Detail = fmt.Sprintf("old=%v new=%v match=%v", err1, err2, a == b)
			return res
		}
		verified = true
	}
	if o.KeepOld && src == dst {
		if err := os.Link(src, src+".legacy"); err != nil {
			res.Status, res.Detail = "failed", "keep-old: "+err.Error()
			return res
		}
	}
	if err := os.Rename(tmpName, dst); err != nil {
		res.Status, res.Detail = "failed", err.Error()
		return res
	}
	res.Status = "migrated-unverified"
	if verified {
		res.Status = "migrated-verified"
	}
	return res
}

var randReader io.Reader = rand.Reader

func fillRandom(b []byte) { _, _ = io.ReadFull(randReader, b) }

func walk(o *Options) ([]Result, error) {
	var out []Result
	info, err := os.Stat(o.Src)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		dst := o.Out
		if dst == "" {
			dst = o.Src
		}
		r := migrateFile(o.Src, dst, o)
		emit(o.OnResult, r)
		return []Result{r}, nil
	}
	err = filepath.WalkDir(o.Src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() || strings.HasSuffix(p, ".legacy") {
			return nil
		}
		rel, _ := filepath.Rel(o.Src, p)
		if !o.Filter.Match(rel) || strings.Contains(filepath.Base(p), ".lockswap-") {
			return nil
		}
		dst := p
		if o.Out != "" {
			dst = filepath.Join(o.Out, rel)
		}
		r := migrateFile(p, dst, o)
		emit(o.OnResult, r)
		out = append(out, r)
		return nil
	})
	return out, err
}

// Filter selects files by glob. Patterns match the slash-separated relative path or the base name.
type Filter struct {
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`
}

func globAny(pats []string, rel string) bool {
	rel = filepath.ToSlash(rel)
	for _, p := range pats {
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
		if ok, _ := path.Match(p, path.Base(rel)); ok {
			return true
		}
	}
	return false
}

// Match reports whether rel passes the filter. A nil Filter matches everything.
func (f *Filter) Match(rel string) bool {
	if f == nil {
		return true
	}
	if len(f.Include) > 0 && !globAny(f.Include, rel) {
		return false
	}
	return !globAny(f.Exclude, rel)
}

func emit(on func(Result), r Result) {
	if on != nil {
		on(r)
	}
}

func classify(h *Header) (string, []string) {
	status, notes := "pq-safe", []string{}
	for _, rc := range h.Recips {
		safe, known := LockQuantumSafe(rc.Alg)
		switch {
		case !known:
			status = "unknown-lock"
			notes = append(notes, "unregistered lock "+rc.Alg)
		case !safe && status != "unknown-lock":
			status = "quantum-vulnerable-lock"
		}
	}
	if status == "pq-safe" {
		if c, ok := getCipher(h.Params.Alg); ok && c.SecurityBits() < 256 {
			status = "weak-margin-data-cipher"
		}
	}
	return status, notes
}

func scanTree(root string, flt *Filter) ([]Result, error) {
	var out []Result
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		if rel, _ := filepath.Rel(root, p); !flt.Match(rel) {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		h, err := readHeader(f)
		if err != nil {
			return nil
		}
		st, notes := classify(h)
		r := Result{Path: p, From: describe(h), Status: st}
		if len(notes) > 0 {
			r.Detail = strings.Join(notes, "; ")
		}
		out = append(out, r)
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, err
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}
