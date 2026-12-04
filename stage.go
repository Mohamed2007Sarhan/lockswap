package lockswap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Staged, resumable migration: stage -> cutover -> purge.
//   stage   writes verified new copies into a staging dir. Originals untouched.
//   cutover swaps staged files in, keeping the old file as NAME.legacy.
//   purge   deletes NAME.legacy only after the live file re-verifies.
// Progress is journaled in a state file after every file, so a crash or
// Ctrl-C can be resumed by running the same command again.

type Entry struct {
	SrcSHA   string `json:"src_sha256"`
	StageSHA string `json:"stage_sha256,omitempty"`
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
}

type State struct {
	Src     string            `json:"src"`
	Stage   string            `json:"stage"`
	Entries map[string]*Entry `json:"entries"`
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadState(path, src, stage string) (*State, error) {
	s := &State{Src: src, Stage: stage, Entries: map[string]*Entry{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	if s.Src != src || s.Stage != stage {
		return nil, errors.New("state file belongs to a different --src/--stage")
	}
	return s, nil
}

func (s *State) save(path string) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func listFiles(root string, flt *Filter) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() && !strings.HasSuffix(p, ".legacy") && !strings.Contains(filepath.Base(p), ".lockswap-") {
			rel, _ := filepath.Rel(root, p)
			if flt.Match(rel) {
				out = append(out, rel)
			}
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

type StageOpts struct {
	Opts   *Options // old keys, target, data alg (migrate mode)
	Legacy *Legacy  // non-nil: convert mode
	Alg    string
	Verify *Unlocker
}

func runStage(s *State, statePath string, so *StageOpts) error {
	files, err := listFiles(s.Src, so.Opts.Filter)
	if err != nil {
		return err
	}
	for _, rel := range files {
		src := filepath.Join(s.Src, rel)
		sum, err := sha256File(src)
		if err != nil {
			return err
		}
		e := s.Entries[rel]
		if e != nil && e.SrcSHA == sum && (e.Status == "staged-verified" || e.Status == "skipped" || e.Status == "cutover-done" || e.Status == "purged") {
			continue
		}
		if e != nil && (e.Status == "cutover-done" || e.Status == "purged") {
			continue // src now holds the new file, hash differs by design
		}
		dst := filepath.Join(s.Stage, rel)
		var r Result
		if so.Legacy != nil {
			r = convertFile(src, dst, so.Legacy, so.Opts.Target, so.Alg, so.Verify, false)
		} else {
			o := *so.Opts
			o.Verify = so.Verify
			r = migrateFile(src, dst, &o)
		}
		ne := &Entry{SrcSHA: sum, Detail: r.Detail}
		switch {
		case r.Status == "migrated-verified" || r.Status == "converted-verified":
			ne.Status = "staged-verified"
			ne.StageSHA, _ = sha256File(dst)
		case strings.HasPrefix(r.Status, "skipped"):
			ne.Status = "skipped"
			ne.Detail = r.Status
		default:
			ne.Status = r.Status
		}
		s.Entries[rel] = ne
		if so.Opts.OnResult != nil {
			so.Opts.OnResult(Result{Path: src, Status: ne.Status, Detail: ne.Detail})
		}
		if err := s.save(statePath); err != nil {
			return err
		}
	}
	return nil
}

func copyTo(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".lockswap-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		return err
	}
	os.Chmod(tmp.Name(), mode)
	return os.Rename(tmp.Name(), dst)
}

func runCutover(s *State, statePath string) error {
	for rel, e := range s.Entries {
		if e.Status != "staged-verified" {
			continue
		}
		src := filepath.Join(s.Src, rel)
		stg := filepath.Join(s.Stage, rel)
		cur, err := sha256File(src)
		if err != nil {
			e.Status, e.Detail = "failed-cutover", err.Error()
			continue
		}
		if cur == e.StageSHA { // resumed after a crash mid-way
			e.Status = "cutover-done"
		} else if cur != e.SrcSHA {
			e.Status, e.Detail = "conflict-src-changed", "source changed after staging; re-run stage"
		} else if ss, _ := sha256File(stg); ss != e.StageSHA {
			e.Status, e.Detail = "failed-cutover", "staged file changed or missing"
		} else {
			st, _ := os.Stat(src)
			if _, err := os.Stat(src + ".legacy"); err != nil {
				if err := os.Link(src, src+".legacy"); err != nil {
					if err := copyTo(src, src+".legacy", st.Mode().Perm()); err != nil {
						e.Status, e.Detail = "failed-cutover", err.Error()
						continue
					}
				}
			}
			if err := copyTo(stg, src, st.Mode().Perm()); err != nil {
				e.Status, e.Detail = "failed-cutover", err.Error()
				continue
			}
			e.Status = "cutover-done"
		}
		if err := s.save(statePath); err != nil {
			return err
		}
	}
	return s.save(statePath)
}

func runPurge(s *State, statePath string, v *Unlocker, confirm bool) ([]Result, error) {
	var out []Result
	var rels []string
	for rel := range s.Entries {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		e := s.Entries[rel]
		if e.Status != "cutover-done" {
			continue
		}
		live := filepath.Join(s.Src, rel)
		r := Result{Path: live + ".legacy"}
		if sum, err := sha256File(live); err != nil || sum != e.StageSHA {
			r.Status, r.Detail = "refused-live-file-differs", "live file does not match verified staged copy"
			out = append(out, r)
			continue
		}
		if _, err := hashPlain(live, v); err != nil {
			r.Status, r.Detail = "refused-verify-failed", err.Error()
			out = append(out, r)
			continue
		}
		if !confirm {
			r.Status = "would-purge"
			out = append(out, r)
			continue
		}
		if err := os.Remove(live + ".legacy"); err != nil && !errors.Is(err, os.ErrNotExist) {
			r.Status, r.Detail = "failed", err.Error()
		} else {
			r.Status = "purged"
			e.Status = "purged"
			s.save(statePath)
		}
		out = append(out, r)
	}
	return out, nil
}

func stateSummary(s *State) map[string]int {
	m := map[string]int{}
	for _, e := range s.Entries {
		m[e.Status]++
	}
	return m
}

var _ = fmt.Sprint

// runRollback undoes a cutover: for every cutover-done file whose .legacy copy
// still matches the original, the original is put back. Purged files cannot be rolled back.
func runRollback(s *State, statePath string) ([]Result, error) {
	var out []Result
	var rels []string
	for rel := range s.Entries {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		e := s.Entries[rel]
		if e.Status != "cutover-done" {
			continue
		}
		live := filepath.Join(s.Src, rel)
		leg := live + ".legacy"
		r := Result{Path: live}
		sum, err := sha256File(leg)
		switch {
		case err != nil:
			r.Status, r.Detail = "refused-no-legacy-copy", err.Error()
		case sum != e.SrcSHA:
			r.Status, r.Detail = "refused-legacy-differs", "legacy copy does not match the original hash"
		default:
			st, _ := os.Stat(leg)
			if err := copyTo(leg, live, st.Mode().Perm()); err != nil {
				r.Status, r.Detail = "failed", err.Error()
			} else {
				os.Remove(leg)
				e.Status = "rolled-back"
				r.Status = "rolled-back"
				if err := s.save(statePath); err != nil {
					return out, err
				}
			}
		}
		out = append(out, r)
	}
	return out, nil
}
