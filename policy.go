package lockswap

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// Policy is a set of rules a lockswap file must satisfy. Audit reports violations.
type Policy struct {
	ForbidLocks        []string `json:"forbid_locks,omitempty"`         // e.g. ["rsa-oaep-sha256"]
	AllowLocks         []string `json:"allow_locks,omitempty"`          // if set, every lock must be in this list
	RequireQuantumSafe bool     `json:"require_quantum_safe,omitempty"` // at least one quantum-safe lock, and no unsafe ones
	MinDataKeyBits     int      `json:"min_data_key_bits,omitempty"`    // e.g. 256
	MinLocks           int      `json:"min_locks,omitempty"`            // e.g. 2 for escrow setups
	ForbidPlaintext    bool     `json:"forbid_plaintext,omitempty"`     // audit: flag files that are not lockswap files
}

// Violation is one broken rule for one file.
type Violation struct {
	Path   string `json:"path"`
	Rule   string `json:"rule"`
	Detail string `json:"detail,omitempty"`
}

// LoadPolicy reads a policy JSON file.
func LoadPolicy(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &p, nil
}

func in(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Check returns the rules a header breaks (empty means compliant).
func (p *Policy) Check(h *Header) []Violation {
	var v []Violation
	add := func(rule, f string, a ...any) { v = append(v, Violation{Rule: rule, Detail: fmt.Sprintf(f, a...)}) }
	safeCount := 0
	for _, r := range h.Recips {
		if in(p.ForbidLocks, r.Alg) {
			add("forbid_locks", "lock %s is forbidden", r.Alg)
		}
		if len(p.AllowLocks) > 0 && !in(p.AllowLocks, r.Alg) {
			add("allow_locks", "lock %s is not allowed", r.Alg)
		}
		safe, known := LockQuantumSafe(r.Alg)
		if safe {
			safeCount++
		} else if p.RequireQuantumSafe {
			add("require_quantum_safe", "lock %s is not quantum safe (known=%v)", r.Alg, known)
		}
	}
	if p.RequireQuantumSafe && safeCount == 0 {
		add("require_quantum_safe", "no quantum-safe lock present")
	}
	if p.MinLocks > 0 && len(h.Recips) < p.MinLocks {
		add("min_locks", "%d lock(s), need %d", len(h.Recips), p.MinLocks)
	}
	if p.MinDataKeyBits > 0 {
		if c, ok := getCipher(h.Params.Alg); !ok {
			add("min_data_key_bits", "unknown data cipher %s", h.Params.Alg)
		} else if c.SecurityBits() < p.MinDataKeyBits {
			add("min_data_key_bits", "%s has %d bits, need %d", c.Name(), c.SecurityBits(), p.MinDataKeyBits)
		}
	}
	return v
}

// Audit walks root and checks every file against the policy.
func Audit(root string, p *Policy, flt *Filter) ([]Violation, error) {
	var out []Violation
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		if rel, _ := filepath.Rel(root, path); !flt.Match(rel) {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		h, err := readHeader(f)
		if err != nil {
			if p.ForbidPlaintext {
				out = append(out, Violation{Path: path, Rule: "forbid_plaintext", Detail: "not a lockswap file"})
			}
			return nil
		}
		for _, v := range p.Check(h) {
			v.Path = path
			out = append(out, v)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Rule < out[j].Rule
	})
	return out, err
}
