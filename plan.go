package lockswap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Plan is a declarative migration description, kept in a JSON file so a whole
// migration is reviewable, repeatable and can live in version control. Relative
// paths are resolved against the directory of the plan file. Passphrases are
// never stored in a plan; they come from the environment (see Secrets).
type Plan struct {
	Name         string   `json:"name,omitempty"`
	Src          string   `json:"src"`
	Stage        string   `json:"stage"`
	State        string   `json:"state"`
	OldKeys      []string `json:"old_keys,omitempty"`
	To           []string `json:"to"`
	VerifyKeys   []string `json:"verify_keys"`
	DataAlg      string   `json:"data_alg,omitempty"`
	Dual         bool     `json:"dual,omitempty"`
	FromFormat   string   `json:"from_format,omitempty"`
	LegacyKeyHex string   `json:"legacy_key_hex,omitempty"`
	LegacyIter   int      `json:"legacy_iter,omitempty"`
	Filter       *Filter  `json:"filter,omitempty"`
	Policy       *Policy  `json:"policy,omitempty"`
	Log          string   `json:"log,omitempty"` // JSONL audit log of every file result
}

// Secrets are the passphrases a plan may need. The CLI fills them from
// LOCKSWAP_PASSPHRASE, LOCKSWAP_NEW_PASSPHRASE, LOCKSWAP_LEGACY_PASSPHRASE and LOCKSWAP_KEY_PASSPHRASE.
type Secrets struct {
	Old, New, Legacy, KeyPass string
}

// LoadPlan reads and validates a plan file.
func LoadPlan(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	dir := filepath.Dir(path)
	fix := func(s *string) {
		if *s != "" && !filepath.IsAbs(*s) {
			*s = filepath.Join(dir, *s)
		}
	}
	fix(&p.Src)
	fix(&p.Stage)
	fix(&p.State)
	fix(&p.Log)
	for _, l := range [][]string{p.OldKeys, p.To, p.VerifyKeys} {
		for i := range l {
			fix(&l[i])
		}
	}
	return &p, p.Validate()
}

// Validate checks the plan for mistakes that would otherwise show up half way through.
func (p *Plan) Validate() error {
	if p.Src == "" || p.Stage == "" || p.State == "" {
		return errors.New("plan needs src, stage and state")
	}
	if len(p.To) == 0 {
		return errors.New("plan needs at least one key in \"to\"")
	}
	if len(p.VerifyKeys) == 0 {
		return errors.New("plan needs \"verify_keys\": nothing is staged or purged without verification")
	}
	if p.FromFormat == "" && len(p.OldKeys) == 0 {
		return errors.New("plan needs \"old_keys\" (or \"from_format\" for legacy data)")
	}
	if p.FromFormat != "" {
		if _, ok := getFormat(p.FromFormat); !ok {
			return fmt.Errorf("unknown from_format %q (registered: %v)", p.FromFormat, Formats())
		}
	}
	if p.DataAlg != "" {
		if _, ok := getCipher(p.DataAlg); !ok {
			return fmt.Errorf("unknown data_alg %q (registered: %v)", p.DataAlg, Ciphers())
		}
	}
	return nil
}

func loadAll(paths []string, pass string) ([]*KeyFile, error) {
	var out []*KeyFile
	for _, p := range paths {
		k, err := LoadKey(p, pass)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// Pipeline builds the staged pipeline described by the plan.
func (p *Plan) Pipeline(s Secrets) (*Pipeline, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	olds, err := loadAll(p.OldKeys, s.KeyPass)
	if err != nil {
		return nil, err
	}
	pubs, err := loadAll(p.To, "")
	if err != nil {
		return nil, err
	}
	vks, err := loadAll(p.VerifyKeys, s.KeyPass)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		Old:     &Unlocker{Keys: olds, Pass: s.Old},
		Target:  &Target{Pubs: pubs, Pass: s.New},
		DataAlg: p.DataAlg,
		Verify:  &Unlocker{Keys: vks, Pass: s.New},
		Filter:  p.Filter,
	}
	if p.FromFormat != "" {
		e.Legacy = &Legacy{Format: p.FromFormat, Pass: s.Legacy, KeyHex: p.LegacyKeyHex, Iter: p.LegacyIter}
	}
	if p.Log != "" {
		l := &JSONLLog{Path: p.Log}
		e.OnResult = l.Write
	}
	return &Pipeline{Engine: e, Src: p.Src, Stage: p.Stage, StatePath: p.State, Dual: p.Dual}, nil
}

// Audit checks p.Src against p.Policy.
func (p *Plan) Audit() ([]Violation, error) {
	if p.Policy == nil {
		return nil, errors.New("plan has no policy")
	}
	return Audit(p.Src, p.Policy, p.Filter)
}

// SamplePlan returns a starting point for `lockswap plan init`.
func SamplePlan() *Plan {
	return &Plan{
		Name: "rsa-to-hybrid", Src: "data", Stage: "../lockswap-stage", State: "lockswap-state.json",
		OldKeys: []string{"old.key.json"}, To: []string{"new.pub.json"}, VerifyKeys: []string{"new.key.json"},
		Dual:   false,
		Filter: &Filter{Exclude: []string{"*.tmp", "*.bak"}},
		Policy: &Policy{RequireQuantumSafe: true, MinDataKeyBits: 256, ForbidLocks: []string{TypeRSA}},
		Log:    "lockswap-log.jsonl",
	}
}

// JSONLLog appends one JSON line per Result, with a timestamp. Safe for concurrent use.
type JSONLLog struct {
	Path string
	mu   sync.Mutex
}

func (l *JSONLLog) Write(r Result) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(struct {
		Time string `json:"time"`
		Result
	}{time.Now().UTC().Format(time.RFC3339), r})
	f.Write(append(b, '\n'))
}
