package lockswap

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Report is a post-quantum readiness inventory of a tree of lockswap files.
type Report struct {
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	Root        string         `json:"root"`
	Files       int            `json:"files"`
	ByStatus    map[string]int `json:"by_status"`
	ByLock      map[string]int `json:"by_lock"`
	ByDataAlg   map[string]int `json:"by_data_cipher"`
	QuantumSafe int            `json:"quantum_safe_files"`
	ReadyPct    float64        `json:"quantum_ready_percent"`
	Items       []ReportItem   `json:"items"`
}

type ReportItem struct {
	Path   string   `json:"path"`
	Status string   `json:"status"`
	Locks  []string `json:"locks"`
	Cipher string   `json:"data_cipher"`
	Notes  string   `json:"notes,omitempty"`
}

// BuildReport scans root and summarises it. Plain or foreign files are not counted.
func BuildReport(root string, flt *Filter) (*Report, error) {
	rs, err := scanTree(root, flt)
	if err != nil {
		return nil, err
	}
	rp := &Report{Tool: "lockswap", Version: Version, Root: root,
		ByStatus: map[string]int{}, ByLock: map[string]int{}, ByDataAlg: map[string]int{}}
	for _, r := range rs {
		it := ReportItem{Path: r.Path, Status: r.Status, Notes: r.Detail}
		// From looks like "rsa+x25519/aes-256-gcm"; keep the raw pieces
		parts := strings.SplitN(r.From, "/", 2)
		if len(parts) == 2 {
			it.Locks = strings.Split(parts[0], "+")
			it.Cipher = parts[1]
		}
		for _, l := range it.Locks {
			rp.ByLock[l]++
		}
		if it.Cipher != "" {
			rp.ByDataAlg[it.Cipher]++
		}
		rp.ByStatus[r.Status]++
		if r.Status == "pq-safe" {
			rp.QuantumSafe++
		}
		rp.Items = append(rp.Items, it)
	}
	rp.Files = len(rp.Items)
	if rp.Files > 0 {
		rp.ReadyPct = float64(rp.QuantumSafe) * 100 / float64(rp.Files)
	}
	return rp, nil
}

// Write renders the report as json, csv, md or sarif.
func (rp *Report) Write(w io.Writer, format string) error {
	switch format {
	case "", "json":
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(rp)
	case "csv":
		c := csv.NewWriter(w)
		c.Write([]string{"path", "status", "locks", "data_cipher", "notes"})
		for _, it := range rp.Items {
			c.Write([]string{it.Path, it.Status, strings.Join(it.Locks, "+"), it.Cipher, it.Notes})
		}
		c.Flush()
		return c.Error()
	case "md", "markdown":
		fmt.Fprintf(w, "# Post-quantum readiness report\n\nTool: lockswap %s  \nRoot: `%s`  \nFiles: %d  \n**Quantum-ready: %.1f%%** (%d of %d)\n\n", rp.Version, rp.Root, rp.Files, rp.ReadyPct, rp.QuantumSafe, rp.Files)
		fmt.Fprintln(w, "| Status | Files |\n|---|---|")
		for _, k := range sortedKeys(rp.ByStatus) {
			fmt.Fprintf(w, "| %s | %d |\n", k, rp.ByStatus[k])
		}
		fmt.Fprintln(w, "\n| Lock | Files |\n|---|---|")
		for _, k := range sortedKeys(rp.ByLock) {
			fmt.Fprintf(w, "| %s | %d |\n", k, rp.ByLock[k])
		}
		fmt.Fprint(w, "\n## Needs attention\n\n")
		n := 0
		for _, it := range rp.Items {
			if it.Status != "pq-safe" {
				fmt.Fprintf(w, "- `%s`: %s\n", it.Path, it.Status)
				n++
			}
		}
		if n == 0 {
			fmt.Fprintln(w, "Nothing. Every file uses a quantum-safe lock.")
		}
		return nil
	case "sarif":
		type loc struct {
			PhysicalLocation map[string]any `json:"physicalLocation"`
		}
		var results []map[string]any
		for _, it := range rp.Items {
			if it.Status == "pq-safe" {
				continue
			}
			level := "warning"
			if it.Status == "unknown-lock" {
				level = "note"
			}
			results = append(results, map[string]any{
				"ruleId": it.Status, "level": level,
				"message":   map[string]string{"text": fmt.Sprintf("%s (locks: %s, data cipher: %s)", it.Status, strings.Join(it.Locks, "+"), it.Cipher)},
				"locations": []loc{{map[string]any{"artifactLocation": map[string]string{"uri": it.Path}}}},
			})
		}
		doc := map[string]any{
			"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
			"runs": []any{map[string]any{
				"tool": map[string]any{"driver": map[string]any{"name": "lockswap", "version": rp.Version,
					"informationUri": "https://github.com/Mohamed2007Sarhan/lockswap",
					"rules": []map[string]any{
						{"id": "quantum-vulnerable-lock", "shortDescription": map[string]string{"text": "File is locked with a quantum-vulnerable scheme (RSA)"}},
						{"id": "weak-margin-data-cipher", "shortDescription": map[string]string{"text": "Data cipher has a reduced security margin"}},
						{"id": "unknown-lock", "shortDescription": map[string]string{"text": "Lock scheme is not registered"}},
					}}},
				"results": results,
			}},
		}
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(doc)
	}
	return fmt.Errorf("unknown report format %q (json, csv, md, sarif)", format)
}

func sortedKeys(m map[string]int) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
