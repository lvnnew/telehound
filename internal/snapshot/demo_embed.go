package snapshot

import (
	_ "embed"
	"encoding/json"
)

// DemoJSON is the bundled demo cluster snapshot (same content as examples/demo.json).
//
//go:embed embed/demo.json
var DemoJSON []byte

// DemoBeforeJSON is the older demo snapshot used by `telehound demo --diff`.
//
//go:embed embed/demo-before.json
var DemoBeforeJSON []byte

// LoadDemo returns the embedded demo snapshot.
func LoadDemo() (*Snapshot, error) {
	return loadEmbedded(DemoJSON)
}

// LoadDemoBefore returns the embedded older demo snapshot for diff demos.
func LoadDemoBefore() (*Snapshot, error) {
	return loadEmbedded(DemoBeforeJSON)
}

func loadEmbedded(raw []byte) (*Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	s.NormalizeBots()
	return &s, nil
}

// DemoPath resolves the demo snapshot file path relative to the working directory.
func DemoPath() string {
	return "examples/demo.json"
}

// DemoBeforePath resolves the older demo snapshot path for diff demos.
func DemoBeforePath() string {
	return "examples/demo-before.json"
}
