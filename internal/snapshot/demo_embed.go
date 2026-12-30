package snapshot

import (
	_ "embed"
	"encoding/json"
)

// DemoJSON is the bundled demo cluster snapshot (same content as examples/demo.json).
//
//go:embed embed/demo.json
var DemoJSON []byte

// LoadDemo returns the embedded demo snapshot.
func LoadDemo() (*Snapshot, error) {
	var s Snapshot
	if err := json.Unmarshal(DemoJSON, &s); err != nil {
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
