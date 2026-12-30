//go:build ignore

package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/lvnnew/telehound/internal/snapshot"
)

func main() {
	root, _ := os.Getwd()
	out := filepath.Join(root, "examples", "scale.json")
	f, err := os.Create(out)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(snapshot.ScaleCluster()); err != nil {
		panic(err)
	}
}
