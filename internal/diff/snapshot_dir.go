package diff

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Snapshot file naming: telehound-YYYYMMDD-HHMMSS.json (UTC), optional -N suffix.
var snapshotNameRe = regexp.MustCompile(`^telehound-\d{8}-\d{6}(-\d+)?\.json$`)

// SnapshotFileName returns a timestamped snapshot filename for t (UTC).
func SnapshotFileName(t time.Time) string {
	return fmt.Sprintf("telehound-%s.json", t.UTC().Format("20060102-150405"))
}

// IsSnapshotFile reports whether name matches our managed naming pattern.
func IsSnapshotFile(name string) bool {
	return snapshotNameRe.MatchString(filepath.Base(name))
}

// WriteTimestamped saves snap into dir with a managed name (atomic temp+rename,
// 0600), never overwrites an existing same-second file, and optionally prunes.
func WriteTimestamped(dir string, data []byte, keep int) (path string, pruned int, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", 0, err
	}
	now := time.Now().UTC()
	base := SnapshotFileName(now)
	path = filepath.Join(dir, base)
	for n := 2; fileExists(path); n++ {
		name := fmt.Sprintf("telehound-%s-%d.json", now.Format("20060102-150405"), n)
		path = filepath.Join(dir, name)
	}
	tmp, err := os.CreateTemp(dir, ".telehound-*.tmp")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", 0, err
	}
	cleanup = false
	if keep > 0 {
		pruned, err = PruneSnapshotDir(dir, keep)
		if err != nil {
			return path, pruned, err
		}
	}
	return path, pruned, nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// ListSnapshotFiles returns managed snapshot paths in dir, newest first.
func ListSnapshotFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if IsSnapshotFile(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(dir, n)
	}
	return out, nil
}

// LatestPair returns the two newest managed snapshots (older, newer).
func LatestPair(dir string) (oldPath, newPath string, err error) {
	files, err := ListSnapshotFiles(dir)
	if err != nil {
		return "", "", err
	}
	if len(files) < 2 {
		return "", "", fmt.Errorf("need at least 2 snapshots in %s matching telehound-YYYYMMDD-HHMMSS.json (found %d)", dir, len(files))
	}
	return files[1], files[0], nil
}

// PreviousSnapshot returns the newest managed snapshot that is not excludePath.
func PreviousSnapshot(dir, excludePath string) (string, error) {
	files, err := ListSnapshotFiles(dir)
	if err != nil {
		return "", err
	}
	excl, _ := filepath.Abs(excludePath)
	for _, p := range files {
		abs, _ := filepath.Abs(p)
		if abs == excl {
			continue
		}
		return p, nil
	}
	return "", nil
}

// PruneSnapshotDir deletes oldest managed snapshots beyond keep. Non-matching files are untouched.
func PruneSnapshotDir(dir string, keep int) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	files, err := ListSnapshotFiles(dir)
	if err != nil {
		return 0, err
	}
	if len(files) <= keep {
		return 0, nil
	}
	var pruned int
	for _, p := range files[keep:] {
		if err := os.Remove(p); err != nil {
			return pruned, err
		}
		pruned++
	}
	return pruned, nil
}

// LooksLikeDir reports whether path is an existing directory.
func LooksLikeDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

// SanitizeClusterForFilename returns a filesystem-safe cluster fragment.
func SanitizeClusterForFilename(cluster string) string {
	cluster = strings.TrimSpace(cluster)
	if cluster == "" {
		return "cluster"
	}
	var b strings.Builder
	for _, r := range cluster {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == '.':
			b.WriteByte('-')
		}
	}
	s := b.String()
	if s == "" {
		return "cluster"
	}
	return s
}
