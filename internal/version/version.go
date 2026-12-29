package version

// Set via -ldflags at build time.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String returns a human-readable version string.
func String() string {
	if Commit != "" && Commit != "unknown" {
		return Version + " (" + Commit + ")"
	}
	return Version
}
