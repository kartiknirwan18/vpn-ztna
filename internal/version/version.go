// Package version holds build version metadata injected at link time.
package version

import "fmt"

// Version, Commit, and Date are overridden via -ldflags at build time.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String formats a single-line version banner for CLI --version output.
func String(binary string) string {
	return fmt.Sprintf("%s %s (commit=%s built=%s)", binary, Version, Commit, Date)
}
