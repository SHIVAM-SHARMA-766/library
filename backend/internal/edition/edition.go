// Package edition says which product this binary is and what it serves:
// CVE intelligence, the security library, news and advisories, threat
// intel, the IP and passive scanners and SBOM scans.
package edition

const (
	Full = "full"
	Free = "free"
)

// Name is this binary's edition.
func Name() string { return name }

// IsFree reports whether this is the free edition.
func IsFree() bool { return name == Free }

// Features lists what this edition serves, for the web app to show or hide
// its pages. Feature names are stable API.
func Features() []string { return append([]string(nil), features...) }

// freeFeatures are in every edition.
var freeFeatures = []string{"intel", "library", "frameworks", "news", "threats", "scanner", "sbom"}
