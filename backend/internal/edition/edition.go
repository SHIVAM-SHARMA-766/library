// Package edition says which product this binary is and what it serves:
// CVE intelligence, the security library, standards, news and advisories, and
// threat intelligence. Both editions serve the same library; the full one also
// collects it from the original sources and publishes it through the hub.
package edition

const (
	Full = "full"
	Free = "free"
)

// Name is this binary's edition.
func Name() string { return name }

// version is set at build time (-ldflags -X): commit date and ID.
var version = "unknown"

// Version names the code this binary was built from.
func Version() string { return version }

// IsFree reports whether this is the free edition.
func IsFree() bool { return name == Free }

// Features lists what this edition serves, for the web app to show or hide
// its pages. Feature names are stable API.
func Features() []string { return append([]string(nil), features...) }

// freeFeatures are in every edition.
var freeFeatures = []string{"intel", "library", "frameworks", "news", "threats"}
