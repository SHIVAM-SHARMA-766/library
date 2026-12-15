package syncer

// Plan describes what a source's sync does, for the sources views: the
// upstream requests it makes, whether it updates incrementally from a cursor
// or replaces a snapshot, the tables it writes and what it needs to run.
type Plan struct {
	Mode   string   `json:"mode"` // incremental | snapshot | derived
	Steps  []Step   `json:"steps"`
	Writes []string `json:"writes"`
	Needs  string   `json:"needs,omitempty"`
	Notes  string   `json:"notes,omitempty"`
}

// Step is one upstream request (or local job) a sync makes.
type Step struct {
	Method string `json:"method"` // GET, POST, SQL
	URL    string `json:"url"`
	What   string `json:"what"`
}

// Plans is the description of every source the scheduler knows. An
// edition may add its own (plans_*.go).
var Plans = map[string]Plan{
	SourceStats: {Mode: "derived", Writes: []string{"vendor_stats", "product stats", "cwe_count"},
		Steps: []Step{{Method: "SQL", What: "Refresh the vendor, product and CWE rollups from the stored CVEs"}},
		Notes: "Also runs after new CVE data arrives."},
	"hub-sync": {Mode: "incremental", Writes: []string{"every dataset (see Data licences)"},
		Steps: []Step{
			{Method: "GET", URL: "{HUB_URL}/manifest.json", What: "The hub's signed list of releases, checked against HUB_PUBLIC_KEY"},
			{Method: "GET", URL: "{HUB_URL}/snapshots/{seq}/… · deltas/{seq}/…", What: "A full snapshot for a new install, then the hourly updates after it; each file checked against the manifest"},
		},
		Notes: "Each release is applied in one transaction, so a failed sync leaves the data as it was."},
}
