// Package frameworks lists the security frameworks shown in the Standards
// explorer: NIST SP 800-53, SP 800-171 and the SSDF, CISA's CPGs, and
// original plain-language summaries of ISO/IEC 27001, PCI DSS, SOC 2 and CIS
// Controls.
package frameworks

// Meta describes one framework. Kind "official" is the publisher's own text;
// "summary" is Pahredar's original wording, not the standard itself.
type Meta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Short       string `json:"short"`
	Publisher   string `json:"publisher"`
	Version     string `json:"version"`
	URL         string `json:"url"`
	Kind        string `json:"kind"`
	Category    string `json:"category"` // framework | catalogue | standard
	Description string `json:"description"`
	Notice      string `json:"notice,omitempty"`
}

const summaryNotice = "Original plain-language summaries written for Pahredar — not the official text. Control numbers and short names identify the published requirements; consult the official standard from its publisher for the authoritative wording."

// Registry lists the frameworks in display order.
var Registry = []Meta{
	{ID: "nist-800-53", Category: "catalogue", Name: "NIST SP 800-53 Rev. 5", Short: "800-53", Publisher: "NIST", Version: "5.2.0", Kind: "official",
		URL:         "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
		Description: "The full catalogue of security and privacy controls for information systems, with Low, Moderate, High and Privacy baselines."},
	{ID: "nist-800-171", Category: "catalogue", Name: "NIST SP 800-171 Rev. 3", Short: "800-171", Publisher: "NIST", Version: "Rev. 3", Kind: "official",
		URL:         "https://csrc.nist.gov/pubs/sp/800/171/r3/final",
		Description: "Requirements for protecting Controlled Unclassified Information in non-federal systems — the basis of CMMC."},
	{ID: "nist-ssdf", Category: "framework", Name: "NIST SSDF (SP 800-218)", Short: "SSDF", Publisher: "NIST", Version: "1.1", Kind: "official",
		URL:         "https://csrc.nist.gov/pubs/sp/800/218/final",
		Description: "Secure Software Development Framework: practices and tasks for building secure software, cross-referenced to other standards."},
	{ID: "cisa-cpg", Category: "framework", Name: "CISA Cross-Sector CPGs", Short: "CPG", Publisher: "CISA", Version: "1.0.1", Kind: "official",
		URL:         "https://www.cisa.gov/cross-sector-cybersecurity-performance-goals",
		Description: "Baseline cybersecurity performance goals for critical infrastructure, each with the ATT&CK techniques it addresses."},
	{ID: "iso-27001", Category: "standard", Name: "ISO/IEC 27001:2022 Annex A", Short: "ISO 27001", Publisher: "ISO/IEC", Version: "2022", Kind: "summary",
		URL: "https://www.iso.org/standard/27001", Notice: summaryNotice,
		Description: "The management-system clauses (4–10) and the 93 Annex A controls, each with implementation steps, audit evidence and common gaps."},
	{ID: "pci-dss", Category: "standard", Name: "PCI DSS v4.0", Short: "PCI DSS", Publisher: "PCI SSC", Version: "4.0", Kind: "summary",
		URL: "https://www.pcisecuritystandards.org/document_library/", Notice: summaryNotice,
		Description: "The twelve requirements for protecting payment card data and their second-level requirements, with implementation steps and what assessors review."},
	{ID: "soc2", Category: "standard", Name: "SOC 2 Trust Services Criteria", Short: "SOC 2", Publisher: "AICPA", Version: "2017 (rev. 2022)", Kind: "summary",
		URL: "https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services", Notice: summaryNotice,
		Description: "Common Criteria for security plus availability, confidentiality, processing integrity and privacy, with points of focus and typical evidence."},
	{ID: "cis-controls", Category: "catalogue", Name: "CIS Critical Security Controls v8", Short: "CIS", Publisher: "Center for Internet Security", Version: "8.1", Kind: "summary",
		URL: "https://www.cisecurity.org/controls", Notice: summaryNotice,
		Description: "Eighteen prioritised controls and their safeguards, tagged by implementation group (IG1–IG3)."},
}
