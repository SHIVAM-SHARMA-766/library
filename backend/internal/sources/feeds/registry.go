// Package feeds is the security news, research, vendor PSIRT and government
// advisory feeds Pahredar follows: their names, kinds and how long their
// articles are kept.
package feeds

import (
	"slices"
	"time"
)

// Kind groups feeds for display and for "before NVD" alerting.
const (
	KindVendor     = "vendor"     // vendor PSIRT advisories
	KindGovernment = "government" // national CERTs and cyber agencies
	KindResearch   = "research"   // security research blogs
	KindNews       = "news"       // security news sites
)

// Retention is how long articles of each kind are kept, by their published
// date (or first-seen date when undated). Older items are not stored and
// stored ones are pruned after each run; bookmarked articles are kept.
var Retention = map[string]time.Duration{
	KindGovernment: 60 * 24 * time.Hour,
	KindVendor:     30 * 24 * time.Hour,
	KindResearch:   7 * 24 * time.Hour,
	KindNews:       7 * 24 * time.Hour,
}

type Feed struct {
	Key  string
	Name string
	URL  string
	Kind string
	// Format is how URL is read: RSS/Atom when empty, else FormatGitHub or
	// FormatCERTIn.
	Format string
	// FetchPage reads each new item's page to find CVE IDs the feed text
	// omits. Only for feeds whose items are articles on the publisher's site.
	FetchPage bool
	// MaxItems keeps only the newest items of a very long feed (MSRC lists
	// every CVE it ever published); 0 keeps all.
	MaxItems int
}

const (
	// FormatGitHub reads a repository's published security advisories
	// (GitHub REST API, JSON): projects such as Next.js and PHP publish
	// there instead of in a feed.
	FormatGitHub = "github"
	// FormatCERTIn reads CERT-In's vulnerability note list page; CERT-In
	// has no feed.
	FormatCERTIn = "certin"
	// FormatNVIDIA reads the bulletin table in NVIDIA PSIRT's GitHub
	// repository (one README per year); NVIDIA publishes bulletins only
	// there. "{year}" in URL is the current year, or last year until the
	// new year's README exists.
	FormatNVIDIA = "nvidia"
)

// All is the feed list. Every URL was checked to return a parseable feed
// when added; a feed that starts failing shows up in the sync run's errors.
var All = []Feed{
	// Vendor PSIRTs: advisories often land here before NVD analysis.
	{Key: "cisco-psirt", Name: "Cisco PSIRT", URL: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", Kind: KindVendor},
	{Key: "paloalto-psirt", Name: "Palo Alto Networks", URL: "https://security.paloaltonetworks.com/rss.xml", Kind: KindVendor},
	{Key: "fortinet-psirt", Name: "Fortinet PSIRT", URL: "https://filestore.fortinet.com/fortiguard/rss/ir.xml", Kind: KindVendor},
	{Key: "ivanti", Name: "Ivanti", URL: "https://www.ivanti.com/blog/topics/security-advisory/rss", Kind: KindVendor, FetchPage: true},
	{Key: "ubuntu-usn", Name: "Ubuntu USN", URL: "https://ubuntu.com/security/notices/rss.xml", Kind: KindVendor},
	{Key: "debian-dsa", Name: "Debian DSA", URL: "https://www.debian.org/security/dsa-long", Kind: KindVendor},
	{Key: "zdi-advisories", Name: "Zero Day Initiative", URL: "https://www.zerodayinitiative.com/rss/published/", Kind: KindVendor},
	// Cloud and platform vendors.
	{Key: "aws", Name: "AWS security bulletins", URL: "https://aws.amazon.com/security/security-bulletins/rss/feed/", Kind: KindVendor},
	// Microsoft's Security Update Guide: one item per CVE, Azure and every
	// other Microsoft product, back to the start of the guide.
	{Key: "msrc", Name: "Microsoft MSRC (Windows, Azure, Office)", URL: "https://api.msrc.microsoft.com/update-guide/rss", Kind: KindVendor, MaxItems: 300},
	{Key: "google-cloud", Name: "Google Cloud", URL: "https://cloud.google.com/feeds/google-cloud-security-bulletins.xml", Kind: KindVendor},
	{Key: "gke", Name: "Google Kubernetes Engine", URL: "https://docs.cloud.google.com/feeds/gke-security-bulletins.xml", Kind: KindVendor},
	{Key: "chrome", Name: "Google Chrome releases", URL: "https://chromereleases.googleblog.com/feeds/posts/default", Kind: KindVendor},
	{Key: "oracle", Name: "Oracle", URL: "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml", Kind: KindVendor},
	{Key: "redhat", Name: "Red Hat RHSA", URL: "https://access.redhat.com/security/data/meta/v1/rhsa.rss", Kind: KindVendor, FetchPage: true, MaxItems: 60},
	{Key: "siemens", Name: "Siemens ProductCERT", URL: "https://cert-portal.siemens.com/productcert/rss/advisories.atom", Kind: KindVendor, MaxItems: 150},
	// Software projects and frameworks. Next.js, React, and PHP publish
	// GitHub security advisories rather than a feed.
	{Key: "nextjs", Name: "Next.js", URL: "https://api.github.com/repos/vercel/next.js/security-advisories?per_page=50&sort=published&direction=desc", Kind: KindVendor, Format: FormatGitHub},
	{Key: "react", Name: "React", URL: "https://api.github.com/repos/facebook/react/security-advisories?per_page=50&sort=published&direction=desc", Kind: KindVendor, Format: FormatGitHub},
	{Key: "php", Name: "PHP", URL: "https://api.github.com/repos/php/php-src/security-advisories?per_page=50&sort=published&direction=desc", Kind: KindVendor, Format: FormatGitHub},
	{Key: "nodejs", Name: "Node.js", URL: "https://nodejs.org/en/feed/vulnerability.xml", Kind: KindVendor, FetchPage: true, MaxItems: 30},
	{Key: "ruby", Name: "Ruby", URL: "https://www.ruby-lang.org/en/feeds/news.rss", Kind: KindVendor},
	{Key: "django", Name: "Django", URL: "https://www.djangoproject.com/rss/weblog/", Kind: KindVendor, FetchPage: true},
	{Key: "openssl", Name: "OpenSSL", URL: "https://openssl-library.org/index.xml", Kind: KindVendor, FetchPage: true, MaxItems: 60},
	{Key: "kubernetes", Name: "Kubernetes", URL: "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml", Kind: KindVendor},
	{Key: "gitlab", Name: "GitLab", URL: "https://about.gitlab.com/security-releases.xml", Kind: KindVendor},
	{Key: "jenkins", Name: "Jenkins", URL: "https://www.jenkins.io/security/advisories/rss.xml", Kind: KindVendor, FetchPage: true, MaxItems: 30},
	{Key: "grafana", Name: "Grafana", URL: "https://grafana.com/security/security-advisories/index.xml", Kind: KindVendor, FetchPage: true, MaxItems: 40},
	{Key: "hashicorp", Name: "HashiCorp", URL: "https://discuss.hashicorp.com/c/security/52.rss", Kind: KindVendor},
	{Key: "drupal", Name: "Drupal core", URL: "https://www.drupal.org/security/rss.xml", Kind: KindVendor},
	{Key: "drupal-contrib", Name: "Drupal modules", URL: "https://www.drupal.org/security/contrib/rss.xml", Kind: KindVendor},
	{Key: "wordpress", Name: "WordPress", URL: "https://wordpress.org/news/category/security/feed/", Kind: KindVendor},
	// Every reviewed advisory in the GitHub Advisory Database: npm, PyPI,
	// Maven, Go, Rust, Composer, NuGet, RubyGems, … with the package named.
	{Key: "ghsa", Name: "GitHub Advisory Database", URL: "https://api.github.com/advisories?type=reviewed&per_page=100&sort=published&direction=desc", Kind: KindVendor, Format: FormatGitHub},
	// Network, storage, and hardware vendors.
	{Key: "juniper", Name: "Juniper", URL: "https://supportportal.juniper.net/knowledgerss?type=Security", Kind: KindVendor},
	{Key: "sonicwall", Name: "SonicWall", URL: "https://psirtapi.global.sonicwall.com/api/v1/feed/rss.xml", Kind: KindVendor, MaxItems: 100},
	{Key: "synology", Name: "Synology", URL: "https://www.synology.com/api/rssfeed/security/en-global", Kind: KindVendor, MaxItems: 100},
	{Key: "qnap", Name: "QNAP", URL: "https://www.qnap.com/en/security-advisory/feed", Kind: KindVendor},
	{Key: "nvidia", Name: "NVIDIA", URL: "https://api.github.com/repos/NVIDIA/product-security/contents/{year}/README.md", Kind: KindVendor, Format: FormatNVIDIA},
	// Government: national CERTs and cyber agencies.
	{Key: "cisa", Name: "CISA advisories", URL: "https://www.cisa.gov/cybersecurity-advisories/all.xml", Kind: KindGovernment, FetchPage: true},
	{Key: "cisa-ics", Name: "CISA ICS advisories", URL: "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml", Kind: KindGovernment},
	{Key: "certcc", Name: "CERT/CC", URL: "https://www.kb.cert.org/vulfeed/", Kind: KindGovernment},
	{Key: "cert-in", Name: "CERT-In (India)", URL: "https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLIST02", Kind: KindGovernment, Format: FormatCERTIn, FetchPage: true},
	{Key: "jvn", Name: "JVN, JPCERT/CC and IPA (Japan)", URL: "https://jvn.jp/en/rss/jvn.rdf", Kind: KindGovernment, FetchPage: true},
	{Key: "cccs", Name: "Canadian Centre for Cyber Security", URL: "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en", Kind: KindGovernment},
	{Key: "cert-eu", Name: "CERT-EU", URL: "https://cert.europa.eu/publications/security-advisories-rss", Kind: KindGovernment, FetchPage: true},
	{Key: "cert-fr", Name: "CERT-FR advisories (France)", URL: "https://www.cert.ssi.gouv.fr/avis/feed/", Kind: KindGovernment, FetchPage: true},
	{Key: "cert-fr-alerts", Name: "CERT-FR alerts (France)", URL: "https://www.cert.ssi.gouv.fr/alerte/feed/", Kind: KindGovernment},
	{Key: "ncsc-nl", Name: "NCSC-NL (Netherlands)", URL: "https://advisories.ncsc.nl/rss/advisories", Kind: KindGovernment},
	{Key: "cert-pl", Name: "CERT Polska", URL: "https://cert.pl/en/rss.xml", Kind: KindGovernment},
	{Key: "hkcert", Name: "HKCERT (Hong Kong)", URL: "https://www.hkcert.org/getrss/security-bulletin", Kind: KindGovernment, FetchPage: true},
	{Key: "bsi-cert-bund", Name: "BSI CERT-Bund (Germany)", URL: "https://wid.cert-bund.de/content/public/securityAdvisory/rss", Kind: KindGovernment, FetchPage: true, MaxItems: 150},
	{Key: "ncsc-uk", Name: "NCSC-UK", URL: "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml", Kind: KindGovernment},
	{Key: "cert-br", Name: "CERT.br (Brazil)", URL: "https://www.cert.br/rss/certbr-rss.xml", Kind: KindGovernment},
	// Research.
	{Key: "talos", Name: "Cisco Talos", URL: "https://blog.talosintelligence.com/rss/", Kind: KindResearch, FetchPage: true},
	{Key: "unit42", Name: "Unit 42", URL: "https://unit42.paloaltonetworks.com/feed/", Kind: KindResearch, FetchPage: true},
	{Key: "tenable", Name: "Tenable", URL: "https://www.tenable.com/blog/feed", Kind: KindResearch, FetchPage: true},
	{Key: "projectzero", Name: "Google Project Zero", URL: "https://googleprojectzero.blogspot.com/feeds/posts/default", Kind: KindResearch, FetchPage: true},
	{Key: "watchtowr", Name: "watchTowr Labs", URL: "https://labs.watchtowr.com/rss/", Kind: KindResearch, FetchPage: true},
	{Key: "horizon3", Name: "Horizon3.ai", URL: "https://www.horizon3.ai/feed/", Kind: KindResearch, FetchPage: true},
	{Key: "checkpoint", Name: "Check Point Research", URL: "https://research.checkpoint.com/feed/", Kind: KindResearch, FetchPage: true},
	{Key: "zdi-blog", Name: "ZDI blog", URL: "https://www.zerodayinitiative.com/blog?format=rss", Kind: KindResearch, FetchPage: true},
	{Key: "rapid7", Name: "Rapid7", URL: "https://www.rapid7.com/blog/rss/", Kind: KindResearch, FetchPage: true},
	{Key: "wordfence", Name: "Wordfence (WordPress)", URL: "https://www.wordfence.com/feed/", Kind: KindResearch, FetchPage: true},
	// Disclosure mailing lists: open-source issues often appear on
	// oss-security before a CVE record is published.
	{Key: "oss-security", Name: "oss-security mailing list", URL: "https://seclists.org/rss/oss-sec.rss", Kind: KindResearch, FetchPage: true},
	{Key: "fulldisclosure", Name: "Full Disclosure mailing list", URL: "https://seclists.org/rss/fulldisclosure.rss", Kind: KindResearch, FetchPage: true},
	{Key: "welivesecurity", Name: "ESET WeLiveSecurity", URL: "https://www.welivesecurity.com/en/rss/feed/", Kind: KindResearch, FetchPage: true},
	{Key: "securelist", Name: "Kaspersky Securelist", URL: "https://securelist.com/feed/", Kind: KindResearch, FetchPage: true},
	{Key: "sentinellabs", Name: "SentinelLabs", URL: "https://www.sentinelone.com/labs/feed/", Kind: KindResearch, FetchPage: true},
	{Key: "malwarebytes", Name: "Malwarebytes Labs", URL: "https://www.malwarebytes.com/blog/feed/index.xml", Kind: KindResearch, FetchPage: true},
	{Key: "sans-isc", Name: "SANS Internet Storm Center", URL: "https://isc.sans.edu/rssfeed_full.xml", Kind: KindResearch, FetchPage: true},
	// News.
	{Key: "thehackernews", Name: "The Hacker News", URL: "https://feeds.feedburner.com/TheHackersNews", Kind: KindNews, FetchPage: true},
	{Key: "bleepingcomputer", Name: "BleepingComputer", URL: "https://www.bleepingcomputer.com/feed/", Kind: KindNews, FetchPage: true},
	{Key: "securityweek", Name: "SecurityWeek", URL: "https://www.securityweek.com/feed/", Kind: KindNews, FetchPage: true},
	{Key: "therecord", Name: "The Record", URL: "https://therecord.media/feed", Kind: KindNews, FetchPage: true},
	{Key: "helpnetsecurity", Name: "Help Net Security", URL: "https://www.helpnetsecurity.com/feed/", Kind: KindNews, FetchPage: true},
	{Key: "darkreading", Name: "Dark Reading", URL: "https://www.darkreading.com/rss.xml", Kind: KindNews, FetchPage: true},
	{Key: "krebs", Name: "Krebs on Security", URL: "https://krebsonsecurity.com/feed/", Kind: KindNews, FetchPage: true},
	{Key: "theregister", Name: "The Register (security)", URL: "https://www.theregister.com/security/headlines.atom", Kind: KindNews, FetchPage: true},
	{Key: "securityaffairs", Name: "Security Affairs", URL: "https://securityaffairs.com/feed", Kind: KindNews, FetchPage: true},
	{Key: "infosecurity", Name: "Infosecurity Magazine", URL: "https://www.infosecurity-magazine.com/rss/news/", Kind: KindNews, FetchPage: true},
	{Key: "cyberscoop", Name: "CyberScoop", URL: "https://cyberscoop.com/feed/", Kind: KindNews, FetchPage: true},
	{Key: "databreaches", Name: "DataBreaches.net", URL: "https://databreaches.net/feed/", Kind: KindNews, FetchPage: true},
	{Key: "grahamcluley", Name: "Graham Cluley", URL: "https://grahamcluley.com/feed/", Kind: KindNews, FetchPage: true},
	{Key: "schneier", Name: "Schneier on Security", URL: "https://www.schneier.com/feed/atom/", Kind: KindNews, FetchPage: true},
}

// ByKey returns the feed with key k.
func ByKey(k string) (Feed, bool) {
	i := slices.IndexFunc(All, func(f Feed) bool { return f.Key == k })
	if i < 0 {
		return Feed{}, false
	}
	return All[i], true
}
