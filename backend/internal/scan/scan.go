// Package scan runs a non-intrusive external security assessment of a public
// endpoint: DNS, TLS, HTTP security headers, cookies, a technology
// fingerprint matched against Pahredar's CVE data, a small set of commonly
// exposed paths, and related resources (security.txt, certificate subject
// alternative names, linked resources). It only sends the same requests a
// browser or crawler would — no exploit payloads — and only connects to
// public unicast addresses (private, loopback, and internal ranges are
// refused, which also prevents SSRF).
package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Severity levels, most to least serious.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
	SevGood     = "good" // a positive finding (HSTS present, etc.)
)

var sevWeight = map[string]int{SevCritical: 30, SevHigh: 15, SevMedium: 8, SevLow: 3, SevInfo: 0, SevGood: 0}
var sevRank = map[string]int{SevCritical: 0, SevHigh: 1, SevMedium: 2, SevLow: 3, SevInfo: 4, SevGood: 5}

// Phase is one stage of a scan and its status.
type Phase struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pending, running, done
}

// Progress is a snapshot of a running scan for the UI. Findings carries every
// finding recorded so far, sorted by severity, so the UI can show results
// stream in as each check completes rather than only at the end.
type Progress struct {
	Phases   []Phase   `json:"phases"`
	Findings []Finding `json:"findings"`
	ExtraProgress
}

// Finding is one observation about the target.
type Finding struct {
	Severity string    `json:"severity"`
	Category string    `json:"category"` // tls, headers, dns, cookies, exposure, tech, …
	Title    string    `json:"title"`
	Detail   string    `json:"detail,omitempty"`
	Evidence *Evidence `json:"evidence,omitempty"`
}

// Evidence is the request a check sent and the response that proves a
// finding, so a result can be trusted and reproduced.
type Evidence struct {
	Request  string `json:"request"`           // method, path, and the headers that matter
	Response string `json:"response"`          // status line and the headers that matter
	Snippet  string `json:"snippet,omitempty"` // the relevant part of the response body
}

// Report is the full assessment of one endpoint: a recon profile (everything
// discoverable about the target from public sources) plus the security
// findings derived from it.
type Report struct {
	Target     string       `json:"target"`
	URL        string       `json:"url"`
	Host       string       `json:"host"`
	IP         string       `json:"ip"`
	ScannedAt  time.Time    `json:"scanned_at"`
	Duration   string       `json:"duration"`
	Grade      string       `json:"grade"`
	Score      int          `json:"score"`
	Findings   []Finding    `json:"findings"`
	Domain     *DomainInfo  `json:"domain"`
	Net        *NetInfo     `json:"net"`
	DNS        *DNSInfo     `json:"dns"`
	TLS        *TLSInfo     `json:"tls"`
	HTTP       *HTTPInfo    `json:"http"`
	WAF        string       `json:"waf"`
	Favicon    *FaviconInfo `json:"favicon"`
	Headers    []HeaderOut  `json:"headers"`     // the graded security headers
	AllHeaders []HeaderKV   `json:"all_headers"` // every response header, raw
	Cookies    []CookieOut  `json:"cookies"`
	Tech       []TechOut    `json:"tech"`
	Paths      []PathOut    `json:"paths"`
	Subdomains []string     `json:"subdomains"` // from certificate SANs and CT logs
	Related    *Related     `json:"related"`
	Errors     []string     `json:"errors"`
	// Visitor marks a scan someone ran without signing in, so it stays out
	// of the operators' own list.
	Visitor bool `json:"visitor,omitempty"`
	ExtraReport
}

// HeaderKV is one raw response header.
type HeaderKV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// TechMatcher looks up a fingerprinted product in Pahredar's CVE data.
type TechMatcher interface {
	MatchTech(ctx context.Context, vendor, product string) (*TechCVEs, error)
}

// Scanner runs scans. It holds an HTTP client and the CVE matcher;
// extraChecks is the edition's further checks (extra_*.go).
type Scanner struct {
	client       *http.Client
	matcher      TechMatcher
	allowPrivate bool
	extraChecks
}

// NewScanner builds a scanner. allowPrivate lets it reach private/internal
// addresses (for assessing one's own infrastructure).
func NewScanner(m TechMatcher, allowPrivate bool) *Scanner {
	sc := &Scanner{matcher: m, allowPrivate: allowPrivate}
	sc.client = sc.newClient(10 * time.Second)
	return sc
}

// AllowsPrivate reports whether private targets are permitted.
func (sc *Scanner) AllowsPrivate() bool { return sc.allowPrivate }

// allowed reports whether sc may connect to ip.
func (sc *Scanner) allowed(ip net.IP) bool { return sc.allowPrivate || isPublicIP(ip) }

var (
	// ErrPrivate means the target does not resolve to a public address.
	ErrPrivate = errors.New("the target does not resolve to a public internet address; this scanner only assesses public endpoints")
	// ErrNoResolve means DNS returned no usable address.
	ErrNoResolve = errors.New("could not resolve the target")
	// ErrBadTarget means the input is not a host or URL.
	ErrBadTarget = errors.New("enter a hostname or URL, e.g. example.com or https://example.com")
)

// ParseTarget normalizes user input into a host and a base URL. A bare host
// defaults to https.
func ParseTarget(in string) (host string, base *url.URL, err error) {
	in = strings.TrimSpace(in)
	if in == "" || len(in) > 255 {
		return "", nil, ErrBadTarget
	}
	if !strings.Contains(in, "://") {
		in = "https://" + in
	}
	u, err := url.Parse(in)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", nil, ErrBadTarget
	}
	// Keep only scheme, host, port; drop any path/query/fragment and userinfo.
	base = &url.URL{Scheme: u.Scheme, Host: u.Host}
	host = u.Hostname()
	return host, base, nil
}

// Scan assesses one target. It is bounded by ctx; callers pass a timeout.
// opts selects the edition's further checks, which run after the passive
// phase.
func (sc *Scanner) Scan(ctx context.Context, target string, opts Options, onProgress func(Progress)) (*Report, error) {
	start := time.Now()
	if onProgress == nil {
		onProgress = func(Progress) {}
	}
	phases := []Phase{
		{"DNS", "pending"},
		{"TLS & certificate", "pending"},
		{"HTTP, headers & technology", "pending"},
		{"Registration & hosting", "pending"},
		{"Subdomains (CT logs)", "pending"},
	}
	phases = append(phases, sc.extraPhases(opts)...)
	var pmu sync.Mutex
	var extra ExtraProgress
	var mu sync.Mutex
	var rep *Report
	emit := func() {
		snap := make([]Phase, len(phases))
		copy(snap, phases)
		var fsnap []Finding
		if rep != nil {
			mu.Lock()
			fsnap = append(fsnap, rep.Findings...)
			mu.Unlock()
			sortFindings(fsnap)
		}
		onProgress(Progress{Phases: snap, Findings: fsnap, ExtraProgress: extra})
	}
	setPhase := func(name, status string) {
		pmu.Lock()
		for i := range phases {
			if phases[i].Name == name {
				phases[i].Status = status
			}
		}
		emit()
		pmu.Unlock()
	}
	emit()
	host, base, err := ParseTarget(target)
	if err != nil {
		return nil, err
	}
	// Resolve and require an allowed address before any connection.
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, ErrNoResolve
	}
	var dst net.IP
	for _, ip := range ips {
		if sc.allowed(ip) {
			dst = ip
			break
		}
	}
	if dst == nil {
		return nil, ErrPrivate
	}

	rep = &Report{Target: target, Host: host, URL: base.String(), IP: dst.String(), ScannedAt: start.UTC(), Errors: []string{}, Findings: []Finding{}}

	// Each check appends to rep under its own mutex-guarded slot; run them
	// concurrently so a slow one does not block the rest.
	fail := func(where string, err error) {
		if err != nil {
			mu.Lock()
			rep.Errors = append(rep.Errors, where+": "+err.Error())
			mu.Unlock()
		}
	}
	var wg sync.WaitGroup
	run := func(name string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			fail(name, fn(cctx))
		}()
	}

	phased := func(name, phase string, fn func(context.Context) error) {
		setPhase(phase, "running")
		run(name, func(c context.Context) error {
			err := fn(c)
			setPhase(phase, "done")
			return err
		})
	}
	phased("dns", "DNS", func(c context.Context) error { return sc.checkDNS(c, host, rep, &mu) })
	phased("tls", "TLS & certificate", func(c context.Context) error { return sc.checkTLS(c, host, base, rep, &mu) })
	// The HTTP checks (headers, cookies, tech, paths, related) share one
	// fetch of the page, so they run together.
	phased("http", "HTTP, headers & technology", func(c context.Context) error { return sc.checkHTTP(c, host, base, rep, &mu) })
	// Recon from public third-party sources (registration, hosting, CT logs).
	phased("recon", "Registration & hosting", func(c context.Context) error {
		var w sync.WaitGroup
		w.Add(3)
		go func() { defer w.Done(); fail("domain", sc.checkDomain(c, host, rep, &mu)) }()
		go func() { defer w.Done(); fail("net", sc.checkNet(c, dst.String(), rep, &mu)) }()
		go func() { defer w.Done(); sc.checkFavicon(c, base, rep, &mu) }()
		w.Wait()
		return nil
	})
	phased("subdomains", "Subdomains (CT logs)", func(c context.Context) error { return sc.checkSubdomains(c, host, rep, &mu) })

	wg.Wait()

	// Fold the certificate-SAN subdomains into the discovered set.
	if rep.Related != nil && len(rep.Related.Subdomains) > 0 {
		rep.Subdomains = mergeStrings(rep.Subdomains, rep.Related.Subdomains)
	}

	// Resolve the URL the passive phase ended on (after any scheme/redirect).
	targetURL := rep.URL
	if rep.HTTP != nil && rep.HTTP.FinalURL != "" {
		targetURL = rep.HTTP.FinalURL
	}

	sc.runExtra(ctx, opts, extraRun{
		host: host, ip: dst.String(), targetURL: targetURL, rep: rep, mu: &mu,
		emit: emit, setPhase: setPhase,
		setProgress: func(f func(*ExtraProgress)) {
			pmu.Lock()
			f(&extra)
			emit()
			pmu.Unlock()
		},
	})

	score(rep)
	rep.Duration = time.Since(start).Round(time.Millisecond).String()
	nilEmpty(rep)
	return rep, nil
}

// scannerUA identifies the scanner's own requests.
const scannerUA = "pahredar-scanner (+https://github.com/SHIVAM-SHARMA-766/pahredar)"

// extraRun is what the edition's further checks get from a scan: the
// resolved target, the report and its lock, and the progress callbacks.
type extraRun struct {
	host, ip, targetURL string
	rep                 *Report
	mu                  *sync.Mutex
	emit                func()
	setPhase            func(name, status string)
	setProgress         func(func(*ExtraProgress))
}

// add records a finding (thread-safe via the caller's mutex).
func (rep *Report) add(sev, cat, title, detail string) {
	rep.Findings = append(rep.Findings, Finding{Severity: sev, Category: cat, Title: title, Detail: detail})
}

// addEv records a finding with supporting request/response evidence.
func (rep *Report) addEv(sev, cat, title, detail string, ev *Evidence) {
	rep.Findings = append(rep.Findings, Finding{Severity: sev, Category: cat, Title: title, Detail: detail, Evidence: ev})
}

// sortFindings orders findings most-severe first (stable).
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		return sevRank[fs[i].Severity] < sevRank[fs[j].Severity]
	})
}

// score sorts findings by severity and computes the 0–100 score and grade.
func score(rep *Report) {
	sortFindings(rep.Findings)
	s := 100
	for _, f := range rep.Findings {
		s -= sevWeight[f.Severity]
	}
	if s < 0 {
		s = 0
	}
	rep.Score = s
	switch {
	case s >= 90:
		rep.Grade = "A"
	case s >= 80:
		rep.Grade = "B"
	case s >= 70:
		rep.Grade = "C"
	case s >= 50:
		rep.Grade = "D"
	default:
		rep.Grade = "F"
	}
}

func nilEmpty(rep *Report) {
	if rep.Headers == nil {
		rep.Headers = []HeaderOut{}
	}
	if rep.Cookies == nil {
		rep.Cookies = []CookieOut{}
	}
	if rep.Tech == nil {
		rep.Tech = []TechOut{}
	}
	if rep.Paths == nil {
		rep.Paths = []PathOut{}
	}
	if rep.AllHeaders == nil {
		rep.AllHeaders = []HeaderKV{}
	}
	if rep.Subdomains == nil {
		rep.Subdomains = []string{}
	}
	rep.ExtraReport.nilEmpty()
}

// --- public-only networking --------------------------------------------------

func isPublicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && (v4[0] == 0 || (v4[0] == 100 && v4[1]&0xc0 == 64)) {
		return false
	}
	return true
}

func (sc *Scanner) newClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            sc.dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS10},
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
		DisableKeepAlives:      true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout + 8*time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if r.URL.Scheme != "http" && r.URL.Scheme != "https" {
				return errors.New("redirect to a non-HTTP URL")
			}
			return nil
		},
	}
}

// dial resolves addr, connects to the first allowed IP, and refuses the
// rest, so the connection cannot be redirected to a disallowed address.
func (sc *Scanner) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 6 * time.Second}
	for _, ip := range ips {
		if sc.allowed(ip) {
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	return nil, fmt.Errorf("refusing to connect to non-allowed address %s", host)
}
