package sbom

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
)

const osvBatchURL = "https://api.osv.dev/v1/querybatch"

// maxComponents caps an upload so one SBOM cannot flood OSV or the DB.
const maxComponents = 4000

// component is a parsed CycloneDX component.
type component struct {
	Name      string
	Version   string
	Purl      string // full purl, e.g. pkg:npm/lodash@4.17.15
	Ecosystem string // display ecosystem derived from the purl type
}

// parseCycloneDX extracts the components from a CycloneDX BOM (JSON).
func parseCycloneDX(body []byte) ([]component, error) {
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			Name    string `json:"name"`
			Group   string `json:"group"`
			Version string `json:"version"`
			Purl    string `json:"purl"`
			Type    string `json:"type"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &bom); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	if !strings.EqualFold(bom.BOMFormat, "CycloneDX") {
		return nil, fmt.Errorf("not a CycloneDX SBOM (bomFormat=%q)", bom.BOMFormat)
	}
	if len(bom.Components) == 0 {
		return nil, fmt.Errorf("SBOM has no components")
	}
	if len(bom.Components) > maxComponents {
		return nil, fmt.Errorf("SBOM has %d components, limit is %d", len(bom.Components), maxComponents)
	}
	out := make([]component, 0, len(bom.Components))
	seen := map[string]bool{}
	for _, c := range bom.Components {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			continue
		}
		if c.Group != "" {
			name = c.Group + "/" + name
		}
		key := name + "@" + c.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, component{
			Name:      name,
			Version:   strings.TrimSpace(c.Version),
			Purl:      strings.TrimSpace(c.Purl),
			Ecosystem: ecosystemFromPurl(c.Purl),
		})
	}
	return out, nil
}

// ecosystemFromPurl reads the type out of a purl: pkg:npm/... → npm.
func ecosystemFromPurl(purl string) string {
	purl = strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexByte(purl, '/'); i > 0 {
		return purl[:i]
	}
	return ""
}

// basePurl strips any @version off a purl so it can be paired with an explicit
// version in the OSV query.
func basePurl(purl string) string {
	if i := strings.LastIndexByte(purl, '@'); i > strings.IndexByte(purl, '/') {
		return purl[:i]
	}
	return purl
}

type osvQuery struct {
	Package *osvPackage `json:"package,omitempty"`
	Version string      `json:"version,omitempty"`
}

type osvPackage struct {
	Purl string `json:"purl,omitempty"`
}

// scanOSV queries OSV for every component that carries a purl and fills in the
// vulnerability ids. Components without a purl cannot be resolved and are
// returned with no findings.
func scanOSV(ctx context.Context, hc *http.Client, comps []component) ([]db.SBOMComponentIn, error) {
	out := make([]db.SBOMComponentIn, len(comps))
	// Map each queryable component to its index; OSV preserves query order.
	var queries []osvQuery
	var idx []int
	for i, c := range comps {
		out[i] = db.SBOMComponentIn{Name: c.Name, Version: c.Version, Ecosystem: c.Ecosystem, Purl: c.Purl, VulnIDs: []string{}}
		if c.Purl == "" {
			continue
		}
		queries = append(queries, osvQuery{Package: &osvPackage{Purl: basePurl(c.Purl)}, Version: c.Version})
		idx = append(idx, i)
	}
	// OSV allows up to 1000 queries per batch; stay well under.
	const chunk = 500
	for start := 0; start < len(queries); start += chunk {
		end := min(start+chunk, len(queries))
		vulns, err := osvBatch(ctx, hc, queries[start:end])
		if err != nil {
			return nil, err
		}
		for j, ids := range vulns {
			out[idx[start+j]].VulnIDs = ids
		}
	}
	return out, nil
}

func osvBatch(ctx context.Context, hc *http.Client, queries []osvQuery) ([][]string, error) {
	body, _ := json.Marshal(map[string]any{"queries": queries})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, osvBatchURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<10))
		return nil, fmt.Errorf("OSV querybatch: %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var out struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&out); err != nil {
		return nil, err
	}
	res := make([][]string, len(queries))
	for i := range res {
		res[i] = []string{}
		if i < len(out.Results) {
			for _, v := range out.Results[i].Vulns {
				res[i] = append(res[i], v.ID)
			}
		}
	}
	return res, nil
}
