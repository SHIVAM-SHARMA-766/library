package news

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/feeds"
)

// news lists feed articles for the news page. Parameters: kind (vendor,
// government, research, news), feed (one feed key), q (substring of title
// or summary), days (window; 0 = everything stored, default 7), cves=1
// (only articles naming a CVE), bookmarked=1, sort (top, newest), page,
// limit. Alongside the
// articles it returns a badge (severity, score, KEV, exploited) for each
// CVE they name.
func (s *Service) news(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := db.NewsParams{
		Query:       strings.TrimSpace(q.Get("q")),
		WithCVEOnly: q.Get("cves") == "1",
		Top:         q.Get("sort") == "top",
		Bookmarked:  q.Get("bookmarked") == "1",
		Topic:       q.Get("topic"),
		Actor:       q.Get("actor"),
		Malware:     q.Get("malware"),
		Vendor:      q.Get("vendor"),
		Has:         q.Get("has"),
		Limit:       platform.BoundedInt(r, "limit", 30, 1, 100),
	}
	if p.Has != "" && p.Has != "iocs" && p.Has != "cves" && p.Has != "kev" {
		platform.WriteError(w, http.StatusBadRequest, "has must be iocs, cves or kev")
		return
	}
	if len(p.Query) > 200 {
		platform.WriteError(w, http.StatusBadRequest, "q is limited to 200 characters")
		return
	}
	p.Offset = (platform.BoundedInt(r, "page", 1, 1, 1000) - 1) * p.Limit
	if days := platform.BoundedInt(r, "days", 7, 0, 3650); days > 0 {
		p.Since = time.Now().AddDate(0, 0, -days)
	}
	kind, feed := q.Get("kind"), q.Get("feed")
	switch {
	case feed != "":
		if _, ok := feeds.ByKey(feed); !ok {
			platform.WriteError(w, http.StatusBadRequest, "unknown feed")
			return
		}
		p.Feeds = []string{feed}
	case kind != "":
		// "advisories" is a meta-kind: vendor PSIRTs + national CERTs, i.e. the
		// sources that publish security advisories (vs research/news).
		valid := []string{feeds.KindVendor, feeds.KindGovernment, feeds.KindResearch, feeds.KindNews, "advisories", "newsroom"}
		if !slices.Contains(valid, kind) {
			platform.WriteError(w, http.StatusBadRequest, "kind must be one of vendor, government, research, news, advisories, newsroom")
			return
		}
		p.Feeds = feedsOfKind(kind)
	}
	items, total, err := s.Store.NewsArticles(r.Context(), p)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	var ids []string
	for i := range items {
		if f, ok := feeds.ByKey(items[i].Feed); ok {
			items[i].FeedName, items[i].FeedKind = f.Name, f.Kind
		} else {
			items[i].FeedName = items[i].Feed
		}
		ids = append(ids, items[i].CVEIDs...)
	}
	badges := map[string]db.CVEBadge{}
	if len(ids) > 0 {
		if badges, err = s.Store.CVEBadges(r.Context(), ids); err != nil {
			platform.InternalError(w, r, err)
			return
		}
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "cves": badges})
}

// setBookmark bookmarks (or un-bookmarks) a feed article so it is kept past
// its retention and listed under bookmarked=1. Body: {"url": "…",
// "bookmarked": true}.
func (s *Service) setBookmark(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL        string `json:"url"`
		Bookmarked bool   `json:"bookmarked"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil || body.URL == "" {
		platform.WriteError(w, http.StatusBadRequest, `body must be {"url": "…", "bookmarked": true|false}`)
		return
	}
	found, err := s.Store.SetBookmark(r.Context(), body.URL, body.Bookmarked)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	if !found {
		platform.WriteError(w, http.StatusNotFound, "no article with that URL")
		return
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{"url": body.URL, "bookmarked": body.Bookmarked})
}

// feedsOfKind lists the feed keys of a kind, or of a meta-kind:
// "advisories" (vendor PSIRTs + national CERTs) and "newsroom" (news sites +
// research blogs).
func feedsOfKind(kind string) []string {
	out := []string{}
	for _, f := range feeds.All {
		switch {
		case f.Kind == kind,
			kind == "advisories" && (f.Kind == feeds.KindVendor || f.Kind == feeds.KindGovernment),
			kind == "newsroom" && (f.Kind == feeds.KindNews || f.Kind == feeds.KindResearch):
			out = append(out, f.Key)
		}
	}
	return out
}

// facets counts what the articles of a section mention. Parameters: kind
// (as for news; default newsroom), days (default 7).
func (s *Service) facets(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "newsroom"
	}
	keys := feedsOfKind(kind)
	if len(keys) == 0 {
		platform.WriteError(w, http.StatusBadRequest, "unknown kind")
		return
	}
	since := time.Time{}
	if days := platform.BoundedInt(r, "days", 7, 0, 3650); days > 0 {
		since = time.Now().AddDate(0, 0, -days)
	}
	f, err := s.Store.ArticleFacets(r.Context(), keys, since)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	type feedOut struct {
		db.FacetCount
		Kind string `json:"kind"`
	}
	fs := []feedOut{}
	for _, c := range f.Feeds {
		if fd, ok := feeds.ByKey(c.ID); ok {
			c.Name = fd.Name
			fs = append(fs, feedOut{c, fd.Kind})
		}
	}
	platform.WriteJSON(w, http.StatusOK, map[string]any{
		"total": f.Total, "with_cves": f.WithCVEs, "with_iocs": f.WithIOCs, "with_kev": f.WithKEV,
		"topics": f.Topics, "actors": f.Actors, "malware": f.Malware, "vendors": f.Vendors, "feeds": fs,
	})
}

// article returns one article with everything it maps to in Pahredar.
func (s *Service) article(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		platform.WriteError(w, http.StatusBadRequest, "invalid id")
		return
	}
	d, err := s.Store.GetArticle(r.Context(), id)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	if d == nil {
		platform.WriteError(w, http.StatusNotFound, "article not found")
		return
	}
	if f, ok := feeds.ByKey(d.Feed); ok {
		d.FeedName, d.FeedKind = f.Name, f.Kind
	}
	for i := range d.Related {
		if f, ok := feeds.ByKey(d.Related[i].Feed); ok {
			d.Related[i].FeedName, d.Related[i].FeedKind = f.Name, f.Kind
		}
	}
	platform.WriteJSON(w, http.StatusOK, d)
}
