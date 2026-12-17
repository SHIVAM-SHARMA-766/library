package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SHIVAM-SHARMA-766/library/backend/internal/platform"
)

func TestLocalNeedsNoLogin(t *testing.T) {
	const site = "library.example.org"
	tests := []struct {
		name   string
		local  bool
		method string
		host   string
		header map[string]string
		want   int
	}{
		{"local page", true, "GET", "localhost:3010", nil, 200},
		{"local button", true, "POST", "localhost:3010", map[string]string{"Sec-Fetch-Site": "same-origin"}, 200},
		{"local IPv4", true, "POST", "127.0.0.1:3010", nil, 200},
		{"local IPv6", true, "POST", "[::1]:3010", nil, 200},
		{"another website's button", true, "POST", "localhost:3010", map[string]string{"Sec-Fetch-Site": "cross-site"}, 401},
		{"another website, old browser", true, "POST", "localhost:3010", map[string]string{"Origin": "https://evil.example"}, 401},
		{"localhost under another name", true, "GET", "evil.example:3010", nil, 401},
		{"look-alike name", true, "GET", "localhost.evil.example", nil, 401},
		{"local setting on a public address", true, "POST", site, nil, 401},
		{"through a proxy that rewrites the host", true, "GET", "127.0.0.1:3010", map[string]string{"X-Forwarded-For": "203.0.113.9"}, 401},
		{"server", false, "GET", site, nil, 401},
		{"server, forged host", false, "POST", "localhost", nil, 401},
		{"server with key", false, "POST", site, map[string]string{"Authorization": "Bearer k1"}, 200},
		{"server with wrong key", false, "POST", site, map[string]string{"Authorization": "Bearer nope"}, 401},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := Resolve(nil, Options{Local: tt.local, APIKeys: []string{"k1"}})(
				platform.Guard(platform.RoleAdmin, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
			r := httptest.NewRequest(tt.method, "http://x/", nil)
			r.Host = tt.host
			for k, v := range tt.header {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Errorf("got %d, want %d", w.Code, tt.want)
			}
		})
	}
}
