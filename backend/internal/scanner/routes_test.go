package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Nothing in the scanner works without an account.
func TestRoutesNeedAnAccount(t *testing.T) {
	mux := http.NewServeMux()
	(&Service{}).Routes(mux)
	for _, route := range [][2]string{
		{"POST", "/api/v1/scan"},
		{"GET", "/api/v1/scans"},
		{"GET", "/api/v1/scans/targets"},
		{"GET", "/api/v1/scans/1"},
		{"GET", "/api/v1/scan/jobs/1"},
		{"GET", "/api/v1/scan/config"},
		{"GET", "/api/v1/ipscan?ip=192.0.2.1"},
	} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(route[0], route[1], nil))
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without an account: status %d, want 401", route[0], route[1], w.Code)
		}
	}
}
