package auth

import (
	"net"
	"net/http"
	"strings"
)

// isLocal reports whether a request comes from a page of this app opened on
// the machine itself. The host check keeps out everything that arrives under
// another name, such as a public reverse proxy or a website that points its
// own name at 127.0.0.1. The cross-origin check stops other websites open in
// the same browser from pressing the buttons. A request that a proxy marked as
// forwarded came from somewhere else, whatever its host says.
func isLocal(r *http.Request, crossOrigin *http.CrossOriginProtection) bool {
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"} {
		if r.Header.Get(h) != "" {
			return false
		}
	}
	return isLocalHost(r.Host) && crossOrigin.Check(r) == nil
}

func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
