// Package llmhttp contains the shared outbound HTTP client construction used by
// LLM endpoints. An empty proxy deliberately means direct and does not inherit
// HTTP_PROXY/HTTPS_PROXY from the process environment.
package llmhttp

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// DefaultResponseHeaderTimeout bounds how long a request waits for response
// headers (first byte) from an LLM endpoint. Streams may legitimately run long
// after that, so only the header wait is bounded — http.Client.Timeout must
// stay unset because it would clip long SSE streams; mid-stream liveness is
// enforced by the SDK-side SSE idle watchdog.
const DefaultResponseHeaderTimeout = 90 * time.Second

// NewClient builds an HTTP client for an LLM endpoint. Supported proxies are
// http, https, and socks5, matching the profile configuration contract.
func NewClient(rawProxy string) (*http.Client, error) {
	return newClient(rawProxy, DefaultResponseHeaderTimeout)
}

func newClient(rawProxy string, headerTimeout time.Duration) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = headerTimeout
	rawProxy = strings.TrimSpace(rawProxy)
	if rawProxy == "" {
		transport.Proxy = nil
	} else {
		proxyURL, err := url.Parse(rawProxy)
		if err != nil {
			// url.Parse may include raw credentials in its error. Return only the
			// masked address and a generic reason at this external boundary.
			return nil, fmt.Errorf("llm: invalid proxy %s: malformed URL", maskUserinfo(rawProxy))
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
			transport.Proxy = http.ProxyURL(proxyURL)
		case "":
			return nil, fmt.Errorf("llm: proxy %s missing scheme (use http://, https:// or socks5://)", maskUserinfo(rawProxy))
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
	}
	return &http.Client{Transport: transport, CheckRedirect: noCrossHostRedirect}, nil
}

// noCrossHostRedirect prevents custom credential headers and replayable request
// bodies from reaching a different host. Same-host redirects remain supported.
func noCrossHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("llm: stopped after 5 redirects")
	}
	if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return http.ErrUseLastResponse
	}
	return nil
}

// Match the whole userinfo greedily, including malformed values with spaces,
// slashes, extra '@' or newlines; partial masking would leak the password tail.
var userinfoRE = regexp.MustCompile(`(?s)//.*@`)

func maskUserinfo(s string) string {
	return userinfoRE.ReplaceAllString(s, "//***@")
}
