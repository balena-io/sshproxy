package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUserFilterEscaping(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, query, _ = strings.Cut(r.RequestURI, "?")
		_, _ = io.WriteString(w, `{"d":[]}`)
	}))
	defer server.Close()
	auth := newAuthHandler(server.URL, "key", 0)

	// The API parses the query without decoding it first, so the exact encoding matters
	for username, literal := range map[string]string{
		"Alice":                      "alice",
		"a_b-1":                      "a_b-1",
		"x') or (user/any(u:true":    "x%27%27%29%20or%20%28user%2Fany%28u%3Atrue",
		"x')&$filter=true&y=('":      "x%27%27%29%26%24filter%3Dtrue%26y%3D%28%27%27",
		"%27) or true":               "%2527%29%20or%20true",
		"100% + #1; caf\u00e9, a/b?": "100%25%20%2B%20%231%3B%20caf%C3%A9%2C%20a%2Fb%3F",
	} {
		_, _ = auth.getUserKeys(username)
		parameters := strings.Split(query, "&")
		expected := "$filter=user/any(u:tolower(u/username)%20eq%20'" + literal + "')"
		if len(parameters) != 2 || (parameters[0] != expected && parameters[1] != expected) {
			t.Errorf("query for %q = %q; expected it to contain %q", username, query, expected)
		}
	}
}
