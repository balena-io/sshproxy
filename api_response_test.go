package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUnexpectedAPIResponses(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for body, expected := range map[string]int{
		`{}`:                            0,
		`{"d":[]}`:                      0,
		`{"d":[{"id":1}]}`:              0,
		`{"d":[{"public_key":null}]}`:   0,
		`{"d":[{"public_key":1}]}`:      0,
		`{"d":[{"public_key":"none"}]}`: 0,
		`{"d":[{"public_key":null},{"public_key":"` + key + `"}]}`: 1,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		auth := newAuthHandler(server.URL, "key", 0)
		if keys, _ := auth.getUserKeys("alice"); len(keys) != expected {
			t.Errorf("got %d keys for %s; expected %d", len(keys), body, expected)
		}
		server.Close()
	}
}
