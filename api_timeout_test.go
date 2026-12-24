package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAPITimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)

	auth := newAuthHandler(server.URL, "key", 0)
	if http.DefaultClient.Timeout != apiTimeout {
		t.Fatalf("timeout = %s; expected %s", http.DefaultClient.Timeout, apiTimeout)
	}
	http.DefaultClient.Timeout = 50 * time.Millisecond
	defer func() { http.DefaultClient.Timeout = apiTimeout }()

	_, err := auth.getUserKeys("alice")
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Errorf("expected a timeout, got %v", err)
	}
}
