package main

import (
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

type testServer struct {
	addr     string
	listener net.Listener
	signals  chan os.Signal
	result   chan error
	// receives a value when a session starts
	started chan struct{}
	// sessions return once this is closed
	release chan struct{}
}

func startTestServer(t *testing.T, drainDelay, timeout time.Duration) *testServer {
	t.Helper()
	return startTestServerWithHandler(t, drainDelay, timeout, false)
}

// startTestServerWithHandler starts a server whose sessions return once released, or, unless
// outliveConnection is set (like a shell that keeps running), once their connection closes
func startTestServerWithHandler(t *testing.T, drainDelay, timeout time.Duration, outliveConnection bool) *testServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{
		addr:     listener.Addr().String(),
		listener: listener,
		signals:  make(chan os.Signal, 1),
		result:   make(chan error, 1),
		started:  make(chan struct{}, 10),
		release:  make(chan struct{}),
	}
	server := &ssh.Server{
		Handler: func(session ssh.Session) {
			s.started <- struct{}{}
			connectionClosed := session.Context().Done()
			if outliveConnection {
				connectionClosed = nil
			}
			select {
			case <-s.release:
			case <-connectionClosed:
			}
		},
	}
	go func() {
		s.result <- serve(server, listener, s.signals, drainDelay, timeout)
	}()
	t.Cleanup(func() {
		_ = listener.Close()
	})
	return s
}

func (s *testServer) dial(t *testing.T) (*gossh.Client, error) {
	t.Helper()
	return gossh.Dial("tcp", s.addr, &gossh.ClientConfig{
		User:            "test",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

// startSession connects and starts a session that runs until the server releases it
func (s *testServer) startSession(t *testing.T) (*gossh.Client, *gossh.Session) {
	t.Helper()
	client, err := s.dial(t)
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Start("command"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.started:
	case <-time.After(5 * time.Second):
		t.Fatal("session did not start")
	}
	return client, session
}

func (s *testServer) expectRunning(t *testing.T) {
	t.Helper()
	select {
	case err := <-s.result:
		t.Fatalf("serve returned early: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

func (s *testServer) expectResult(t *testing.T, within time.Duration) error {
	t.Helper()
	select {
	case err := <-s.result:
		return err
	case <-time.After(within):
		t.Fatalf("serve did not return within %s", within)
		return nil
	}
}

func (s *testServer) waitUntilRefused(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("tcp", s.addr)
		if err != nil {
			return
		}
		_ = conn.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("still accepting connections")
}

func TestShutdownWaitsForOpenConnections(t *testing.T) {
	const drainDelay = time.Second
	s := startTestServer(t, drainDelay, time.Minute)
	clientA, sessionA := s.startSession(t)
	// A connection that hasn't even started the ssh handshake
	raw, err := net.Dial("tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}

	signalled := time.Now()
	s.signals <- syscall.SIGTERM
	// Still accepting connections during the drain
	clientB, sessionB := s.startSession(t)

	s.waitUntilRefused(t)
	if elapsed := time.Since(signalled); elapsed < drainDelay {
		t.Fatalf("stopped accepting connections after %s, before the drain delay", elapsed)
	}
	s.expectRunning(t)

	close(s.release)
	for _, session := range []*gossh.Session{sessionA, sessionB} {
		if err := session.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	_ = clientA.Close()
	_ = clientB.Close()
	// Still waiting for the connection that never authenticated
	s.expectRunning(t)

	_ = raw.Close()
	if err := s.expectResult(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownWithoutConnections(t *testing.T) {
	s := startTestServer(t, 0, time.Minute)
	s.signals <- syscall.SIGTERM
	if err := s.expectResult(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownTimeoutClosesConnections(t *testing.T) {
	const timeout = 500 * time.Millisecond
	s := startTestServer(t, 100*time.Millisecond, timeout)
	client, session := s.startSession(t)
	defer func() {
		_ = client.Close()
	}()

	signalled := time.Now()
	s.signals <- syscall.SIGTERM
	if err := s.expectResult(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(signalled); elapsed < timeout {
		t.Fatalf("returned after %s, before the timeout", elapsed)
	}
	sessionDone := make(chan error, 1)
	go func() {
		sessionDone <- session.Wait()
	}()
	select {
	case err := <-sessionDone:
		if err == nil {
			t.Fatal("the session ended normally instead of being cut off")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the session's connection was not closed")
	}
}

func TestShutdownWaitsForShellsThatOutliveTheirConnection(t *testing.T) {
	s := startTestServerWithHandler(t, 0, time.Minute, true)
	client, _ := s.startSession(t)
	s.signals <- syscall.SIGTERM
	s.waitUntilRefused(t)

	_ = client.Close()
	// Still waiting for the session's handler
	s.expectRunning(t)

	close(s.release)
	if err := s.expectResult(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownTimeoutWithShellsThatOutliveTheirConnection(t *testing.T) {
	const timeout = 500 * time.Millisecond
	s := startTestServerWithHandler(t, 0, timeout, true)
	defer close(s.release)
	client, _ := s.startSession(t)

	signalled := time.Now()
	s.signals <- syscall.SIGTERM
	_ = client.Close()
	if err := s.expectResult(t, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(signalled); elapsed < timeout {
		t.Fatalf("returned after %s, before the timeout", elapsed)
	}
}

func TestServeFailsWithoutSignal(t *testing.T) {
	s := startTestServer(t, 0, time.Minute)
	// Give Serve time to start accepting
	time.Sleep(100 * time.Millisecond)
	_ = s.listener.Close()
	if err := s.expectResult(t, 5*time.Second); err == nil {
		t.Fatal("serve should fail when the listener fails outside a shutdown")
	}
}

func TestParseShutdownDuration(t *testing.T) {
	for value, expected := range map[string]time.Duration{
		"":    0,
		"0":   0,
		"10":  10 * time.Second,
		"10s": 10 * time.Second,
		"45m": 45 * time.Minute,
		// The largest number of seconds a time.Duration can hold
		"9223372036": 9223372036 * time.Second,
	} {
		actual, err := parseShutdownDuration(value)
		if err != nil || actual != expected {
			t.Errorf("parseShutdownDuration(%q) = %v, %v; expected %v", value, actual, err, expected)
		}
	}
	for _, value := range []string{"-1", "-10s", "soon", "2.5", "9223372037", "18446744074", "99999999999999999999"} {
		if _, err := parseShutdownDuration(value); err == nil {
			t.Errorf("parseShutdownDuration(%q) should fail", value)
		}
	}
}
