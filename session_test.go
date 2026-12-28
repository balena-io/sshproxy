package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

const sessionTestUser = "alice"

// newTestSession connects to a server running the given bash script as its shell, and opens a
// session. The script can write to the returned directory, which is its $DIR.
func newTestSession(t *testing.T, script string, usePty bool) (client *gossh.Client, session *gossh.Session, dir string) {
	t.Helper()
	dir = t.TempDir()
	shell := filepath.Join(dir, "shell.sh")
	if err := os.WriteFile(shell, []byte("#!/bin/bash\nDIR='"+dir+"'\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.Server{Handler: makeHandler(shell, nil, []string{"ALLOWED"}, 0)}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	client, err = gossh.Dial("tcp", listener.Addr().String(), &gossh.ClientConfig{
		User:            sessionTestUser,
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	session, err = client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if usePty {
		if err := session.RequestPty("xterm", 24, 80, gossh.TerminalModes{}); err != nil {
			t.Fatal(err)
		}
	}
	return client, session, dir
}

// forPtyAndPipes runs a test both with and without a pty
func forPtyAndPipes(t *testing.T, test func(t *testing.T, usePty bool)) {
	t.Run("pty", func(t *testing.T) { test(t, true) })
	t.Run("pipes", func(t *testing.T) { test(t, false) })
}

func TestSessionEnv(t *testing.T) {
	forPtyAndPipes(t, func(t *testing.T, usePty bool) {
		_, session, dir := newTestSession(t, `echo "$SSH_USER:$SSH_ORIGINAL_COMMAND:$SSH_CLIENT:$TERM:$ALLOWED:$DENIED" > "$DIR/env"`, usePty)
		for _, name := range []string{"ALLOWED", "DENIED"} {
			if err := session.Setenv(name, name); err != nil {
				t.Fatal(err)
			}
		}
		if err := session.Run("some command"); err != nil {
			t.Fatal(err)
		}
		expected := sessionTestUser + ":some command:127.0.0.1:dumb:ALLOWED:\n"
		if usePty {
			expected = sessionTestUser + ":some command:127.0.0.1:xterm:ALLOWED:\n"
		}
		if env, err := os.ReadFile(filepath.Join(dir, "env")); err != nil || string(env) != expected {
			t.Errorf("env = %q, %v; expected %q", env, err, expected)
		}
	})
}
