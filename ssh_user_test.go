package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/gliderlabs/ssh"
)

type userTestContext struct {
	ssh.Context
	user string
	done chan struct{}
}

func (c *userTestContext) User() string          { return c.user }
func (c *userTestContext) Done() <-chan struct{} { return c.done }

// userTestSession is a session without a pty or any input, whose user can differ from its context's
type userTestSession struct {
	ssh.Session
	ctx    *userTestContext
	user   string
	exited []int
}

func (s *userTestSession) Context() ssh.Context { return s.ctx }
func (s *userTestSession) User() string         { return s.user }
func (s *userTestSession) RawCommand() string   { return "command" }
func (s *userTestSession) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (s *userTestSession) Environ() []string { return nil }
func (s *userTestSession) Exit(code int) error {
	s.exited = append(s.exited, code)
	return nil
}
func (s *userTestSession) Pty() (ssh.Pty, <-chan ssh.Window, bool) { return ssh.Pty{}, nil, false }

// Read blocks for as long as the client is connected
func (s *userTestSession) Read([]byte) (int, error) {
	<-s.ctx.done
	return 0, net.ErrClosed
}
func (s *userTestSession) Write(b []byte) (int, error) { return len(b), nil }
func (s *userTestSession) Stderr() io.ReadWriter       { return s }

func TestSessionUser(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "user")
	shell := filepath.Join(dir, "shell.sh")
	if err := os.WriteFile(shell, []byte("#!/bin/sh\nprintf %s \"$SSH_USER\" > \""+marker+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(authenticated, requested string) *userTestSession {
		ctx := &userTestContext{user: authenticated, done: make(chan struct{})}
		defer close(ctx.done)
		session := &userTestSession{ctx: ctx, user: requested}
		makeHandler(shell, nil, nil, 0)(session)
		return session
	}

	session := run("alice", "bob")
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("the shell was started for a user that wasn't authenticated (%v)", err)
	}
	if len(session.exited) != 1 || session.exited[0] != 1 {
		t.Errorf("expected exit status 1, got %v", session.exited)
	}

	run("alice", "alice")
	if user, err := os.ReadFile(marker); err != nil || string(user) != "alice" {
		t.Errorf("SSH_USER = %q, %v; expected alice", user, err)
	}
}
