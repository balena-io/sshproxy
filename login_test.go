package main

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
)

func TestLoginGraceTime(t *testing.T) {
	const graceTime = 500 * time.Millisecond
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.Server{
		Handler: func(ssh.Session) {},
		ConnCallback: func(ctx ssh.Context, conn net.Conn) net.Conn {
			limitLoginTime(ctx, conn, graceTime)
			return conn
		},
	}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()

	client, err := gossh.Dial("tcp", listener.Addr().String(), &gossh.ClientConfig{
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	// Never gets as far as authenticating, but isn't idle either
	stalled, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalled.Close() }()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(graceTime / 10):
				_, _ = stalled.Write([]byte("x"))
			}
		}
	}()
	start := time.Now()
	_ = stalled.SetReadDeadline(start.Add(10 * time.Second))
	buffer := make([]byte, 100)
	for err == nil {
		_, err = stalled.Read(buffer)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the stalled connection wasn't closed")
	}
	if elapsed := time.Since(start); elapsed < graceTime/2 {
		t.Errorf("the stalled connection was closed after just %s", elapsed)
	}

	// The authenticated connection still works
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Run("command"); err != nil {
		t.Fatal(err)
	}
}
