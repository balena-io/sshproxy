/*
Copyright 2026 Balena Ltd.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gliderlabs/ssh"
)

// connTracker counts the open connections, from the moment they're accepted
type connTracker struct {
	wg   sync.WaitGroup
	open atomic.Int64
}

// trackingListener tracks every connection it accepts until it's closed. The server's own
// tracking (which ssh.Server.Shutdown waits for) only starts once the ssh handshake, including
// authentication, has completed, so it would miss connections that are still authenticating.
type trackingListener struct {
	net.Listener
	tracker *connTracker
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.tracker.open.Add(1)
	l.tracker.wg.Add(1)
	return &trackedConn{Conn: conn, tracker: l.tracker}, nil
}

type trackedConn struct {
	net.Conn
	tracker *connTracker
	once    sync.Once
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.tracker.open.Add(-1)
		c.tracker.wg.Done()
	})
	return err
}

// activeCounter counts the running handlers (shells). Unlike a sync.WaitGroup, it can be waited for
// while it may go up from zero: a handler can start after its connection has closed.
type activeCounter struct {
	mu     sync.Mutex
	active int
	// idle is closed whenever active is 0
	idle chan struct{}
}

func newActiveCounter() *activeCounter {
	idle := make(chan struct{})
	close(idle)
	return &activeCounter{idle: idle}
}

func (c *activeCounter) add() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == 0 {
		c.idle = make(chan struct{})
	}
	c.active++
}

func (c *activeCounter) done() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active--
	if c.active == 0 {
		close(c.idle)
	}
}

// state returns the number of running handlers, and a channel that's closed once there are none
func (c *activeCounter) state() (int, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.active, c.idle
}

// parseShutdownDuration is parseIdleTimeout, but rejects negative durations
func parseShutdownDuration(value string) (time.Duration, error) {
	duration, err := parseIdleTimeout(value)
	if err != nil {
		return 0, err
	}
	if duration < 0 {
		return 0, fmt.Errorf("must not be negative, got %s", value)
	}
	return duration, nil
}

// serve runs the server until it fails, or until it has shut down after a signal arrives on
// `signals`, in which case it returns nil. On a signal, it:
//  1. keeps accepting connections for `drainDelay`, while load balancers stop sending new ones
//  2. closes the listener and waits for the open connections to close, then for the handlers (which
//     wait for their shells) to return
//  3. closes the remaining connections `timeout` after the signal
func serve(server *ssh.Server, listener net.Listener, signals <-chan os.Signal, drainDelay, timeout time.Duration) error {
	tracker := &connTracker{}
	handlers := newActiveCounter()
	if handler := server.Handler; handler != nil {
		server.Handler = func(session ssh.Session) {
			handlers.add()
			defer handlers.done()
			handler(session)
		}
	}
	var shuttingDown atomic.Bool
	deadlines := make(chan time.Time, 1)
	go func() {
		sig := <-signals
		deadline := time.Now().Add(timeout)
		log.Printf("received signal %s, still accepting connections for %s", sig, drainDelay)
		time.Sleep(drainDelay)
		log.Printf("no longer accepting connections")
		shuttingDown.Store(true)
		deadlines <- deadline
		// Closing the listener directly, rather than through server.Shutdown, also works if the
		// signal arrives before Serve has started (Serve would reset the state Shutdown sets)
		_ = listener.Close()
	}()

	err := server.Serve(&trackingListener{Listener: listener, tracker: tracker})
	if !shuttingDown.Load() {
		return err
	}

	// Serve has returned, so no more connections can be accepted (and tracked)
	deadline := <-deadlines
	closed := make(chan struct{})
	go func() {
		tracker.wg.Wait()
		close(closed)
	}()
	log.Printf("waiting up to %s for %d open connection(s) to close", time.Until(deadline).Round(time.Second), tracker.open.Load())
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-closed:
		// A shell can outlive its connection, e.g. when the client disconnects, as the handler
		// signals it and waits for it to exit
		active, idle := handlers.state()
		if active > 0 {
			log.Printf("all connections closed, waiting for %d shell(s) to exit", active)
		}
		select {
		case <-idle:
			log.Printf("all connections closed and shells exited")
			return nil
		case <-timer.C:
		}
	case <-timer.C:
	}
	active, _ := handlers.state()
	// Only closes the authenticated connections, the others close when the process exits
	log.Printf("%d connection(s) still open and %d shell(s) still running at the shutdown timeout, exiting", tracker.open.Load(), active)
	_ = server.Close()
	return nil
}
