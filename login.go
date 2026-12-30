package main

import (
	"context"
	"net"
	"time"

	"github.com/gliderlabs/ssh"
)

// limitLoginTime closes the connection if it hasn't authenticated within the grace time
func limitLoginTime(ctx ssh.Context, conn net.Conn, graceTime time.Duration) {
	timer := time.AfterFunc(graceTime, func() {
		// The server sets this once the connection has authenticated
		if ctx.Value(ssh.ContextKeyConn) == nil {
			_ = conn.Close()
		}
	})
	// The context ends when the connection is closed
	context.AfterFunc(ctx, func() { timer.Stop() })
}
