/*
Copyright 2017 Balena Ltd.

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
	"context"
	"fmt"
	"io"
	"io/ioutil"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/balena-io-modules/gexpect/pty"
	"github.com/gliderlabs/ssh"
	"github.com/prometheus/client_golang/prometheus"
	gossh "golang.org/x/crypto/ssh"
)

func addHostKey(s *ssh.Server, dir string, keyType string) error {
	keyPath := filepath.Join(dir, fmt.Sprintf("id_%s", keyType))
	raw, err := ioutil.ReadFile(keyPath)
	if err != nil {
		return err
	}
	pkey, err := gossh.ParsePrivateKey(raw)
	if err != nil {
		return err
	}
	s.AddHostKey(pkey)
	return nil
}

// exitStatus is the status a shell would report for a finished process
func exitStatus(state *os.ProcessState) int {
	if state == nil {
		// Waiting for it failed
		return 1
	}
	if status, ok := state.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return state.ExitCode()
}

// hangupDelay is how long shells with a pty have to exit after SIGTERM before they're sent SIGHUP
const hangupDelay = 5 * time.Second

// terminateOnDisconnect sends SIGTERM to the process if the client disconnects before it has exited.
// Interactive shells ignore that, so with `hangup` it's followed by the SIGHUP that a process gets
// when its terminal goes away.
func terminateOnDisconnect(ctx context.Context, process *os.Process, exited <-chan struct{}, hangup bool) {
	select {
	case <-exited:
		return
	case <-ctx.Done():
	}
	_ = process.Signal(syscall.SIGTERM)
	if !hangup {
		return
	}
	select {
	case <-exited:
	case <-time.After(hangupDelay):
		_ = process.Signal(syscall.SIGHUP)
	}
}

func makeHandler(
	shell string,
	creds *syscall.Credential,
	envKeysWhitelist []string,
	verbosity int,
) ssh.Handler {
	return func(session ssh.Session) {
		// The context has the user whose keys were checked. `session.User()` is the user from the
		// client's last authentication request, which can differ, so it must not be trusted.
		user := session.Context().User()
		if session.User() != user {
			log.Printf("Rejecting session from %s, authenticated as %q but requested %q", session.RemoteAddr(), user, session.User())
			_ = session.Exit(1)
			return
		}
		log.Printf("Handling command '%s' from %s@%s", session.RawCommand(), user, session.RemoteAddr())

		cmd := exec.Command(shell)
		if creds != nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: creds}
		}

		startFailed := func(err error) {
			log.Printf("Failed to start the shell for %s@%s: %s", session.User(), session.RemoteAddr(), err)
			_ = session.Exit(1)
		}

		activeSessions.Inc()
		defer activeSessions.Dec()
		remoteAddrParts := strings.Split(session.RemoteAddr().String(), ":")
		ip := strings.Join(remoteAddrParts[0:len(remoteAddrParts)-1], ":")
		totalSessions.With(prometheus.Labels{
			"user": user,
			"ip":   ip,
		}).Inc()

		if len(envKeysWhitelist) > 0 {
			envWhitelist := make(map[string]bool)
			for _, key := range envKeysWhitelist {
				envWhitelist[key] = true
			}
			for _, env := range session.Environ() {
				key := strings.Split(env, "=")[0]
				if envWhitelist[key] {
					cmd.Env = append(cmd.Env, env)
				}
			}
		}
		cmd.Env = append(cmd.Env, fmt.Sprintf("SSH_USER=%s", user))
		cmd.Env = append(cmd.Env, fmt.Sprintf("SSH_ORIGINAL_COMMAND=%s", session.RawCommand()))
		cmd.Env = append(cmd.Env, fmt.Sprintf("SSH_CLIENT=%s", ip))

		hangup := false
		if ptqReq, winCh, isPty := session.Pty(); isPty {
			cmd.Env = append(cmd.Env, fmt.Sprintf("TERM=%s", ptqReq.Term))
			terminal, err := pty.Start(cmd)
			if err != nil {
				startFailed(err)
				return
			}
			go func() {
				for win := range winCh {
					terminal.SetWinSize(win.Width, win.Height)
				}
			}()

			go io.Copy(terminal, session)
			go io.Copy(session, terminal)
			defer terminal.Close()
			hangup = true
		} else {
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				startFailed(err)
				return
			}

			stderr, err := cmd.StderrPipe()
			if err != nil {
				startFailed(err)
				return
			}

			stdin, err := cmd.StdinPipe()
			if err != nil {
				startFailed(err)
				return
			}

			if err := cmd.Start(); err != nil {
				startFailed(err)
				return
			}

			go func() {
				io.Copy(stdin, session)
				// The client won't send any more input, so let the shell see the end of it
				_ = stdin.Close()
			}()
			go io.Copy(session, stdout)
			go io.Copy(session.Stderr(), stderr)
		}

		exited := make(chan struct{})
		defer close(exited)
		go terminateOnDisconnect(session.Context(), cmd.Process, exited, hangup)
		cmd.Wait()
		_ = session.Exit(exitStatus(cmd.ProcessState))
	}
}
