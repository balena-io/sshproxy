package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func waitForFile(t *testing.T, path string) string {
	t.Helper()
	for deadline := time.Now().Add(hangupDelay + 15*time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if content, err := os.ReadFile(path); err == nil && strings.HasSuffix(string(content), "\n") {
			return strings.TrimSpace(string(content))
		}
	}
	t.Fatalf("%s wasn't written", filepath.Base(path))
	return ""
}

func TestShellTerminatedOnDisconnect(t *testing.T) {
	// Interactive shells ignore SIGTERM
	const interactive = `trap '' TERM; trap 'echo HUP > "$DIR/signal"; exit' HUP; echo > "$DIR/started"; while :; do sleep 0.05; done`
	const plain = `trap 'echo TERM > "$DIR/signal"; exit' TERM; echo > "$DIR/started"; while :; do sleep 0.05; done`
	for name, test := range map[string]struct {
		script   string
		usePty   bool
		expected string
	}{
		"interactive pty": {interactive, true, "HUP"},
		"pty":             {plain, true, "TERM"},
		"pipes":           {plain, false, "TERM"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, session, dir := newTestSession(t, test.script, test.usePty)
			if err := session.Start("command"); err != nil {
				t.Fatal(err)
			}
			waitForFile(t, filepath.Join(dir, "started"))
			_ = client.Close()
			if signal := waitForFile(t, filepath.Join(dir, "signal")); signal != test.expected {
				t.Errorf("got SIG%s; expected SIG%s", signal, test.expected)
			}
		})
	}
}
