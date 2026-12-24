package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStdinEOF(t *testing.T) {
	client, session, dir := newTestSession(t, `cat > "$DIR/stdin"`, false)
	session.Stdin = strings.NewReader("some input")
	timer := time.AfterFunc(10*time.Second, func() { _ = client.Close() })
	defer timer.Stop()
	if err := session.Run("command"); err != nil {
		t.Errorf("the shell didn't exit at the end of its input: %s", err)
	}
	if input, err := os.ReadFile(filepath.Join(dir, "stdin")); err != nil || string(input) != "some input" {
		t.Errorf("stdin = %q, %v", input, err)
	}
}
