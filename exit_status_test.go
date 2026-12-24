package main

import (
	"os"
	"path/filepath"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

func TestExitStatus(t *testing.T) {
	expect := func(t *testing.T, err error, expected int) {
		t.Helper()
		status := 0
		if exitErr, ok := err.(*gossh.ExitError); ok {
			status = exitErr.ExitStatus()
		} else if err != nil {
			t.Fatal(err)
		}
		if status != expected {
			t.Errorf("exit status = %d; expected %d", status, expected)
		}
	}
	forPtyAndPipes(t, func(t *testing.T, usePty bool) {
		for script, expected := range map[string]int{
			"exit 0":     0,
			"exit 3":     3,
			"kill -9 $$": 128 + 9,
		} {
			_, session, _ := newTestSession(t, script, usePty)
			expect(t, session.Run("command"), expected)
		}

		_, session, dir := newTestSession(t, "exit 0", usePty)
		if err := os.Remove(filepath.Join(dir, "shell.sh")); err != nil {
			t.Fatal(err)
		}
		expect(t, session.Run("command"), 1)
	})
}
