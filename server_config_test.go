package main

import "testing"

func TestServerConfigNotShared(t *testing.T) {
	callback := newServerConfigCallback(3)
	first, second := callback(nil), callback(nil)
	if first == second {
		t.Error("connections share a server config")
	}
	if first.MaxAuthTries != 3 || second.MaxAuthTries != 3 {
		t.Errorf("MaxAuthTries = %d, %d; expected 3", first.MaxAuthTries, second.MaxAuthTries)
	}
}
