package main

import (
	"os"
	"reflect"
	"syscall"
	"testing"
)

func TestNewShellCredential(t *testing.T) {
	uid, gid := uint32(os.Getuid()), uint32(os.Getgid())
	for _, test := range []struct {
		uid, gid int64
		expected *syscall.Credential
	}{
		{-1, -1, nil},
		{0, 0, &syscall.Credential{Uid: 0, Gid: 0}},
		{1000, 1001, &syscall.Credential{Uid: 1000, Gid: 1001}},
		{1000, -1, &syscall.Credential{Uid: 1000, Gid: gid}},
		{-1, 1001, &syscall.Credential{Uid: uid, Gid: 1001}},
	} {
		if actual := newShellCredential(test.uid, test.gid); !reflect.DeepEqual(actual, test.expected) {
			t.Errorf("newShellCredential(%d, %d) = %+v; expected %+v", test.uid, test.gid, actual, test.expected)
		}
	}
}
