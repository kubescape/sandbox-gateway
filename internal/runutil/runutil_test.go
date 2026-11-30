package runutil

import (
	"net"
	"path/filepath"
	"testing"
)

// A rollout runs two generations on one socket path: the old one closing must not remove the new one's socket.
func TestListenCloseKeepsTheNewSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.sock")
	old, err := Listen("unix://" + path)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := Listen("unix://" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer cur.Close()
	go func() {
		for {
			c, err := cur.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("the new listener's socket is gone after the old one closed: %v", err)
	}
	c.Close()
}
