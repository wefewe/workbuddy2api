package prompt

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPromptRejectsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	pipe, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "current")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pipe, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pipe, link} {
		done := make(chan error, 1)
		go func() {
			_, err := Load("custom", path)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("accepted a FIFO as a prompt file")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("prompt reload blocked on a FIFO")
		}
	}
}
