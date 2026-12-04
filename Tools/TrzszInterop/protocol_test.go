package spike

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/trzsz/trzsz-go/trzsz"
)

type transcript struct {
	lock  sync.Mutex
	bytes bytes.Buffer
}

func (sink *transcript) Write(data []byte) (int, error) {
	sink.lock.Lock()
	defer sink.lock.Unlock()
	return sink.bytes.Write(data)
}
func (sink *transcript) Close() error { return nil }
func (sink *transcript) String() string {
	sink.lock.Lock()
	defer sink.lock.Unlock()
	return sink.bytes.String()
}

type delayedReader struct{ file *os.File }

func (slow delayedReader) Read(out []byte) (int, error) {
	time.Sleep(2 * time.Millisecond)
	return slow.file.Read(out)
}

func fixtureBytes(count int) []byte {
	data := make([]byte, count)
	_, _ = rand.New(rand.NewSource(123)).Read(data)
	return data
}

func waitUntil(ctx context.Context, condition func() bool) error {
	for !condition() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	return nil
}

func transfer(t *testing.T, upload bool, cancel bool) {
	t.Helper()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	dest := filepath.Join(root, "destination")
	for _, path := range []string{source, dest} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	size := 96_015
	if cancel {
		size = 8 << 20
	}
	data := fixtureBytes(size)
	file := filepath.Join(source, "terminal-transfer.bin")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(dest, filepath.Base(file))

	ctx, stop := context.WithTimeout(context.Background(), 12*time.Second)
	defer stop()
	peer := "./tsz"
	args := []string{"-B", "16K", "-t", "5", file}
	if upload {
		peer, args = "./trz", []string{"-B", "16K", "-t", "5", dest}
	}
	args = append([]string{"-c", `"$@"; status=$?; printf '\nTRZSZ-SHELL-REFRESH\n'; sleep 0.3; exit "$status"`, "sh", peer}, args...)
	cmd := exec.CommandContext(ctx, "/bin/sh", args...)
	if tmux := os.Getenv("TRZSZ_TEST_TMUX"); tmux != "" {
		args = append([]string{"-u", "-f", "/dev/null", "-S", filepath.Join(root, "tmux.sock"), "new-session", "-x", "80", "-y", "24", "/bin/sh"}, args...)
		cmd = exec.CommandContext(ctx, tmux, args...)
		cmd.Env = append(os.Environ(), "TERM=xterm-256color", "TMUX=")
	}
	userInput, closeClientInput := io.Pipe()
	defer closeClientInput.Close()
	beforePeer, peerOutput := io.Pipe()
	defer peerOutput.Close()
	tty, err := pty.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	log := new(transcript)
	filter := trzsz.NewTrzszFilter(userInput, log, tty, beforePeer, trzsz.TrzszOptions{TerminalColumns: 80})
	defer filter.Close()
	filter.SetDefaultDownloadPath(dest)
	end := make(chan bool, 3)
	filter.SetTransferStateCallback(func(active bool) { end <- active })
	var uploadDone <-chan error
	if upload {
		uploadDone, err = filter.OneTimeUpload([]string{file})
		if err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		_, _ = io.Copy(peerOutput, delayedReader{tty})
		_ = peerOutput.Close()
	}()
	if cancel {
		if err := waitUntil(ctx, func() bool {
			info, err := os.Stat(copied)
			return err == nil && info.Size() >= 1024 && info.Size() < int64(size)
		}); err != nil {
			t.Fatalf("transfer not cancellable mid-stream: %v: %q", err, log.String())
		}
		filter.StopTransferringFiles(true)
	}
	processErr := cmd.Wait()
	if upload {
		select {
		case err := <-uploadDone:
			if err != nil {
				t.Fatalf("upload: %v: %q", err, log.String())
			}
		case <-ctx.Done():
			t.Fatalf("missing upload completion: %v: %q", ctx.Err(), log.String())
		}
	}
	if err := waitUntil(ctx, func() bool { return !filter.IsTransferringFiles() }); err != nil {
		t.Fatalf("filter never left transfer state: %v: %q", err, log.String())
	}
	if err := waitUntil(ctx, func() bool { return strings.Contains(log.String(), "TRZSZ-SHELL-REFRESH") }); err != nil {
		t.Fatalf("shell marker was not recovered after protocol completion: %v", err)
	}
	if cancel {
		if data, err := os.ReadFile(copied); err == nil {
			t.Fatalf("cancel produced a residual file of %d bytes", len(data))
		}
		return
	}
	if processErr != nil {
		t.Fatalf("peer process: %v: %q", processErr, log.String())
	}
	parsed, err := os.ReadFile(copied)
	if err != nil || !bytes.Equal(parsed, data) {
		t.Fatalf("integrity check failed: %v (%d/%d bytes), %q", err, len(parsed), len(data), log.String())
	}
	fmt.Printf("%s\n", "Verified exact byte transfer through official PTY protocol")
}

func TestReceiveFromTsz(t *testing.T) { transfer(t, false, false) }
func TestSendToTrz(t *testing.T)      { transfer(t, true, false) }
func TestCancelTsz(t *testing.T)      { transfer(t, false, true) }
