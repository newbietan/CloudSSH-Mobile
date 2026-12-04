package main

import "C"
import (
	"io"
	"net"
	"strconv"
	"time"

	"github.com/trzsz/trzsz-go/trzsz"
)

type sink struct{ io.Writer }

func (sink) Close() error { return nil }

//export CloudSSHTrzszProbe
func CloudSSHTrzszProbe(port C.int, path *C.char, upload C.int) C.int {
	filePath := C.GoString(path)
	peer, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(int(port)), 4*time.Second)
	if err != nil {
		return 10
	}
	defer peer.Close()
	_ = peer.SetDeadline(time.Now().Add(15 * time.Second))
	in, sender := io.Pipe()
	defer sender.Close()
	beforePeer, feed := io.Pipe()
	defer feed.Close()
	filter := trzsz.NewTrzszFilter(in, sink{io.Discard}, peer, beforePeer,
		trzsz.TrzszOptions{TerminalColumns: 80})
	defer filter.Close()
	var result <-chan error
	if upload != 0 {
		result, err = filter.OneTimeUpload([]string{filePath})
		if err != nil {
			return 11
		}
	} else {
		filter.SetDefaultDownloadPath(filePath)
	}
	active := make(chan bool, 4)
	filter.SetTransferStateCallback(func(start bool) { active <- start })
	finished := make(chan struct{})
	go func() {
		_, _ = io.Copy(feed, peer)
		_ = feed.Close()
		close(finished)
	}()
	if result != nil {
		select {
		case err = <-result:
			if err != nil {
				return 12
			}
		case <-time.After(14 * time.Second):
			return 13
		}
	}
	select {
	case <-finished:
	case <-time.After(16 * time.Second):
		return 14
	}
	return 1
}
func main() {}
