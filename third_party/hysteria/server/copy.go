package server

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

var errDisconnect = errors.New("traffic logger requested disconnect")

func classifyCopyCloseReason(err error, fromRemote, isWrite bool) string {
	if err == nil || errors.Is(err, io.EOF) {
		return "normal_eof"
	}
	if errors.Is(err, errDisconnect) {
		return "policy_kick"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "read_timeout"
	}
	if isWrite {
		if fromRemote {
			return "client_reset"
		}
		return "upstream_reset"
	}
	if fromRemote {
		return "upstream_reset"
	}
	return "client_reset"
}

func copyBufferLog(dst io.Writer, src io.Reader, log func(n uint64) bool) error {
	err, _ := copyBufferLogReason(dst, src, false, log)
	return err
}

func copyBufferLogReason(dst io.Writer, src io.Reader, fromRemote bool, log func(n uint64) bool) (error, string) {
	bufp := copyBufPool.Get().(*[]byte)
	buf := *bufp
	defer copyBufPool.Put(bufp)

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if !log(uint64(nr)) {
				// Log returns false, which means that the client should be disconnected
				return errDisconnect, "policy_kick"
			}
			_, ew := dst.Write(buf[0:nr])
			if ew != nil {
				return ew, classifyCopyCloseReason(ew, fromRemote, true)
			}
		}
		if er != nil {
			if er == io.EOF {
				// EOF should not be considered as an error
				return nil, "normal_eof"
			}
			return er, classifyCopyCloseReason(er, fromRemote, false)
		}
	}
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func copyTwoWayEx(id string, serverRw, remoteRw io.ReadWriter, l TrafficLogger, stats *StreamStats) error {
	type copyResult struct {
		err    error
		reason string
	}
	errChan := make(chan copyResult, 2)
	go func() {
		err, reason := copyBufferLogReason(serverRw, remoteRw, true, func(n uint64) bool {
			stats.LastActiveTime.Store(time.Now())
			stats.Rx.Add(n)
			return l.LogTraffic(id, 0, n)
		})
		errChan <- copyResult{err: err, reason: reason}
	}()
	go func() {
		err, reason := copyBufferLogReason(remoteRw, serverRw, false, func(n uint64) bool {
			stats.LastActiveTime.Store(time.Now())
			stats.Tx.Add(n)
			return l.LogTraffic(id, n, 0)
		})
		errChan <- copyResult{err: err, reason: reason}
	}()
	// Block until one of the two goroutines returns
	res := <-errChan
	if stats != nil && res.reason != "" && stats.CloseReason.Load() == "" {
		stats.CloseReason.Store(res.reason)
	}
	return res.err
}

// copyTwoWay is the "fast-path" version of copyTwoWayEx that does not log traffic or update stream stats.
// It uses the built-in io.Copy instead of our own copyBufferLog.
func copyTwoWay(serverRw, remoteRw io.ReadWriter) error {
	errChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(serverRw, remoteRw)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(remoteRw, serverRw)
		errChan <- err
	}()
	// Block until one of the two goroutines returns
	return <-errChan
}
