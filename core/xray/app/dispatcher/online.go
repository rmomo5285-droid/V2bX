package dispatcher

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/InazumaV/V2bX/limiter"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

// Track both halves: a client can finish uploading while a long download is
// still active. Mux may return from Dispatch before its asynchronous flow ends.
//
// CRITICAL: xray-core's CopyRawConnIfExist (Linux splice / XTLS Vision zero-copy)
// performs a direct type assertion `writer.(*dispatcher.SizeStatWriter)` on
// link.Writer. When link.Writer is a *dispatcher.SizeStatWriter, we MUST wrap
// its inner Writer rather than replacing the outer *dispatcher.SizeStatWriter,
// otherwise all spliced downlink bytes bypass user traffic accounting!
func trackLink(ctx context.Context, link *transport.Link, device *limiter.DeviceLease, onFinish func()) {
	if device == nil && onFinish == nil {
		return
	}
	var doneOnce sync.Once
	complete := func() {
		doneOnce.Do(func() {
			if device != nil {
				device.Close()
			}
			if onFinish != nil {
				onFinish()
			}
		})
	}
	stop := context.AfterFunc(ctx, complete)
	var remaining atomic.Int32
	remaining.Store(2)
	finish := func() {
		if remaining.Add(-1) == 0 {
			stop()
			complete()
		}
	}
	link.Reader = &onlineReader{Reader: link.Reader, finish: finish}
	if statWriter, ok := link.Writer.(*dispatcher.SizeStatWriter); ok {
		statWriter.Writer = &onlineWriter{Writer: statWriter.Writer, finish: finish}
	} else {
		link.Writer = &onlineWriter{Writer: link.Writer, finish: finish}
	}
}

type onlineReader struct {
	buf.Reader
	once   sync.Once
	finish func()
}

func (r *onlineReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if err != nil {
		r.once.Do(r.finish)
	}
	return mb, err
}

// Keep the optional timeout read used by proxy handshakes. A timeout is not
// EOF: it must not release a still-live upload half or its device lease.
func (r *onlineReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	reader, ok := r.Reader.(buf.TimeoutReader)
	if !ok {
		return nil, buf.ErrNotTimeoutReader
	}
	mb, err := reader.ReadMultiBufferTimeout(timeout)
	if err != nil && err != buf.ErrReadTimeout && err != buf.ErrNotTimeoutReader {
		r.once.Do(r.finish)
	}
	return mb, err
}
func (r *onlineReader) Interrupt()   { r.once.Do(r.finish); common.Interrupt(r.Reader) }
func (r *onlineReader) Close() error { r.once.Do(r.finish); return common.Close(r.Reader) }

type onlineWriter struct {
	buf.Writer
	once   sync.Once
	finish func()
}

func (w *onlineWriter) Close() error {
	err := common.Close(w.Writer)
	w.once.Do(w.finish)
	return err
}

func (w *onlineWriter) Interrupt() {
	common.Interrupt(w.Writer)
	w.once.Do(w.finish)
}
