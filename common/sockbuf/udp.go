// Package sockbuf provides best-effort UDP socket buffer tuning helpers.
package sockbuf

// TuneUDPConn raises read and write socket buffers on any connection exposing
// SetReadBuffer/SetWriteBuffer (such as *net.UDPConn). It steps down by halves
// down to minBytes so restricted containers or lower sysctl ceilings never fail.
func TuneUDPConn(conn any, targetBytes int) {
	const minBytes = 512 << 10
	if conn == nil || targetBytes <= 0 {
		return
	}
	if rw, ok := conn.(interface{ SetReadBuffer(int) error }); ok {
		for size := targetBytes; size >= minBytes; size /= 2 {
			if rw.SetReadBuffer(size) == nil {
				break
			}
		}
	}
	if ww, ok := conn.(interface{ SetWriteBuffer(int) error }); ok {
		for size := targetBytes; size >= minBytes; size /= 2 {
			if ww.SetWriteBuffer(size) == nil {
				break
			}
		}
	}
}
