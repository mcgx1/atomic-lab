package stress

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"
)

// observePeak raises peak to cur using a CAS loop. cur is an instantaneous
// gauge value (for example, the number of currently held connections).
func observePeak(peak *atomic.Int64, cur int64) {
	for {
		old := peak.Load()
		if cur <= old || peak.CompareAndSwap(old, cur) {
			return
		}
	}
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// localStop reports whether err is the expected consequence of the run
// ending. A socket read deadline can fire a few microseconds before the
// context timer marks the context done, so timeouts at/past the run deadline
// count as local completion rather than target errors.
func localStop(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return true
	}
	if isTimeoutError(err) {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return true
		}
	}
	return false
}
