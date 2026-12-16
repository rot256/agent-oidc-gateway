package wire

import (
	"context"
	"net/http"
)

// FlushWriter publishes each relayed response chunk, including small chunks
// from a watch that may pause before sending more data.
type FlushWriter struct {
	Context context.Context
	http.ResponseWriter
	*http.ResponseController
}

func (w FlushWriter) Write(p []byte) (int, error) {
	if err := w.Context.Err(); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, err := w.ResponseWriter.Write(p)
	if err == nil {
		err = w.Flush()
	}
	return n, err
}
