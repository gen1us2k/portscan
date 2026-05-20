// Package output renders ScanResults as either human-readable text or
// one-line JSON suitable for JSONL pipelines.
package output

import (
	"fmt"
	"io"

	"portscan/internal/model"
)

// WriteText emits one human-readable line per result.
func WriteText(w io.Writer, r model.ScanResult) {
	if r.Open {
		extra := ""
		if r.Banner != "" {
			extra = "  banner=\"" + r.Banner + "\""
		}
		fmt.Fprintf(w, "open    %-40s :%-5d  rtt=%dms%s\n", r.Host, r.Port, r.RTTMS, extra)
		return
	}
	fmt.Fprintf(w, "closed  %-40s :%-5d  rtt=%dms  reason=%s\n", r.Host, r.Port, r.RTTMS, r.ErrText)
}

// WriteJSON emits one JSON object per result, newline-terminated (JSONL).
func WriteJSON(w io.Writer, r model.ScanResult) {
	state := "closed"
	if r.Open {
		state = "open"
	}
	fmt.Fprintf(w, `{"host":%q,"port":%d,"state":%q,"rtt_ms":%d,"banner":%q,"reason":%q}`+"\n",
		r.Host, r.Port, state, r.RTTMS, r.Banner, r.ErrText)
}
