// Package output renders open-port results as human-readable text.
package output

import (
	"fmt"
	"io"

	"portscan/internal/model"
)

// WriteText emits one open-port line per result.
func WriteText(w io.Writer, r model.ScanResult) {
	fmt.Fprintf(w, "open    %-40s :%-5d  rtt=%dms\n", r.Host, r.Port, r.RTTMS)
}
