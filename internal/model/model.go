// Package model holds the stdlib-only value types shared across portscan's
// internal packages.
package model

import "net"

// ScanResult is the outcome of one successful TCP probe. Closed probes are
// filtered inside scanner.worker and never reach a ScanResult value.
type ScanResult struct {
	Host  string
	Port  int
	RTTMS int64
}

// ResolveResult pairs a hostname with the IPs DNS returned for it, or with
// the error that prevented resolution.
type ResolveResult struct {
	Host string
	IPs  []net.IP
	Err  error
}
