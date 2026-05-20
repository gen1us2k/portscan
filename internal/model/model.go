// Package model holds the stdlib-only value types shared across portscan's
// internal packages. Keeping them in one place avoids forcing scanner→output,
// resolve→output, or other cross-package couplings.
package model

import "net"

// ScanResult is the outcome of one TCP probe attempt.
type ScanResult struct {
	Host    string
	Port    int
	Open    bool
	Banner  string
	RTTMS   int64
	ErrText string
}

// ResolveResult pairs a hostname with the IPs DNS returned for it, or with
// the error that prevented resolution.
type ResolveResult struct {
	Host string
	IPs  []net.IP
	Err  error
}
