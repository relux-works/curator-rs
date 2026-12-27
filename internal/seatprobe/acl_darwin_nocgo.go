//go:build darwin && !cgo

package seatprobe

import "fmt"

// verifyNoExtendedACL fails closed on darwin builds without CGO so extended
// macOS ACL custody checks can never silently pass unverified.
func verifyNoExtendedACL(_ int, path string) error {
	return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindRuntime,
		fmt.Sprintf("extended ACL custody verification on %s requires a CGO-enabled darwin build", path), nil)
}
