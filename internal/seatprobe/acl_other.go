//go:build !darwin || !cgo

package seatprobe

func verifyNoExtendedACL(_ int, _ string) error {
	return nil
}
