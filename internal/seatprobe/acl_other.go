//go:build !darwin

package seatprobe

func verifyNoExtendedACL(_ int, _ string) error {
	return nil
}
