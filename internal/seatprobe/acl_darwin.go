//go:build darwin && cgo

package seatprobe

/*
#include <errno.h>
#include <sys/acl.h>
#include <sys/types.h>

static int hw_fd_has_extended_acl(int fd) {
	errno = 0;
	acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
	if (acl == NULL) {
		if (errno == ENOENT || errno == ENOTSUP || errno == EOPNOTSUPP) {
			return 0;
		}
		return errno != 0 ? -errno : -1;
	}
	acl_entry_t entry = NULL;
	int rc = acl_get_entry(acl, ACL_FIRST_ENTRY, &entry);
	acl_free((void *)acl);
	if (rc == 0) {
		return 1;
	}
	return 0;
}
*/
import "C"

import (
	"fmt"
	"syscall"
)

// verifyNoExtendedACL rejects any open file descriptor carrying Darwin extended
// ACL entries (fail-closed) so tooling sources cannot grant unexpected seat write
// or arbitrary third-party access outside POSIX mode bits.
func verifyNoExtendedACL(fd int, path string) error {
	rc := int(C.hw_fd_has_extended_acl(C.int(fd)))
	if rc == 0 {
		return nil
	}
	if rc > 0 {
		return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
			fmt.Sprintf("tooling source %q carries Darwin extended ACL entries (refused)", path), nil)
	}
	return newSeatError(ErrCodeUnapprovedToolingSrc, ErrorKindUsage,
		fmt.Sprintf("checking Darwin extended ACL on %q failed: %v", path, syscall.Errno(-rc)), syscall.Errno(-rc))
}
