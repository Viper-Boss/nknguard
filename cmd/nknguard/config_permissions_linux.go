//go:build linux

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// Only migrate a regular, singly linked config owned by the daemon user.
// Use the same descriptor for validation and chmod. Do not follow symlinks
// or grant extra owner permissions on configurations managed as read-only.
func secureExistingConfig(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || int(st.Uid) != os.Geteuid() || st.Mode&0o077 == 0 {
		return nil
	}
	return unix.Fchmod(fd, st.Mode&0o600)
}
