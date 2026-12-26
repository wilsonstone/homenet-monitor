//go:build !linux

package probe

import "syscall"

func bindInterfaceControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	// SO_BINDTODEVICE is Linux-specific; on macOS/other OSes source_ip handles interface routing.
	return nil
}
