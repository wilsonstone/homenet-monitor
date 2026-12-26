//go:build linux

package probe

import (
	"syscall"
)

func bindInterfaceControl(ifaceName string) func(network, address string, c syscall.RawConn) error {
	if ifaceName == "" {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) {
			bindErr = syscall.BindToDevice(int(fd), ifaceName)
		}); err != nil {
			return err
		}
		return bindErr
	}
}
