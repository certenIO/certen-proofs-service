package chaingate

import (
	"os"
	"syscall"
)

// lockFile holds path for this process alone; the system frees it when the process ends, however it ends.
func lockFile(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// unlock frees it: no program that this process starts has a copy.
func unlock(f *os.File) error { return f.Close() }
