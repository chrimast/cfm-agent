package cfprobe

import (
	"errors"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func readHysteria2PEM(path string) ([]byte, error) {
	const maxSize = 1 << 20
	invalid := errors.New("invalid PEM file")
	// O_PATH follows certificate symlinks without opening a FIFO or device for I/O.
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 1 || stat.Size > maxSize {
		return nil, invalid
	}
	file, err := os.Open("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil || len(data) < 1 || len(data) > maxSize {
		return nil, invalid
	}
	return data, nil
}
