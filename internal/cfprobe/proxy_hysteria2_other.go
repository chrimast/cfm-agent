//go:build !linux

package cfprobe

import "errors"

func readHysteria2PEM(string) ([]byte, error) {
	return nil, errors.New("local Hysteria2 TLS files require Linux")
}
