package cfprobe

import (
	"crypto/tls"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

func validateHysteria2TLS(task ProxyTask) error {
	if task.Encryption != "" || task.PublicKey != "" || task.ShortID != "" {
		return errors.New("protocol parameters do not match proxy profile")
	}
	if task.Password == "" || !validHysteria2Password(task.Password) {
		return errors.New("invalid Hysteria2 password")
	}
	if !validHysteria2Password(task.ObfsPassword) {
		return errors.New("invalid Hysteria2 obfs_password")
	}
	// sing-box converts Mbps to bytes/sec using int arithmetic, including on 32-bit systems.
	const maxMbps = (1<<31 - 1) / 125000
	if task.UpMbps < 0 || task.UpMbps > maxMbps {
		return errors.New("invalid Hysteria2 up_mbps")
	}
	if task.DownMbps < 0 || task.DownMbps > maxMbps {
		return errors.New("invalid Hysteria2 down_mbps")
	}
	cert, err := loadHysteria2PEM(task.CertificatePath, "certificate_path")
	if err != nil {
		return err
	}
	key, err := loadHysteria2PEM(task.KeyPath, "key_path")
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || pair.Leaf == nil {
		return errors.New("invalid Hysteria2 TLS certificate/key pair")
	}
	if pair.Leaf.VerifyHostname(task.SNI) != nil {
		return errors.New("Hysteria2 TLS certificate does not match sni")
	}
	now := time.Now()
	if now.Before(pair.Leaf.NotBefore) || now.After(pair.Leaf.NotAfter) {
		return errors.New("Hysteria2 TLS certificate is outside its validity period")
	}
	return nil
}

func validHysteria2Password(s string) bool {
	return len(s) <= 128 && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func loadHysteria2PEM(path, field string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("Hysteria2 %s must be an absolute local PEM path", field)
	}
	data, err := readHysteria2PEM(path)
	if err != nil {
		return nil, fmt.Errorf("Hysteria2 %s must be a readable regular PEM file within 1 MiB", field)
	}
	return data, nil
}
