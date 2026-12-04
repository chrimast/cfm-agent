//go:build !linux

package cfprobe

func proxyReleaseTrusted(_, _ string) bool { return false }
func proxyReleaseRunning(_, _ string) bool { return false }
