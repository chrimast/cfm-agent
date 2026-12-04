//go:build linux

package cfprobe

import (
	"os"
	"path/filepath"
	"syscall"
)

func proxyReleaseTrusted(bin, unit string) bool {
	// Protect the executable and journal from writes through untrusted parent directories.
	for _, path := range []string{bin, unit, filepath.Join(filepath.Dir(bin), "config.json"), filepath.Join(filepath.Dir(bin), ".release")} {
		for p := path; ; p = filepath.Dir(p) {
			info, err := os.Lstat(p)
			if p == path && os.IsNotExist(err) && filepath.Base(path) == ".release" {
				continue
			}
			if err != nil || (p != path && !info.IsDir()) || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
				return false
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return true
}

func proxyReleaseRunning(pid, bin string) bool {
	running, err := os.Stat(filepath.Join("/proc", pid, "exe"))
	if err != nil {
		return false
	}
	current, err := os.Stat(bin)
	return err == nil && os.SameFile(running, current)
}
