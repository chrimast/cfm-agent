package cfprobe

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const proxyXrayVersion = "26.11.9"

func (m *proxyNodeManager) installXray(ctx context.Context) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("安装 Xray 需要 Linux root 权限")
	}
	return m.ensureXrayBinary(ctx, runtime.GOARCH)
}

func (m *proxyNodeManager) ensureXrayBinary(ctx context.Context, arch string) error {
	if info, err := os.Lstat(m.xrayPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0700 {
			return errors.New("Xray 二进制文件权限无效")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return m.fetchXray(ctx, m.xrayPath, arch)
}

func (m *proxyNodeManager) fetchXray(ctx context.Context, dest, arch string) error {
	var asset, digest string
	switch arch {
	case "amd64":
		asset, digest = "Xray-linux-64.zip", "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
	case "arm64":
		asset, digest = "Xray-linux-arm64-v8a.zip", "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"
	default:
		return fmt.Errorf("Xray 暂不支持架构 %s", arch)
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/XTLS/Xray-core/releases/download/v"+proxyXrayVersion+"/"+asset, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载 Xray 失败: HTTP %d", resp.StatusCode)
	}
	archive, err := os.CreateTemp(dir, ".xray-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(archive, hash), io.LimitReader(resp.Body, proxyDownloadMax+1))
	if err != nil {
		return err
	}
	if size > proxyDownloadMax || hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("Xray SHA256 或发布包大小校验失败")
	}
	release, err := zip.NewReader(archive, size)
	if err != nil {
		return err
	}
	for _, entry := range release.File {
		if entry.Name != "xray" || !entry.Mode().IsRegular() {
			continue
		}
		if entry.UncompressedSize64 == 0 || entry.UncompressedSize64 > 100<<20 {
			return errors.New("Xray 二进制文件大小无效")
		}
		source, err := entry.Open()
		if err != nil {
			return err
		}
		defer source.Close()
		candidate, err := os.CreateTemp(dir, ".xray-candidate-*")
		if err != nil {
			return err
		}
		defer os.Remove(candidate.Name())
		_, copyErr := io.Copy(candidate, io.LimitReader(source, int64(entry.UncompressedSize64)+1))
		closeErr := candidate.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.Chmod(candidate.Name(), 0700); err != nil {
			return err
		}
		out, err := m.run(ctx, candidate.Name(), "version")
		if err != nil || !strings.HasPrefix(string(out), "Xray "+proxyXrayVersion+" ") {
			return errors.New("Xray 二进制版本检查失败")
		}
		return os.Rename(candidate.Name(), dest)
	}
	return errors.New("Xray 发布包缺少二进制文件")
}
