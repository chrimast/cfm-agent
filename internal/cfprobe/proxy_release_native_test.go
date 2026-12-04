package cfprobe

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProxyReleaseNativeValidation(t *testing.T) {
	for _, xray := range []bool{false, true} {
		core, archiveEnv, asset, cfg := "sing-box", "CFM_TEST_SING_BOX_TGZ", "sing-box-1.14.6-linux-amd64-musl.tar.gz", any(singBoxProxyConfig(nil))
		if xray {
			core, archiveEnv, asset, cfg = "xray", "CFM_TEST_XRAY_ZIP", "Xray-linux-64.zip", xrayProxyConfig(nil)
		}
		t.Run(core, func(t *testing.T) {
			archive := os.Getenv(archiveEnv)
			if archive == "" {
				t.Skip(archiveEnv + " is unset")
			}
			m := newProxyNodeManager(t.TempDir(), nil, nil)
			_, bin, config := m.coreFiles(xray)
			if err := writeProxyJSONAtomic(config, cfg); err != nil {
				t.Fatal(err)
			}
			m.client.Transport = proxyReleaseTransport(func(req *http.Request) (*http.Response, error) {
				if filepath.Base(req.URL.Path) != asset {
					t.Fatalf("unexpected artifact %s", req.URL.Path)
				}
				f, err := os.Open(archive)
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: 200, Body: f}, nil
			})
			fetch := m.fetchSingBox
			if xray {
				fetch = m.fetchXray
			}
			candidate := filepath.Join(filepath.Dir(bin), "verified-candidate")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := fetch(ctx, candidate, "amd64"); err != nil {
				t.Fatal(err)
			}
			op := proxyReleaseOperation{bin: bin, run: runProxyOperationCommand}
			if got := op.version(ctx, candidate); got != op.pin() {
				t.Fatalf("candidate version %s", got)
			}
			if !op.validate(ctx, candidate) {
				t.Fatal("native candidate rejected generated config")
			}
			if err := os.WriteFile(config, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			if op.validate(ctx, candidate) {
				t.Fatal("native candidate accepted invalid config")
			}
			if _, err := os.Lstat(bin); !os.IsNotExist(err) {
				t.Fatalf("staging touched live path: %v", err)
			}
		})
	}
}
