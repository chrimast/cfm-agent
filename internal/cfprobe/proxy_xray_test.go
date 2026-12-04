package cfprobe

import (
	"context"
	"io"
	"net/http"
	"os"
	"testing"
)

type proxyReleaseTransport func(*http.Request) (*http.Response, error)

func (f proxyReleaseTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProxyXrayInstallVerifiedRelease(t *testing.T) {
	archive := os.Getenv("CFM_TEST_XRAY_ZIP")
	if archive == "" {
		t.Skip("CFM_TEST_XRAY_ZIP is unset")
	}
	m := newProxyNodeManager(t.TempDir(), nil, nil)
	downloads := 0
	m.client.Transport = proxyReleaseTransport(func(req *http.Request) (*http.Response, error) {
		downloads++
		const want = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
		if req.URL.String() != want {
			t.Fatalf("got release URL %s, want %s", req.URL, want)
		}
		f, err := os.Open(archive)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: f}, nil
	})
	for range 2 {
		if err := m.ensureXrayBinary(context.Background(), "amd64"); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(m.xrayPath)
	if err != nil {
		t.Fatal(err)
	}
	if downloads != 1 || info.Mode().Perm() != 0700 {
		t.Fatalf("downloads=%d, mode=%o", downloads, info.Mode().Perm())
	}
}

func TestProxyXrayInstallRejectsUnexpectedDigest(t *testing.T) {
	m := newProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("executed an unverified release")
		return nil, nil
	}, nil)
	m.client.Transport = proxyReleaseTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(http.NoBody)}, nil
	})
	if err := m.ensureXrayBinary(context.Background(), "amd64"); err == nil {
		t.Fatal("accepted unexpected digest")
	}
	if _, err := os.Stat(m.xrayPath); !os.IsNotExist(err) {
		t.Fatalf("unexpected installed binary: %v", err)
	}
}
