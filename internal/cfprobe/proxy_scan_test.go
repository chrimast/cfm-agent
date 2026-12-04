package cfprobe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProxyRealityScanTaskRunsOnAgentAndReturnsOnlySafeFields(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("reality scan must not execute a command")
		return nil, nil
	}, func(context.Context, string) error {
		t.Fatal("reality scan must not restart a proxy service")
		return nil
	})
	var got ProxyTask
	m.realityScan = func(_ context.Context, task ProxyTask) ([]ProxyRealityScanResult, error) {
		got = task
		return []ProxyRealityScanResult{{Target: "scan.cloudflare.com", IP: "1.1.1.1", Host: "scan.cloudflare.com", Port: 443,
			SNI: "scan.cloudflare.com", Dest: "scan.cloudflare.com:443", Feasible: true, ALPN: "h2", SAN: []string{"scan.cloudflare.com"}}}, nil
	}
	raw := `{"id":"scan-1","action":"reality.scan","target":"Scan.Cloudflare.COM.","port":443}`
	result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	if err != nil || !result.Success {
		t.Fatalf("scan task failed: %v %+v", err, result)
	}
	if got.Target != "scan.cloudflare.com" || got.SNI != "scan.cloudflare.com" || got.Port != 443 || got.MaxCandidates != proxyRealityMaxCandidates || got.TimeoutMS != proxyRealityDefaultTimeoutMS || got.Concurrency != proxyRealityDefaultConcurrency {
		t.Fatalf("scan task was not normalized: %+v", got)
	}
	if len(result.Results) != 1 || result.Results[0].SAN[0] != "scan.cloudflare.com" {
		t.Fatalf("unexpected scan result: %+v", result.Results)
	}
	data, err := os.ReadFile(m.receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private_key", "decryption", "password", "private_key=secret"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("receipt contains secret field %q: %s", secret, data)
		}
	}
}

func TestProxyRealityScanReceiptFitsPanelHeader(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), nil, nil)
	m.realityScan = func(_ context.Context, task ProxyTask) ([]ProxyRealityScanResult, error) {
		var results []ProxyRealityScanResult
		for i := 1; i <= 16; i++ {
			results = append(results, ProxyRealityScanResult{Target: task.Target, Host: task.Target, SNI: task.SNI,
				IP: fmt.Sprintf("1.1.1.%d", i), Port: task.Port, Dest: "scan.example.com:443", ALPN: "h2", Feasible: true,
				SAN: []string{"scan.example.com"}})
		}
		return results, nil
	}
	raw := `{"id":"scan-budget","action":"reality.scan","target":"scan.example.com"}`
	result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	if err != nil || !result.Success || len(result.Results) == 0 || result.Results[0].IP != "1.1.1.1" {
		t.Fatalf("result lost leading candidate: %v %+v", err, result)
	}
	agent := &Agent{proxyManager: m, proxyToken: "fixture"}
	req := httptest.NewRequest(http.MethodPost, "https://panel.example.com/update", nil)
	agent.addProxyHeaders(req)
	if size := len(req.Header.Get(proxyResultHeader)); size == 0 || size > 4096 {
		t.Fatalf("receipt header is %d bytes; want 1–4096", size)
	}
}

func TestProxyRealityScanRejectsUntrustedResultMetadata(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), nil, nil)
	m.realityScan = func(context.Context, ProxyTask) ([]ProxyRealityScanResult, error) {
		return []ProxyRealityScanResult{{Target: "scan.cloudflare.com", IP: "1.1.1.1", Host: "scan.cloudflare.com", Port: 443,
			Dest: "1.1.1.1:443", Error: "private_key=secret"}}, nil
	}
	raw := `{"id":"scan-bad","action":"reality.scan","target":"scan.cloudflare.com"}`
	result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	if err != nil || result.Success {
		t.Fatalf("unsafe scanner result accepted: %+v", result)
	}
	data, readErr := os.ReadFile(m.receiptPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if strings.Contains(string(data), "private_key") || strings.Contains(string(data), "secret") {
		t.Fatalf("unsafe scanner result was persisted: %s", data)
	}
}

func TestProxyRealityScanTaskRejectsUnsafeOrUnboundedParameters(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), nil, nil)
	called := false
	m.realityScan = func(context.Context, ProxyTask) ([]ProxyRealityScanResult, error) {
		called = true
		return nil, errors.New("must not run")
	}
	for _, raw := range []string{
		`{"id":"scan","action":"reality.scan","target":"127.0.0.1"}`,
		`{"id":"scan","action":"reality.scan","target":"169.254.169.254"}`,
		`{"id":"scan","action":"reality.scan","target":"192.0.2.0/23"}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","port":0}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","port":65536}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","max_candidates":17}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","timeout_ms":99}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","concurrency":9}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","sni":"bad host"}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","node_id":"node"}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","profile":"xray-vless-xhttp-reality"}`,
	} {
		result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw)))
		if err == nil && result.Success {
			t.Fatalf("unsafe scan task accepted: %s", raw)
		}
	}
	if called {
		t.Fatal("unsafe scan task reached the network scanner")
	}
}

func TestProxyRealityScanTaskRejectsUnknownFields(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), nil, nil)
	for _, raw := range []string{
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","command":"id"}`,
		`{"id":"scan","action":"reality.scan","target":"scan.example.com","tls_config":{"insecure_skip_verify":true}}`,
	} {
		if _, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw))); err == nil {
			t.Fatalf("unknown scan field accepted: %s", raw)
		}
	}
}

func TestProxyRealityTLSProbeRejectsHTTP1(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "ok") }))
	server.StartTLS()
	defer server.Close()
	server.TLS.MinVersion = tls.VersionTLS13
	port := server.Listener.Addr().(*net.TCPAddr).Port
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result := probeProxyRealityCandidate(ctx, "127.0.0.1", net.ParseIP("127.0.0.1"), port, "scan.example.com", "scan.example.com")
	if result.Feasible || result.Error != "h2_required" {
		t.Fatalf("HTTP/1.1 must be rejected: %+v", result)
	}
	if result.LatencyMS < 0 || result.ALPN == "" || len(result.SAN) == 0 {
		t.Fatalf("local TLS metadata missing: %+v", result)
	}
	serialized, _ := json.Marshal(result)
	if strings.Contains(string(serialized), "BEGIN CERTIFICATE") || strings.Contains(string(serialized), "private_key") {
		t.Fatalf("probe returned certificate material: %s", serialized)
	}
}

func TestProxyRealityHTTPSRoot(t *testing.T) {
	for _, tc := range []struct {
		name, sni, want string
		status          int
		cf              bool
	}{
		{"direct", "example.com", "", 200, false},
		{"redirect", "example.com", "http_redirect", 301, false},
		{"wrong name", "example.net", "certificate_name_mismatch", 200, false},
		{"cloudflare", "example.com", "cloudflare_cdn", 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" || r.Host != "example.com" || r.ProtoMajor != 2 {
					t.Errorf("unexpected request: %s %s %s", r.Proto, r.Host, r.URL.Path)
				}
				if tc.cf {
					w.Header().Set("CF-Ray", "fixture")
				}
				if tc.status == 301 {
					w.Header().Set("Location", "https://www.example.com/")
				}
				w.WriteHeader(tc.status)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			result := probeProxyRealityCandidate(ctx, tc.sni, net.ParseIP("127.0.0.1"), server.Listener.Addr().(*net.TCPAddr).Port, tc.sni, tc.sni)
			if result.Error != tc.want || result.Feasible != (tc.want == "") {
				t.Fatalf("unexpected verdict: %+v", result)
			}
		})
	}
}

func TestProxyRealityGeoPolicy(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"success":true,"country_code":"US","connection":{"asn":15169}}`, ""},
		{`{"success":true,"country_code":"CN","connection":{"asn":4134}}`, "china_site"},
		{`{"success":true,"country_code":"US","connection":{"asn":13335}}`, "cloudflare_cdn"},
		{`{"success":false}`, "ip_policy_unavailable"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, tc.body) }))
		got := proxyRealityGeoPolicy(context.Background(), srv.Client(), srv.URL)
		srv.Close()
		if got != tc.want {
			t.Errorf("classification for %s = %q, want %q", tc.body, got, tc.want)
		}
	}
}

func TestProxyRealityScannerDoesNotExposeDialErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	result := probeProxyRealityCandidate(ctx, "203.0.113.10", net.ParseIP("203.0.113.10"), 443, "scan.example.com", "scan.example.com")
	if result.Error != "timeout" && result.Error != "tls_handshake_failed" {
		t.Fatalf("unexpected stable error: %+v", result)
	}
	if strings.Contains(result.Error, "203.0.113.10") {
		t.Fatal("dial address leaked in error")
	}
}
