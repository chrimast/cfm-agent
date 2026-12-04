package cfprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProxyV2NativeLoopback(t *testing.T) {
	for _, tc := range []struct{ name, profile, env string }{{testAnyTLS, testAnyTLS, "CFM_TEST_SING_BOX"}, {testXray, testXray, "CFM_TEST_XRAY"}, {"xhttp-vision", testXray, "CFM_TEST_XRAY"}} {
		t.Run(tc.name, func(t *testing.T) {
			bin := os.Getenv(tc.env)
			if bin == "" {
				t.Skipf("%s is unset", tc.env)
			}
			decoy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			decoy.EnableHTTP2 = true
			decoy.StartTLS()
			defer decoy.Close()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "proxy loopback") }))
			defer origin.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			m := testProxyNodeManager(t.TempDir(), func(ctx context.Context, _ string, args ...string) ([]byte, error) {
				return exec.CommandContext(ctx, bin, args...).CombinedOutput()
			}, func(context.Context, string) error { return nil })
			proxyPort, socksPort := freeProxyTestPort(t), freeProxyTestPort(t)
			task := wireTask(t, "node.create", "loopback", proxyPort, "profile", tc.profile)
			if tc.name == "xhttp-vision" {
				task.Transport, task.Flow, task.Encryption = "xhttp", "xtls-rprx-vision", "auto"
			}
			result := runWireTask(t, m, task)
			share, err := url.Parse(result["share_url"].(string))
			if err != nil {
				t.Fatal(err)
			}
			q := share.Query()
			if tc.name == "xhttp-vision" && (q.Get("flow") != "xtls-rprx-vision" || !strings.HasPrefix(q.Get("encryption"), "mlkem768x25519plus.")) {
				t.Fatal("XHTTP share link is missing Vision or VLESS Encryption")
			}
			_, _, serverPath := m.coreFiles(tc.profile == testXray)
			raw, err := os.ReadFile(serverPath)
			if err != nil {
				t.Fatal(err)
			}
			// Bind the fixture to loopback and use the ephemeral local TLS decoy.
			actualServer := strings.Replace(string(raw), `"listen": "::"`, `"listen": "127.0.0.1"`, 1)
			decoyPort := decoy.Listener.Addr().(*net.TCPAddr).Port
			var client map[string]any
			if tc.profile == testXray {
				actualServer = strings.Replace(actualServer, `"example.com:443"`, fmt.Sprintf(`"127.0.0.1:%d"`, decoyPort), 1)
				// Permit only the test origin through Xray's default loopback block.
				actualServer = strings.Replace(actualServer, `"protocol": "freedom"`, fmt.Sprintf(`"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":"%d"}]}`, origin.Listener.Addr().(*net.TCPAddr).Port), 1)
				var extra map[string]string
				if err := json.Unmarshal([]byte(q.Get("extra")), &extra); err != nil {
					t.Fatal(err)
				}
				client = map[string]any{
					"inbounds": []any{map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": socksPort}},
					"outbounds": []any{map[string]any{"protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": "127.0.0.1", "port": proxyPort, "users": []any{map[string]any{"id": share.User.Username(), "encryption": q.Get("encryption"), "flow": q.Get("flow")}}}}},
						"streamSettings": map[string]any{"network": q.Get("type"), "security": q.Get("security"), "xhttpSettings": map[string]any{"mode": q.Get("mode"), "path": q.Get("path"), "extra": extra}, "realitySettings": map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"), "password": q.Get("pbk"), "shortId": q.Get("sid")}}}},
				}
			} else {
				actualServer = strings.Replace(actualServer, `"server": "example.com"`, `"server": "127.0.0.1"`, 1)
				actualServer = strings.Replace(actualServer, `"server_port": 443`, fmt.Sprintf(`"server_port": %d`, decoyPort), 1)
				client = map[string]any{
					"inbounds":  []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": socksPort}},
					"outbounds": []any{map[string]any{"type": "anytls", "server": "127.0.0.1", "server_port": proxyPort, "password": share.User.Username(), "tls": map[string]any{"enabled": true, "server_name": q.Get("sni"), "utls": map[string]any{"enabled": true, "fingerprint": q.Get("fp")}, "reality": map[string]any{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}}}},
				}
			}
			if err := os.WriteFile(serverPath, []byte(actualServer), 0600); err != nil {
				t.Fatal(err)
			}
			clientPath := filepath.Join(m.root, "client.json")
			if err := writeProxyJSONAtomic(clientPath, client); err != nil {
				t.Fatal(err)
			}
			startProxyTestProcess(t, ctx, bin, serverPath, proxyPort)
			startProxyTestProcess(t, ctx, bin, clientPath, socksPort)
			socks := &url.URL{Scheme: "socks5", Host: fmt.Sprintf("127.0.0.1:%d", socksPort)}
			transport := &http.Transport{Proxy: http.ProxyURL(socks)}
			defer transport.CloseIdleConnections()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := (&http.Client{Transport: transport}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "proxy loopback" {
				t.Fatalf("proxy returned HTTP %d, read error %v", resp.StatusCode, err)
			}
		})
	}
}

func freeProxyTestPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startProxyTestProcess(t *testing.T, ctx context.Context, bin, config string, port int) {
	t.Helper()
	cmd := exec.CommandContext(ctx, bin, "run", "-c", config)

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	address := fmt.Sprintf("127.0.0.1:%d", port)
	for ctx.Err() == nil {
		conn, err := net.DialTimeout("tcp4", address, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("native core did not listen on %s", address)
}
