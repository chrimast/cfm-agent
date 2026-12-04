package cfprobe

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func optionTestManager(t *testing.T) *proxyNodeManager {
	t.Helper()
	return testProxyNodeManager(t.TempDir(), func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		variable := "CFM_TEST_SING_BOX"
		if filepath.Base(bin) == "xray" {
			variable = "CFM_TEST_XRAY"
		}
		if binary := os.Getenv(variable); binary != "" {
			out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
			if err != nil {
				t.Logf("%s: %s", variable, out)
			}
			return out, err
		}
		return nil, nil
	}, func(context.Context, string) error { return nil })
}

func optionTask(profile string) map[string]any {
	return map[string]any{"id": "create", "action": "node.create", "node_id": "edge", "name": "edge +", "host": "2001:db8::1", "port": 2443, "sni": "example.com", "profile": profile}
}

func encodeOptionTask(t *testing.T, task map[string]any) string {
	t.Helper()
	data, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func applyOptionTask(t *testing.T, m *proxyNodeManager, task map[string]any) *ProxyNode {
	t.Helper()
	result, err := m.applyEncodedTask(encodeOptionTask(t, task))
	if err != nil || !result.Success {
		t.Fatalf("task %s failed: %v %+v", task["id"], err, result)
	}
	if err := m.acknowledge(result.ID); err != nil {
		t.Fatal(err)
	}
	return result.Node
}

func optionConfig(t *testing.T, m *proxyNodeManager, xray bool) []map[string]any {
	t.Helper()
	_, _, path := m.coreFiles(xray)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct{ Inbounds []map[string]any }
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Inbounds
}

func optionShare(t *testing.T, n *ProxyNode) *url.URL {
	t.Helper()
	u, err := url.Parse(n.ShareURL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestProxyOptionsRawVless(t *testing.T) {
	m := optionTestManager(t)
	task := optionTask(testXray)
	task["transport"], task["flow"], task["encryption"] = "raw", "xtls-rprx-vision", "none"
	if os.Getenv("CFM_TEST_XRAY") != "" {
		task["encryption"] = "auto"
	}
	node := applyOptionTask(t, m, task)
	for _, flow := range []string{"xtls-rprx-vision", ""} {
		q := optionShare(t, node).Query()
		if q.Get("type") != "raw" || q.Get("security") != "reality" || q.Get("flow") != flow || q.Get("encryption") != node.Encryption || q.Has("path") || q.Has("mode") || q.Has("extra") {
			t.Fatal("unexpected raw share query", q)
		}
		inbound := optionConfig(t, m, true)[0]
		stream := inbound["streamSettings"].(map[string]any)
		client := inbound["settings"].(map[string]any)["clients"].([]any)[0].(map[string]any)
		if stream["network"] != "raw" || stream["security"] != "reality" || stream["xhttpSettings"] != nil || (flow != "" && client["flow"] != flow) || (flow == "" && client["flow"] != nil) {
			t.Fatal("wrong raw config")
		}
		if flow != "" {
			task["id"], task["action"], task["flow"] = "edit", "node.update", ""
			edited := applyOptionTask(t, m, task)
			if edited.UUID != node.UUID || edited.PublicKey != node.PublicKey || edited.Encryption != node.Encryption {
				t.Fatal("transport edit changed credentials")
			}
			node = edited
		}
	}
}

func TestProxyOptionsXHTTPPathLifecycle(t *testing.T) {
	m := optionTestManager(t)
	task := optionTask(testXray)
	task["transport"], task["path"], task["padding"], task["encryption"] = "xhttp", "auto", "40-90", "none"
	created := applyOptionTask(t, m, task)
	pathPattern := regexp.MustCompile(`^/[A-Za-z0-9_-]{22,}$`)
	if !pathPattern.MatchString(created.XHTTPPath) {
		t.Fatalf("invalid generated path %q", created.XHTTPPath)
	}
	replay, err := m.applyEncodedTask(encodeOptionTask(t, task))
	if err != nil || replay.Node.XHTTPPath != created.XHTTPPath {
		t.Fatal("create replay changed generated path", err)
	}
	task["id"], task["action"] = "edit", "node.update"
	delete(task, "path")
	delete(task, "padding")
	edited := applyOptionTask(t, m, task)
	if edited.XHTTPPath != created.XHTTPPath || edited.XHTTPPadding != "40-90" {
		t.Fatal("omitted XHTTP options did not preserve saved values")
	}
	task["id"], task["path"], task["padding"] = "reset", "auto", "100-1000"
	reset := applyOptionTask(t, m, task)
	if !pathPattern.MatchString(reset.XHTTPPath) || reset.XHTTPPath == created.XHTTPPath || reset.XHTTPPadding != "100-1000" {
		t.Fatal("explicit XHTTP reset was not applied")
	}
	q := optionShare(t, reset).Query()
	stream := optionConfig(t, m, true)[0]["streamSettings"].(map[string]any)
	if q.Get("path") != reset.XHTTPPath || stream["xhttpSettings"].(map[string]any)["path"] != reset.XHTTPPath {
		t.Fatal("share and config must use the stored path")
	}
	task["id"], task["transport"] = "switch", "raw"
	delete(task, "path")
	delete(task, "padding")
	raw := applyOptionTask(t, m, task)
	if raw.XHTTPPath != "" || raw.XHTTPPadding != "" || raw.UUID != created.UUID {
		t.Fatal("switching transport left stale XHTTP parameters or changed the UUID")
	}
}

func makeOptionPEM(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	for path, block := range map[string]*pem.Block{certPath: {Type: "CERTIFICATE", Bytes: der}, keyPath: {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func hysteriaOptionTask(certPath, keyPath string) map[string]any {
	task := optionTask("hysteria2")
	task["password"], task["obfs_password"] = "auth: +@/?", "obfs+&="
	task["up_mbps"], task["down_mbps"] = 30, 60
	task["certificate_path"], task["key_path"] = certPath, keyPath
	return task
}

func TestProxyOptionsHysteria2(t *testing.T) {
	cert, key := makeOptionPEM(t)
	link := filepath.Join(filepath.Dir(cert), "cert symlink.pem")
	if err := os.Symlink(cert, link); err != nil {
		t.Fatal(err)
	}
	m := optionTestManager(t)
	anyTLS := optionTask(testAnyTLS)
	anyTLS["node_id"], anyTLS["id"] = "anytls", "anytls"
	applyOptionTask(t, m, anyTLS)
	task := hysteriaOptionTask(link, key)
	node := applyOptionTask(t, m, task)
	share := optionShare(t, node)
	q := share.Query()
	if share.Scheme != "hysteria2" || share.Host != "[2001:db8::1]:2443" || share.User.Username() != task["password"] || strings.Contains(strings.SplitN(node.ShareURL, "@", 2)[0], "+") || len(q) != 3 || q.Get("sni") != "example.com" || q.Get("obfs") != "salamander" || q.Get("obfs-password") != task["obfs_password"] {
		t.Fatal("wrong Hysteria2 share URL")
	}
	data, err := json.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["certificate_path"] != link || got["key_path"] != key || got["uuid"] != nil || got["private_key"] != nil || got["public_key"] != "" || strings.Contains(string(data), "-----BEGIN") {
		t.Fatal("invalid HY2 result metadata")
	}
	inbounds := optionConfig(t, m, false)
	if len(inbounds) != 2 || inbounds[0]["type"] != "anytls" || inbounds[1]["type"] != "hysteria2" {
		t.Fatal("expected separate TCP and UDP inbounds on the same port")
	}
	in := inbounds[1]
	assertProxySubset(t, in, map[string]any{"up_mbps": float64(30), "down_mbps": float64(60), "obfs": map[string]any{"type": "salamander", "password": task["obfs_password"]}, "tls": map[string]any{"enabled": true, "server_name": "example.com", "certificate_path": link, "key_path": key}})
	tls := in["tls"].(map[string]any)
	if len(tls) != 4 || in["users"].([]any)[0].(map[string]any)["password"] != task["password"] {
		t.Fatal("expected local TLS paths and password")
	}
	task["action"], task["id"], task["obfs_password"] = "node.update", "edit", ""
	edited := applyOptionTask(t, m, task)
	if optionShare(t, edited).Query().Has("obfs") || optionConfig(t, m, false)[1]["obfs"] != nil {
		t.Fatal("clearing obfs should remove it from share and config")
	}
	deleteTask := map[string]any{"id": "delete", "action": "node.delete", "node_id": "edge", "profile": "hysteria2"}
	applyOptionTask(t, m, deleteTask)
	if len(optionConfig(t, m, false)) != 1 {
		t.Fatal("deleting HY2 affected TCP inbound")
	}
}

func TestProxyOptionsRejectInvalidTasks(t *testing.T) {
	cert, key := makeOptionPEM(t)
	_, wrongKey := makeOptionPEM(t)
	badPEM := filepath.Join(t.TempDir(), "bad.pem")
	largePEM := filepath.Join(t.TempDir(), "large.pem")
	if err := os.WriteFile(badPEM, []byte("PRIVATE-DIAGNOSTIC"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(largePEM, make([]byte, 2<<20), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, profile string
		fields        map[string]any
		want          string
	}{
		{"unknown transport", testXray, map[string]any{"transport": "grpc"}, "transport"},
		{"xhttp flow without transport", testXray, map[string]any{"flow": "xtls-rprx-vision"}, "invalid flow"},
		{"raw bad flow", testXray, map[string]any{"transport": "raw", "flow": "vision"}, "flow"},
		{"raw path", testXray, map[string]any{"transport": "raw", "path": "auto"}, "xhttp"},
		{"anytls raw", testAnyTLS, map[string]any{"transport": "raw"}, "protocol parameters"},
		{"anytls hy2 field", testAnyTLS, map[string]any{"up_mbps": 30}, "protocol parameters"},
		{"relative path", "hysteria2", map[string]any{"certificate_path": "cert.pem"}, "certificate_path"},
		{"missing key", "hysteria2", map[string]any{"key_path": ""}, "key_path"},
		{"directory", "hysteria2", map[string]any{"key_path": filepath.Dir(key)}, "key_path"},
		{"oversize", "hysteria2", map[string]any{"certificate_path": largePEM}, "certificate_path"},
		{"bad pem", "hysteria2", map[string]any{"key_path": badPEM}, "TLS"},
		{"wrong key", "hysteria2", map[string]any{"key_path": wrongKey}, "TLS"},
		{"wrong SNI", "hysteria2", map[string]any{"sni": "unmatched.example"}, "sni"},
		{"no password", "hysteria2", map[string]any{"password": ""}, "password"},
		{"negative bandwidth", "hysteria2", map[string]any{"up_mbps": -1}, "up_mbps"},
		{"reality setting", "hysteria2", map[string]any{"dest": "example.com:443"}, "protocol parameters"},
		{"reality credential", "hysteria2", map[string]any{"short_id": "aa"}, "protocol parameters"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := optionTestManager(t)
			m.install = func(context.Context) error { t.Fatal("invalid task reached installer"); return nil }
			m.xrayInstall = m.install
			task := optionTask(tc.profile)
			if tc.profile == "hysteria2" {
				task = hysteriaOptionTask(cert, key)
			}
			for field, value := range tc.fields {
				task[field] = value
			}
			result, err := m.applyEncodedTask(encodeOptionTask(t, task))
			if err != nil || result.Success || !strings.Contains(result.Error, tc.want) || strings.Contains(result.Error, "PRIVATE-DIAGNOSTIC") {
				t.Fatalf("wanted sanitized %s failure, got %+v %v", tc.want, result, err)
			}
		})
	}
	for _, field := range []string{"insecure", "certificate", "key"} {
		task := hysteriaOptionTask(cert, key)
		task[field] = true
		if _, err := optionTestManager(t).applyEncodedTask(encodeOptionTask(t, task)); err == nil {
			t.Errorf("unsupported field %s accepted", field)
		}
	}
}
