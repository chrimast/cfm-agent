package cfprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	testAnyTLS = "anytls-reality"
	testXray   = "xray-vless-xhttp-reality"
)

func wireTask(t *testing.T, action, id string, port int, key, value string) ProxyTask {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"id": id, "action": action, "node_id": id, "name": "edge +", "host": "2001:db8::1", "port": port, "sni": "example.com", key: value})
	if err != nil {
		t.Fatal(err)
	}
	var task ProxyTask
	if err := json.Unmarshal(raw, &task); err != nil {
		t.Fatal(err)
	}
	return task
}

func runWireTask(t *testing.T, m *proxyNodeManager, task ProxyTask) map[string]any {
	t.Helper()
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Success {
		t.Fatal(result.Error)
	}
	if err := m.acknowledge(task.ID); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(result.Node)
	if err != nil {
		t.Fatal(err)
	}
	var node map[string]any
	if err := json.Unmarshal(data, &node); err != nil {
		t.Fatal(err)
	}
	return node
}

func TestProxyV2AnyTLSResultAndShare(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, func(context.Context, string) error { return nil })
	node := runWireTask(t, m, wireTask(t, "node.create", "any", 2443, "profile", testAnyTLS))
	if node["profile"] != testAnyTLS || len(node) != 10 {
		t.Fatalf("unexpected result fields: %v", node)
	}
	password, _ := node["password"].(string)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(password)
	if err != nil || len(decoded) != 32 || len(password) != 43 {
		t.Fatal("invalid AnyTLS password")
	}
	expected := "anytls://" + password + "@[2001:db8::1]:2443?" + url.Values{"fp": {"chrome"}, "pbk": {node["public_key"].(string)}, "security": {"reality"}, "sid": {node["short_id"].(string)}, "sni": {"example.com"}}.Encode() + "#edge+%2B"
	if node["share_url"] != expected {
		t.Fatal("incorrect AnyTLS share URL")
	}
	data, err := os.ReadFile(m.configPath())
	if err != nil || !strings.Contains(string(data), `"type": "anytls"`) || !strings.Contains(string(data), password) {
		t.Fatal("AnyTLS config missing password or inbound")
	}
}

func TestProxyV2RejectsUnknownProfileAndCore(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), nil, nil)
	m.install = func(context.Context) error {
		t.Error("invalid task reached installer")
		return errors.New("invalid install")
	}
	for _, task := range []ProxyTask{wireTask(t, "node.create", "bad", 2443, "profile", "unsupported"), wireTask(t, "core.install", "bad", 2443, "core", "unsupported")} {
		if _, err := m.executeTask(task); err == nil {
			t.Fatal("invalid task accepted")
		}
	}
}

func TestProxyV2CapabilitiesOnlyOnAuthorizedHTTPSReports(t *testing.T) {
	a := &Agent{proxyManager: testProxyNodeManager(t.TempDir(), nil, nil), proxyToken: "test-token"}
	for _, scheme := range []string{"http", "https"} {
		req, err := http.NewRequest(http.MethodPost, scheme+"://example.com/report", nil)
		if err != nil {
			t.Fatal(err)
		}
		want := ""
		if scheme == "https" {
			want = "profiles-v2, node-params-v1, reality-scan-v2, node-options-v1, xhttp-vision-v1, core-ops-v1"
			if proxyReleaseSupported() {
				want += ", core-release-v1"
			}
		}
		if a.addProxyHeaders(req) != (scheme == "https") || req.Header.Get("X-CFSM-Proxy-Capabilities") != want {
			t.Fatalf("wrong capabilities for %s", scheme)
		}
	}
}

func TestProxyV2NativeConfigs(t *testing.T) {
	sing := os.Getenv("CFM_TEST_SING_BOX")
	xray := os.Getenv("CFM_TEST_XRAY")
	if sing == "" || xray == "" {
		t.Skip("set CFM_TEST_SING_BOX and CFM_TEST_XRAY")
	}
	var checked []string
	var serviceActions []string
	failXrayRestart := false
	m := testProxyNodeManager(t.TempDir(), func(ctx context.Context, bin string, args ...string) ([]byte, error) {
		exe := sing
		if filepath.Base(bin) == "xray" {
			exe = xray
		}
		checked = append(checked, filepath.Base(bin)+":"+args[0])
		out, err := exec.CommandContext(ctx, exe, args...).CombinedOutput()
		if err != nil {
			t.Logf("%s %s: %s", filepath.Base(bin), args[0], out)
		}
		return out, err
	}, func(_ context.Context, action string) error {
		serviceActions = append(serviceActions, "sing-box:"+action)
		return nil
	})
	m.xrayService = func(_ context.Context, action string) error {
		serviceActions = append(serviceActions, "xray:"+action)
		if failXrayRestart && action == "restart" {
			failXrayRestart = false
			return errors.New("failed to restart")
		}
		return nil
	}
	legacy := runWireTask(t, m, wireTask(t, "node.create", "legacy", 2443, "unused", ""))
	if len(legacy) != 9 || legacy["uuid"] == nil {
		t.Fatalf("legacy wire format changed: %v", legacy)
	}
	runWireTask(t, m, wireTask(t, "node.create", "any", 2444, "profile", testAnyTLS))
	node := runWireTask(t, m, wireTask(t, "node.create", "xr", 2445, "profile", testXray))
	if node["profile"] != testXray || len(node) != 11 || node["uuid"] == nil {
		t.Fatalf("Xray wire format: %v", node)
	}
	encryption, _ := node["encryption"].(string)
	if !strings.HasPrefix(encryption, "mlkem768x25519plus.native.0rtt.") || len(encryption) > 200 {
		t.Fatal("wrong Xray encryption")
	}
	expected := "vless://" + node["uuid"].(string) + "@[2001:db8::1]:2445?" + url.Values{"encryption": {encryption}, "extra": {"{\"xPaddingBytes\":\"100-1000\"}"}, "fp": {"chrome"}, "mode": {"stream-one"}, "path": {"/"}, "pbk": {node["public_key"].(string)}, "security": {"reality"}, "sid": {node["short_id"].(string)}, "sni": {"example.com"}, "type": {"xhttp"}}.Encode() + "#edge+%2B"
	if node["share_url"] != expected {
		t.Fatal("wrong Xray share URL")
	}
	if want := []string{"sing-box:check", "sing-box:check", "xray:vlessenc", "xray:run"}; !reflect.DeepEqual(checked, want) {
		t.Fatalf("checks = %v; want %v", checked, want)
	}
	xrayPath := filepath.Join(m.root, "xray", "config.json")
	before, err := os.ReadFile(xrayPath)
	if err != nil || !strings.Contains(string(before), `"xPaddingBytes": "100-1000"`) || !strings.Contains(string(before), `"decryption": "mlkem768x25519plus.native.600s.`) || strings.Contains(string(before), `"flow"`) {
		t.Fatalf("unexpected Xray config (read error: %v)", err)
	}
	for _, task := range []ProxyTask{
		wireTask(t, "node.update", "xr", 2445, "profile", testAnyTLS),
		wireTask(t, "node.update", "xr", 2444, "profile", testXray),
		wireTask(t, "core.remove", "blocked", 0, "core", "xray"),
	} {
		if _, err := m.executeTask(task); err == nil {
			t.Fatalf("accepted unsafe task: %+v", task)
		}
	}
	update := wireTask(t, "node.update", "xr", 2446, "profile", testXray)
	update.ID = "xr-update"
	failXrayRestart = true
	if _, err := m.executeTask(update); err == nil {
		t.Fatal("Xray restart failure was ignored")
	}
	after, err := os.ReadFile(xrayPath)
	if err != nil || string(after) != string(before) {
		t.Fatal("Xray config was not rolled back", err)
	}
	nodes, err := m.listNodes()
	if err != nil || len(nodes) != 3 || nodes[2].Port != 2445 {
		t.Fatal("Xray node metadata was not rolled back", err)
	}
	updated := runWireTask(t, m, update)
	for _, field := range []string{"uuid", "encryption", "public_key", "short_id"} {
		if node[field] != updated[field] {
			t.Fatalf("update changed %s", field)
		}
	}
	remove := wireTask(t, "node.delete", "xr", 0, "profile", testXray)
	remove.ID = "xr-delete"
	runWireTask(t, m, remove)
	runWireTask(t, m, wireTask(t, "core.remove", "remove-xray", 0, "core", "xray"))
	if _, err := os.Stat(xrayPath); !os.IsNotExist(err) {
		t.Fatalf("Xray config still present: %v", err)
	}
	if _, err := os.Stat(m.configPath()); err != nil {
		t.Fatal("Xray uninstall affected sing-box", err)
	}
	wantActions := []string{"sing-box:restart", "sing-box:restart", "xray:restart", "xray:restart", "xray:restart", "xray:restart", "xray:restart", "xray:remove"}
	if !reflect.DeepEqual(serviceActions, wantActions) {
		t.Fatalf("service actions = %v, want %v", serviceActions, wantActions)
	}
}

func TestProxyV2RejectsBadXrayGeneratorWithoutLeakingOutput(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) { return []byte("SECRET-OUTPUT"), nil }, func(context.Context, string) error { return nil })
	_, err := m.executeTask(wireTask(t, "node.create", "xr", 2443, "profile", testXray))
	if err == nil || strings.Contains(err.Error(), "SECRET-OUTPUT") {
		t.Fatal("invalid generator output accepted or exposed")
	}
}
