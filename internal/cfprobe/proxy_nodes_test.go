package cfprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func testProxyNodeManager(root string, run func(context.Context, string, ...string) ([]byte, error), service func(context.Context, string) error) *proxyNodeManager {
	m := newProxyNodeManager(root, run, service)
	m.install = func(context.Context) error { return nil }
	m.xrayInstall = func(context.Context) error { return nil }
	return m
}

func applyProxyTestTask(m *proxyNodeManager, task ProxyTask) (ProxyTaskResult, error) {
	node, err := m.executeTask(task)
	return ProxyTaskResult{ID: task.ID, Node: node, Success: err == nil}, err
}

func TestProxyNodeManagerCreatesUpdatesAndDeletesVlessReality(t *testing.T) {
	root := t.TempDir()
	m := testProxyNodeManager(root, func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, func(context.Context, string) error { return nil })

	created, err := applyProxyTestTask(m, ProxyTask{ID: "task-1", Action: "node.create", NodeID: "node-1", Name: "edge", Host: "proxy.example.com", Port: 1443, SNI: "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if created.Node == nil || created.Node.ID != "node-1" || created.Node.UUID == "" || created.Node.PublicKey == "" || created.Node.ShortID == "" {
		t.Fatalf("creation result missing share credentials: %+v", created)
	}
	if !strings.HasPrefix(created.Node.ShareURL, "vless://") || !strings.Contains(created.Node.ShareURL, "security=reality") {
		t.Fatalf("unexpected VLESS share URL: %q", created.Node.ShareURL)
	}

	configPath := m.configPath()
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Inbounds []struct {
			Type       string `json:"type"`
			ListenPort int    `json:"listen_port"`
			Users      []struct {
				UUID string `json:"uuid"`
				Flow string `json:"flow"`
			} `json:"users"`
			TLS struct {
				Reality struct {
					Enabled    bool     `json:"enabled"`
					PrivateKey string   `json:"private_key"`
					ShortID    []string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(configBytes, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.Inbounds) != 1 || config.Inbounds[0].Type != "vless" || config.Inbounds[0].ListenPort != 1443 || !config.Inbounds[0].TLS.Reality.Enabled {
		t.Fatalf("unexpected sing-box config: %s", configBytes)
	}
	if config.Inbounds[0].TLS.Reality.PrivateKey == "" || len(config.Inbounds[0].TLS.Reality.ShortID) != 1 {
		t.Fatalf("Reality credentials missing from config: %s", configBytes)
	}
	if config.Inbounds[0].Users[0].UUID != created.Node.UUID || config.Inbounds[0].Users[0].Flow != "xtls-rprx-vision" {
		t.Fatalf("unexpected VLESS user config: %+v", config.Inbounds[0].Users)
	}

	updated, err := applyProxyTestTask(m, ProxyTask{ID: "task-2", Action: "node.update", NodeID: "node-1", Name: "edge-2", Host: "proxy2.example.com", Port: 8443, SNI: "www.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Node == nil || updated.Node.UUID != created.Node.UUID || updated.Node.PublicKey != created.Node.PublicKey || updated.Node.Name != "edge-2" || updated.Node.Port != 8443 {
		t.Fatalf("update did not preserve node credentials: before=%+v after=%+v", created.Node, updated.Node)
	}

	if _, err := applyProxyTestTask(m, ProxyTask{ID: "task-3", Action: "node.delete", NodeID: "node-1"}); err != nil {
		t.Fatal(err)
	}
	nodes, err := m.listNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 0 {
		t.Fatalf("nodes after delete = %d", len(nodes))
	}
}

func TestProxyNodeManagerRejectsUnsafeTasksWithoutChangingConfig(t *testing.T) {
	root := t.TempDir()
	m := testProxyNodeManager(root, func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, func(context.Context, string) error { return nil })
	for _, task := range []ProxyTask{
		{ID: "bad-1", Action: "shell", NodeID: "node-1", Name: "x", Host: "example.com", Port: 1443, SNI: "example.com"},
		{ID: "bad-2", Action: "node.create", NodeID: "node-1", Name: "x", Host: "example.com;id", Port: 1443, SNI: "example.com"},
		{ID: "bad-3", Action: "node.create", NodeID: "node-1", Name: "x", Host: "example.com", Port: 22, SNI: "example.com"},
		{ID: "bad-4", Action: "node.create", NodeID: "node-1", Name: "x", Host: "example.com", Port: 1443, SNI: "bad host"},
	} {
		if _, err := applyProxyTestTask(m, task); err == nil {
			t.Fatalf("unsafe task accepted: %+v", task)
		}
	}
	if _, err := os.Stat(m.configPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid tasks created config, stat err=%v", err)
	}
}

func TestProxyNodeManagerRollsBackWhenSingBoxRejectsUpdatedConfig(t *testing.T) {
	root := t.TempDir()
	failCheck := false
	runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "check" && failCheck {
			return nil, errors.New("invalid config")
		}
		return nil, nil
	}
	m := testProxyNodeManager(root, runner, func(context.Context, string) error { return nil })
	before, err := applyProxyTestTask(m, ProxyTask{ID: "task-1", Action: "node.create", NodeID: "node-1", Name: "edge", Host: "proxy.example.com", Port: 1443, SNI: "www.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	path := m.configPath()
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	failCheck = true
	if _, err := applyProxyTestTask(m, ProxyTask{ID: "task-2", Action: "node.update", NodeID: "node-1", Name: "broken", Host: "proxy2.example.com", Port: 8443, SNI: "www.example.net"}); err == nil {
		t.Fatal("invalid updated config was accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatal("failed update replaced the last known good config")
	}
	nodes, err := m.listNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Name != "edge" || nodes[0].UUID != before.Node.UUID {
		t.Fatalf("node metadata not rolled back: %+v", nodes)
	}
}

func TestProxyNodeManagerRefusesCoreRemovalWhileNodesExist(t *testing.T) {
	root := t.TempDir()
	m := testProxyNodeManager(root, func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, func(context.Context, string) error { return nil })
	if _, err := applyProxyTestTask(m, ProxyTask{ID: "task-1", Action: "node.create", NodeID: "node-1", Name: "edge", Host: "proxy.example.com", Port: 1443, SNI: "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := applyProxyTestTask(m, ProxyTask{ID: "task-2", Action: "core.remove"}); err == nil {
		t.Fatal("removed core while a managed node exists")
	}
}

func TestProxyRestoresPreviousConfigWhenServiceRestartFails(t *testing.T) {
	fail := false
	restores := 0
	m := testProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, func(_ context.Context, action string) error {
		if action != "restart" {
			t.Fatalf("unexpected action %s", action)
		}
		if fail {
			fail = false
			return errors.New("port already in use")
		}
		restores++
		return nil
	})
	task := ProxyTask{Action: "node.create", NodeID: "edge", Name: "edge", Host: "proxy.example.com", Port: 8443, SNI: "www.example.com"}
	if _, err := m.executeTask(task); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(m.configPath())
	if err != nil {
		t.Fatal(err)
	}
	task.Action, task.Port, fail = "node.update", 9443, true
	if _, err := m.executeTask(task); err == nil {
		t.Fatal("service error was ignored")
	}
	restored, err := os.ReadFile(m.configPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(original) != string(restored) || restores != 2 {
		t.Fatal("the original configuration was not restored and restarted")
	}
}

func TestProxyConfigWithRealSingBox(t *testing.T) {
	binary := os.Getenv("CFM_TEST_SING_BOX")
	if binary == "" {
		t.Skip("CFM_TEST_SING_BOX is unset")
	}
	m := testProxyNodeManager(t.TempDir(), func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		out, err := exec.CommandContext(ctx, binary, args...).CombinedOutput()
		if err != nil {
			t.Logf("sing-box: %s", out)
		}
		return out, err
	}, func(context.Context, string) error { return nil })
	if _, err := m.executeTask(ProxyTask{ID: "real-core", Action: "node.create", NodeID: "edge", Name: "edge", Host: "proxy.example.com", Port: 8443, SNI: "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.executeTask(ProxyTask{ID: "real-core-delete", Action: "node.delete", NodeID: "edge"}); err != nil {
		t.Fatal(err)
	}
}

func TestProxyResultReplayAndAckOnlyResponse(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), nil, nil)
	installs := 0
	m.install = func(context.Context) error { installs++; return nil }
	a := &Agent{proxyManager: m}
	data, err := json.Marshal(ProxyTask{ID: "task-1", Action: "core.install"})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(data)
	for range 2 {
		if _, err := m.applyEncodedTask(encoded); err != nil {
			t.Fatal(err)
		}
	}
	if installs != 1 {
		t.Fatalf("installed %d times", installs)
	}
	headers := http.Header{}
	headers.Set(proxyAckHeader, "task-1")
	a.handleProxyResponse(headers)
	a.proxyMu.Lock()
	a.proxyMu.Unlock()
	if result := m.pendingResult(); result != nil {
		t.Fatalf("unsettled result after ack: %+v", result)
	}
	if _, err := m.applyEncodedTask(encoded); err != nil {
		t.Fatal(err)
	}
	if installs != 1 {
		t.Fatalf("replayed acknowledged task, installed %d times", installs)
	}
}
