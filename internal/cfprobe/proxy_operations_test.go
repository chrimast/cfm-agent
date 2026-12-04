package cfprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRemoveManagedProxyServices(t *testing.T) {
	unitDir := t.TempDir()
	root := "/etc/config/cf-probe"
	file := filepath.Join(unitDir, "cf-probe-proxy-xray.service")
	if err := os.WriteFile(file, []byte(proxyManagedUnit("xray", filepath.Join(root, "proxy", "xray"))), 0600); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(unitDir, "cf-probe-proxy.service")
	if err := os.WriteFile(foreign, []byte("custom unit"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	run := func(_ context.Context, command string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{command}, args...))
		return nil, nil
	}
	if err := removeManagedProxyServices(context.Background(), root, unitDir, run); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"systemctl", "disable", "--now", filepath.Base(file)}, {"systemctl", "daemon-reload"}}
	if !reflect.DeepEqual(calls, want) || fileExists(file) || !fileExists(foreign) {
		t.Fatalf("unexpected cleanup: %v", calls)
	}
}

func TestProxyOperationsUseDedicatedServiceAndReplayReceipt(t *testing.T) {
	for _, core := range []string{"sing-box", "xray"} {
		t.Run(core, func(t *testing.T) {
			m := newProxyNodeManager(t.TempDir(), nil, nil)
			var calls []string
			m.operate = func(_ context.Context, action, bin string) (*ProxyCoreStatus, error) {
				if filepath.Base(bin) != core {
					t.Fatalf("wrong binary: %s", bin)
				}
				calls = append(calls, action)
				return &ProxyCoreStatus{Core: core, Installed: true, Version: "1.2.3", State: "active", Result: "success"}, nil
			}
			for _, action := range []string{"status", "start", "stop", "restart"} {
				task := ProxyTask{ID: action, Action: "core." + action, Core: core}
				result, err := applyProxyOperationFixture(m, task)
				if err != nil || !result.Success || result.CoreStatus == nil || result.CoreStatus.Version != "1.2.3" {
					t.Fatalf("%+v %v", result, err)
				}
				if err := m.acknowledge(task.ID); err != nil {
					t.Fatal(err)
				}
				replay, err := applyProxyOperationFixture(m, task)
				if err != nil || !reflect.DeepEqual(result, replay) {
					t.Fatalf("replayed %+v %v", replay, err)
				}
			}
			for i, task := range []ProxyTask{{Action: "core.status", Core: "ssh.service"}, {Action: "core.start", Core: core, Host: "example.test"}, {Action: "core.stop", Core: core, Profile: "anytls-reality"}} {
				task.ID = []string{"bad-core", "bad-field", "bad-profile"}[i]
				result, err := applyProxyOperationFixture(m, task)
				if err != nil || result.Success {
					t.Fatalf("invalid operation accepted: %+v %v", result, err)
				}
				if err := m.acknowledge(task.ID); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(calls, []string{"status", "start", "stop", "restart"}) {
				t.Fatalf("unexpected calls: %v", calls)
			}
		})
	}
}

func applyProxyOperationFixture(m *proxyNodeManager, task ProxyTask) (*ProxyTaskResult, error) {
	data, err := json.Marshal(task)
	if err != nil {
		return nil, err
	}
	return m.applyEncodedTask(base64.RawURLEncoding.EncodeToString(data))
}

func TestProxyOperationsStatusIsBoundedAndRejectsUnmanagedUnits(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	unit := filepath.Join(dir, "cf-probe-proxy-xray.service")
	if err := os.WriteFile(bin, []byte("binary fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte(proxyManagedUnit("xray", dir)), 0644); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	properties := "FragmentPath=" + unit + "\nDropInPaths=\nNeedDaemonReload=no\nActiveState=failed\nResult=exit-code\n"
	run := func(_ context.Context, cmd string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{cmd}, args...))
		switch cmd {
		case bin:
			return []byte("Xray 1.2.3 (label with secret)\nsecret second line"), nil
		case "systemctl":
			if args[0] == "show" {
				return []byte(properties), nil
			}
			return nil, nil
		default:
			return nil, errors.New("unexpected command")
		}
	}
	status, err := inspectProxyCore(context.Background(), "status", bin, unit, run)
	if err != nil || !reflect.DeepEqual(status, &ProxyCoreStatus{Core: "xray", Installed: true, Version: "1.2.3", State: "failed", Result: "exit-code"}) {
		t.Fatalf("unexpected status: %+v %v", status, err)
	}
	properties = strings.ReplaceAll(properties, "failed", "active")
	if _, err := inspectProxyCore(context.Background(), "restart", bin, unit, run); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(calls[3], []string{"systemctl", "restart", filepath.Base(unit)}) {
		t.Fatalf("wrong command: %v", calls)
	}
	for _, action := range []string{"start", "stop"} {
		state := "active"
		if action == "stop" {
			state = "inactive"
		}
		properties = "FragmentPath=" + unit + "\nDropInPaths=\nNeedDaemonReload=no\nActiveState=" + state + "\nResult=success\n"
		before := len(calls)
		got, err := inspectProxyCore(context.Background(), action, bin, unit, run)
		if err != nil || got.State != state || !reflect.DeepEqual(calls[before+1], []string{"systemctl", action, filepath.Base(unit)}) {
			t.Fatalf("%s: %+v %v", action, got, err)
		}
	}
	properties = "FragmentPath=" + unit + "\nDropInPaths=\nNeedDaemonReload=no\nActiveState=secret-state\nResult=secret-result\n"
	status, err = inspectProxyCore(context.Background(), "status", bin, unit, run)
	if err != nil || status.State != "unknown" || status.Result != "unknown" {
		t.Fatalf("unexpected sanitizer output: %+v %v", status, err)
	}
	for _, props := range []string{
		"FragmentPath=/etc/systemd/system/other.service\nDropInPaths=\n",
		"FragmentPath=" + unit + "\nDropInPaths=/override.conf\n",
		"FragmentPath=" + unit + "\nDropInPaths=\nNeedDaemonReload=yes\nActiveState=inactive\n",
	} {
		properties = props
		before := len(calls)
		if _, err := inspectProxyCore(context.Background(), "stop", bin, unit, run); err == nil || len(calls) != before+1 {
			t.Fatalf("unmanaged unit was not rejected: %v", calls[before:])
		}
	}
	if err := os.Remove(unit); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(bin); err != nil {
		t.Fatal(err)
	}
	status, err = inspectProxyCore(context.Background(), "status", bin, unit, run)
	if err != nil || status.Installed || status.State != "unconfigured" || status.Version != "" {
		t.Fatalf("missing status: %+v %v", status, err)
	}
}

func TestProxyOperationsCapabilityAdvertisedOnlyOnHTTPS(t *testing.T) {
	a := &Agent{proxyManager: newProxyNodeManager(t.TempDir(), nil, nil), proxyToken: "fixture"}
	for _, scheme := range []string{"http", "https"} {
		req, err := http.NewRequest("POST", scheme+"://panel.example.test/update", nil)
		if err != nil {
			t.Fatal(err)
		}
		enabled := a.addProxyHeaders(req)
		found := strings.Contains(req.Header.Get("X-CFSM-Proxy-Capabilities"), "core-ops-v1")
		if found != (scheme == "https") || found != enabled {
			t.Fatalf("wrong capability for %s", scheme)
		}
	}
}
