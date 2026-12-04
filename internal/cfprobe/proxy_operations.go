package cfprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

type ProxyCoreStatus struct {
	Core            string `json:"core"`
	Installed       bool   `json:"installed"`
	Version         string `json:"version,omitempty"`
	State           string `json:"state"`
	Result          string `json:"result"`
	ReleaseVersion  string `json:"release_version,omitempty"`
	PreviousVersion string `json:"previous_version,omitempty"`
}

func proxyCoreOperation(action string) string {
	switch action {
	case "core.status", "core.start", "core.stop", "core.restart":
		return strings.TrimPrefix(action, "core.")
	default:
		return ""
	}
}

func (m *proxyNodeManager) executeCoreOperation(data []byte, task ProxyTask, action string) (*ProxyCoreStatus, error) {
	if !validProxyCoreOperation(data, task) {
		return nil, errors.New("invalid core operation")
	}
	_, bin, _ := m.coreFiles(task.Core == "xray")
	if action != "status" && m.releasePending(task.Core == "xray") {
		return nil, errors.New("managed core release recovery is pending")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	return m.operate(ctx, action, bin)
}

func validProxyCoreOperation(data []byte, task ProxyTask) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(data, &fields) == nil && len(fields) == 3 &&
		fields["id"] != nil && fields["action"] != nil && fields["core"] != nil &&
		(task.Core == "sing-box" || task.Core == "xray")
}

func proxyManagedUnit(core, dir string) string {
	return "[Unit]\nDescription=CF-Monitor managed " + core + " proxy\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=exec\nExecStart=" + filepath.Join(dir, core) + " run -c " + filepath.Join(dir, "config.json") + "\nRestart=on-failure\nRestartSec=3\nNoNewPrivileges=true\nCapabilityBoundingSet=\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\nLimitNOFILE=1048576\n[Install]\nWantedBy=multi-user.target\n"
}

func removeManagedProxyServices(ctx context.Context, root, unitDir string, run func(context.Context, string, ...string) ([]byte, error)) error {
	for _, core := range []string{"sing-box", "xray"} {
		dir := filepath.Join(root, "proxy", core)
		_, name, err := proxyServiceNames(dir)
		if err != nil {
			return err
		}
		unitPath := filepath.Join(unitDir, name)
		managed, _ := readProxyManagedUnit(unitPath, proxyManagedUnit(core, dir))
		if !managed {
			continue
		}
		if _, err := run(ctx, "systemctl", "disable", "--now", name); err != nil {
			return fmt.Errorf("停止并禁用 %s 失败: %w", name, err)
		}
		if err := os.Remove(unitPath); err != nil {
			return fmt.Errorf("删除 %s 失败: %w", name, err)
		}
		if _, err := run(ctx, "systemctl", "daemon-reload"); err != nil {
			return fmt.Errorf("重新加载 systemd 失败: %w", err)
		}
	}
	return nil
}

func systemProxyOperation(ctx context.Context, action, bin string) (*ProxyCoreStatus, error) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, errors.New("proxy service operations require Linux systemd and root")
	}
	_, unit, err := proxyServiceNames(filepath.Dir(bin))
	if err != nil {
		return nil, err
	}
	unitPath := filepath.Join("/etc/systemd/system", unit)
	status, err := inspectProxyCore(ctx, action, bin, unitPath, runProxyOperationCommand)
	if err == nil && status.Version != "" && status.State != "unconfigured" && proxyReleaseSupported() && proxyReleaseTrusted(bin, unitPath) {
		op := proxyReleaseOperation{bin: bin, unit: unitPath}
		if record, err := op.read(); err == nil && !record.Pending {
			status.ReleaseVersion = op.pin()
			status.PreviousVersion = op.previous(proxyReleaseBinary{status.Version, proxyReleaseDigest(bin)}, record).Version
		}
	}
	return status, err
}

// Keep the first 4 KiB of stdout; systemd and core stderr may contain secrets.
func runProxyOperationCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	var output strings.Builder
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = time.Second
	cmd.Stdout = proxyOutputWriter{&output}
	err := cmd.Run()
	return []byte(output.String()), err
}

type proxyOutputWriter struct{ *strings.Builder }

func (w proxyOutputWriter) Write(p []byte) (int, error) {
	_, _ = w.Builder.Write(p[:min(len(p), 4096-w.Len())])
	return len(p), nil
}

var proxyCoreVersion = regexp.MustCompile(`^(?:sing-box version|Xray) ([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})(?:\s|$)`)

func inspectProxyCore(ctx context.Context, action, bin, unitPath string, run func(context.Context, string, ...string) ([]byte, error)) (*ProxyCoreStatus, error) {
	core := filepath.Base(bin)
	status := &ProxyCoreStatus{Core: core, State: "unconfigured", Result: "unknown"}
	if info, err := os.Lstat(bin); err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0700 {
		status.Installed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("invalid managed core binary")
	}

	unitName := filepath.Base(unitPath)
	managed, err := readProxyManagedUnit(unitPath, proxyManagedUnit(core, filepath.Dir(bin)))
	if err != nil {
		return nil, err
	}
	if managed {
		properties, err := proxyCoreProperties(ctx, unitPath, run)
		if err != nil {
			return nil, err
		}
		if action != "status" {
			if (action != "start" && action != "stop" && action != "restart") || (action != "stop" && !status.Installed) {
				return nil, errors.New("core operation unavailable")
			}
			if _, err := run(ctx, "systemctl", action, unitName); err != nil {
				return nil, errors.New("managed service operation failed")
			}
			properties, err = proxyCoreProperties(ctx, unitPath, run)
			if err != nil {
				return nil, err
			}
			if (action == "stop" && properties["ActiveState"] != "inactive") || (action != "stop" && properties["ActiveState"] != "active") {
				return nil, errors.New("managed service did not reach requested state")
			}
		}
		populateProxyCoreState(status, properties)
	} else if action != "status" {
		return nil, errors.New("managed service is not configured")
	}
	if status.Installed {
		versionCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if out, err := run(versionCtx, bin, "version"); err == nil {
			line, _, _ := strings.Cut(string(out), "\n")
			if match := proxyCoreVersion.FindStringSubmatch(line); match != nil {
				status.Version = match[1]
			}
		}
	}
	return status, nil
}

func readProxyManagedUnit(path, expected string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != int64(len(expected)) {
		return false, errors.New("unit is not managed by CF-Monitor")
	}
	file, err := os.Open(path)
	if err != nil {
		return false, errors.New("managed unit could not be read")
	}
	defer file.Close()
	if data, err := io.ReadAll(io.LimitReader(file, int64(len(expected)+1))); err != nil || string(data) != expected {
		return false, errors.New("unit is not managed by CF-Monitor")
	}
	return true, nil
}

func proxyCoreProperties(ctx context.Context, unitPath string, run func(context.Context, string, ...string) ([]byte, error)) (map[string]string, error) {
	out, err := run(ctx, "systemctl", "show", "--all", "--property=FragmentPath,DropInPaths,NeedDaemonReload,ActiveState,Result,SubState,MainPID,NRestarts", filepath.Base(unitPath))
	if err != nil {
		return nil, errors.New("managed service state unavailable")
	}
	props := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			props[key] = value
		}
	}
	dropIns, found := props["DropInPaths"]
	if props["FragmentPath"] != unitPath || !found || dropIns != "" || props["NeedDaemonReload"] != "no" {
		return nil, errors.New("systemd unit is not managed by CF-Monitor")
	}
	return props, nil
}

func populateProxyCoreState(status *ProxyCoreStatus, props map[string]string) {
	status.State = allowProxyDiagnostic(props["ActiveState"], "active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance")
	status.Result = allowProxyDiagnostic(props["Result"], "success", "exit-code", "signal", "core-dump", "timeout", "watchdog", "start-limit-hit", "resources", "oom-kill", "protocol")
}

func allowProxyDiagnostic(value string, allowed ...string) string {
	if slices.Contains(allowed, value) {
		return value
	}
	return "unknown"
}
