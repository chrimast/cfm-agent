package cfprobe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProxyReleaseTransition(t *testing.T) {
	for _, tc := range []struct {
		name, current, state                        string
		invalid, unmanaged, badRestart, badRecovery bool
		want                                        string
		downloads, restarts                         int
	}{
		{name: "upgrade then one-shot rollback", current: "1.13.0", state: "active", want: "upgraded", downloads: 1, restarts: 1},
		{name: "same pin", current: "1.14.6", state: "inactive", want: "already-pinned"},
		{name: "newer core", current: "1.15.0", state: "active", want: "downgrade-refused"},
		{name: "bad config", current: "1.13.0", state: "active", invalid: true, want: "config-invalid", downloads: 1},
		{name: "unmanaged unit", current: "1.13.0", state: "active", unmanaged: true, want: "unmanaged"},
		{name: "restart fails", current: "1.13.0", state: "active", badRestart: true, want: "restart-recovered", downloads: 1, restarts: 2},
		{name: "recovery fails", current: "1.13.0", state: "active", badRestart: true, badRecovery: true, want: "recovery-required", downloads: 1, restarts: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, config, unit := filepath.Join(dir, "sing-box"), filepath.Join(dir, "config.json"), filepath.Join(dir, "proxy.service")
			write := func(path, data string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(path, []byte(data), mode); err != nil {
					t.Fatal(err)
				}
			}
			read := func(path string) string {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return string(data)
			}
			write(bin, tc.current, 0700)
			write(config, "original config", 0600)
			unitText := proxyManagedUnit("sing-box", dir)
			if tc.unmanaged {
				unitText += "# override\n"
			}
			write(unit, unitText, 0644)
			downloads, restarts, checks := 0, 0, 0
			state := tc.state
			run := func(_ context.Context, cmd string, args ...string) ([]byte, error) {
				if cmd != "systemctl" {
					if args[0] == "version" {
						return []byte("sing-box version " + read(cmd) + "\n"), nil
					}
					checks++
					if args[0] != "check" || args[1] != "-c" || args[2] != config || read(bin) != tc.current && checks == 1 {
						t.Fatalf("bad validation: %v", args)
					}
					if tc.invalid {
						return nil, errors.New("secret config error")
					}
					return nil, nil
				}
				switch args[0] {
				case "show":
					sub, pid := "dead", 0
					if state == "active" {
						sub, pid = "running", 100+restarts
					}
					return []byte(fmt.Sprintf("FragmentPath=%s\nDropInPaths=\nNeedDaemonReload=no\nActiveState=%s\nResult=success\nSubState=%s\nMainPID=%d\nNRestarts=0\n", unit, state, sub, pid)), nil
				case "restart":
					restarts++
					if (tc.badRestart && restarts == 1) || (tc.badRecovery && restarts == 2) {
						state = "failed"
						return nil, errors.New("secret service error")
					}
					state = "active"
					return nil, nil
				default:
					t.Fatalf("unexpected systemctl %v", args)
					return nil, nil
				}
			}
			change := proxyReleaseOperation{bin: bin, unit: unit, run: run, settle: time.Nanosecond,
				fetch: func(_ context.Context, dest string) error { downloads++; write(dest, "1.14.6", 0700); return nil },
			}
			status, code := change.apply(context.Background(), "task-up", "upgrade")
			if code != tc.want || downloads != tc.downloads || restarts != tc.restarts || read(config) != "original config" {
				t.Fatalf("%+v %s downloads=%d restarts=%d", status, code, downloads, restarts)
			}
			if code == "recovery-required" {
				if read(bin) != tc.current {
					t.Fatal("failed recovery lost old binary")
				}
				_, code = change.apply(context.Background(), "task-up", "upgrade")
				if code != "restart-recovered" || downloads != 1 || restarts != 3 {
					t.Fatalf("recovery replay %s", code)
				}
			}
			if tc.want != "upgraded" {
				if read(bin) != tc.current {
					t.Fatal("changed live binary")
				}
				return
			}
			if status.Version != "1.14.6" || status.PreviousVersion != tc.current || read(bin) != "1.14.6" || checks != 1 {
				t.Fatalf("bad upgrade: %+v", status)
			}
			if _, code := change.apply(context.Background(), "task-up", "upgrade"); code != "upgraded" || downloads != 1 || restarts != 1 {
				t.Fatalf("upgrade replay: %s", code)
			}
			record, err := change.read()
			if err != nil {
				t.Fatal(err)
			}
			backup := change.blob(record.From)
			write(backup, "tampered binary", 0700)
			if _, code := change.apply(context.Background(), "tampered", "rollback"); code != "rollback-unavailable" || restarts != 1 || checks != 1 {
				t.Fatalf("tampered backup accepted: %s", code)
			}
			write(backup, tc.current, 0700)
			status, code = change.apply(context.Background(), "task-back", "rollback")
			if code != "rolled-back" || status.Version != tc.current || status.PreviousVersion != "" || read(bin) != tc.current || downloads != 1 || checks != 2 {
				t.Fatalf("bad rollback: %+v %s", status, code)
			}
			if _, code := change.apply(context.Background(), "task-back", "rollback"); code != "rolled-back" || restarts != 2 {
				t.Fatalf("rollback replay: %s", code)
			}
			if _, code := change.apply(context.Background(), "different-task", "rollback"); code != "rollback-unavailable" || restarts != 2 {
				t.Fatalf("rollback twice: %s", code)
			}
		})
	}
}
