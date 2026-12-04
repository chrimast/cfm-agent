package cfprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type proxyReleaseOperation struct {
	bin, unit string
	run       func(context.Context, string, ...string) ([]byte, error)
	fetch     func(context.Context, string) error
	running   func(string, string) bool
	settle    time.Duration
}

type proxyReleaseBinary struct {
	Version string
	Digest  string
}

type proxyReleaseRecord struct {
	ID, Action, Outcome string
	From, To            proxyReleaseBinary
	// Pending records both sides before changing the live filename.
	Pending bool
}

var releaseVersionPattern = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
var releaseDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (b proxyReleaseBinary) valid() bool {
	return releaseVersionPattern.MatchString(b.Version) && releaseDigestPattern.MatchString(b.Digest)
}

func compareProxyVersions(a, b string) int {
	aa, bb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range aa {
		x, _ := strconv.Atoi(aa[i])
		y, _ := strconv.Atoi(bb[i])
		if x != y {
			return x - y
		}
	}
	return 0
}

func (op proxyReleaseOperation) pin() string {
	if filepath.Base(op.bin) == "xray" {
		return proxyXrayVersion
	}
	return proxySingBoxVersion
}
func (op proxyReleaseOperation) dir() string { return filepath.Join(filepath.Dir(op.bin), ".release") }
func (op proxyReleaseOperation) blob(b proxyReleaseBinary) string {
	return filepath.Join(op.dir(), b.Digest)
}
func (op proxyReleaseOperation) recordPath() string { return filepath.Join(op.dir(), "state.json") }

func releaseFile(path string, mode os.FileMode, maxSize int64) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != mode || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || info.Size() < 1 || info.Size() > maxSize {
		return nil, errors.New("invalid managed file")
	}
	return info, nil
}

func proxyReleaseDigest(path string) string {
	if _, err := releaseFile(path, 0700, 100<<20); err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, (100<<20)+1)); err != nil || n < 1 || n > 100<<20 {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (op proxyReleaseOperation) read() (proxyReleaseRecord, error) {
	var r proxyReleaseRecord
	info, err := os.Lstat(op.dir())
	if os.IsNotExist(err) {
		return r, nil
	}
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return r, errors.New("invalid release directory")
	}
	if _, err = releaseFile(op.recordPath(), 0600, 2048); os.IsNotExist(err) {
		return r, nil
	} else if err != nil {
		return r, err
	}
	data, err := os.ReadFile(op.recordPath())
	if err != nil {
		return r, err
	}
	if json.Unmarshal(data, &r) != nil || !safeProxyToken(r.ID) || !r.From.valid() || !r.To.valid() || r.From.Digest == r.To.Digest ||
		(r.Action != "upgrade" && r.Action != "rollback") ||
		(r.Pending && r.Outcome != "") || (!r.Pending && r.Outcome != "restart-recovered" &&
		!(r.Action == "upgrade" && r.Outcome == "upgraded") && !(r.Action == "rollback" && r.Outcome == "rolled-back")) {
		return r, errors.New("invalid release record")
	}
	return r, nil
}

func syncProxyReleasePath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (op proxyReleaseOperation) save(r proxyReleaseRecord) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(op.dir(), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), op.recordPath()); err != nil {
		return err
	}
	return syncProxyReleasePath(op.dir())
}

func (op proxyReleaseOperation) properties(ctx context.Context) (map[string]string, error) {
	if ok, err := readProxyManagedUnit(op.unit, proxyManagedUnit(filepath.Base(op.bin), filepath.Dir(op.bin))); err != nil || !ok {
		return nil, errors.New("unit is not managed")
	}
	return proxyCoreProperties(ctx, op.unit, op.run)
}

func (op proxyReleaseOperation) version(ctx context.Context, path string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := op.run(ctx, path, "version")
	line, _, _ := strings.Cut(string(out), "\n")
	prefix := "sing-box version "
	if filepath.Base(op.bin) == "xray" {
		prefix = "Xray "
	}
	if err != nil || !strings.HasPrefix(line, prefix) {
		return ""
	}
	if m := proxyCoreVersion.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}

func (op proxyReleaseOperation) status(props map[string]string, current proxyReleaseBinary, r proxyReleaseRecord) *ProxyCoreStatus {
	status := &ProxyCoreStatus{Core: filepath.Base(op.bin), Installed: true, Version: current.Version, ReleaseVersion: op.pin()}
	populateProxyCoreState(status, props)
	status.PreviousVersion = op.previous(current, r).Version
	return status
}

func (op proxyReleaseOperation) previous(current proxyReleaseBinary, r proxyReleaseRecord) proxyReleaseBinary {
	var previous proxyReleaseBinary
	if r.Outcome == "upgraded" && current == r.To {
		previous = r.From
	}
	if r.Outcome == "restart-recovered" && r.Action == "rollback" && current == r.From {
		previous = r.To
	}
	if previous.valid() && proxyReleaseDigest(op.blob(previous)) == previous.Digest {
		return previous
	}
	return proxyReleaseBinary{}
}

func (op proxyReleaseOperation) validate(ctx context.Context, target string) bool {
	config := filepath.Join(filepath.Dir(op.bin), "config.json")
	if _, err := releaseFile(config, 0600, 16<<20); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	args := []string{"check", "-c", config}
	if filepath.Base(op.bin) == "xray" {
		args = []string{"run", "-test", "-c", config}
	}
	_, err := op.run(ctx, target, args...)
	return err == nil
}

func (op proxyReleaseOperation) live(props map[string]string) bool {
	pid, err := strconv.Atoi(props["MainPID"])
	return err == nil && pid > 0 && props["ActiveState"] == "active" && props["SubState"] == "running" && props["Result"] == "success" &&
		(op.running == nil || op.running(props["MainPID"], op.bin))
}

func (op proxyReleaseOperation) restart(ctx context.Context) (map[string]string, bool) {
	if _, err := op.properties(ctx); err != nil {
		return nil, false
	}
	if _, err := op.run(ctx, "systemctl", "restart", filepath.Base(op.unit)); err != nil {
		return nil, false
	}
	before, err := op.properties(ctx)
	if err != nil || !op.live(before) {
		return nil, false
	}
	timer := time.NewTimer(op.settle)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
	}
	after, err := op.properties(ctx)
	return after, err == nil && op.live(after) && after["MainPID"] == before["MainPID"] && after["NRestarts"] == before["NRestarts"]
}

func (op proxyReleaseOperation) replace(target proxyReleaseBinary) error {
	// Keep both recorded inodes while publishing the new live filename.
	dir, err := os.MkdirTemp(filepath.Dir(op.bin), ".release-swap-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	temp := filepath.Join(dir, "binary")
	if err = os.Link(op.blob(target), temp); err != nil {
		return err
	}
	if err = os.Rename(temp, op.bin); err != nil {
		return err
	}
	return syncProxyReleasePath(filepath.Dir(op.bin))
}

func (op proxyReleaseOperation) recover(r proxyReleaseRecord) (*ProxyCoreStatus, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	props, err := op.properties(ctx)
	if err != nil || proxyReleaseDigest(op.blob(r.From)) != r.From.Digest || proxyReleaseDigest(op.blob(r.To)) != r.To.Digest {
		return nil, "recovery-required"
	}
	digest := proxyReleaseDigest(op.bin)
	if digest != r.From.Digest {
		if digest != r.To.Digest || op.replace(r.From) != nil {
			return nil, "recovery-required"
		}
	}
	// Always reissue the restart, including after an interrupted recovery.
	props, ok := op.restart(ctx)
	if !ok {
		return nil, "recovery-required"
	}
	r.Pending, r.Outcome = false, "restart-recovered"
	if op.save(r) != nil {
		return nil, "recovery-required"
	}
	return op.status(props, r.From, r), r.Outcome
}

func (op proxyReleaseOperation) apply(ctx context.Context, id, action string) (*ProxyCoreStatus, string) {
	props, err := op.properties(ctx)
	if err != nil {
		return nil, "unmanaged"
	}
	recorded, err := op.read()
	if err != nil {
		return nil, "recovery-required"
	}
	if recorded.Pending {
		status, outcome := op.recover(recorded)
		if recorded.ID == id && recorded.Action == action || outcome != "restart-recovered" {
			return status, outcome
		}
		return op.apply(ctx, id, action)
	}
	current := proxyReleaseBinary{Digest: proxyReleaseDigest(op.bin)}
	if current.Digest != "" {
		current.Version = op.version(ctx, op.bin)
	}
	if !current.valid() {
		return nil, "binary-invalid"
	}
	status := op.status(props, current, recorded)
	if recorded.ID == id && recorded.Action == action {
		expected := recorded.To
		if recorded.Outcome == "restart-recovered" {
			expected = recorded.From
		}
		if current != expected || !op.live(props) {
			return nil, "recovery-required"
		}
		if recorded.Outcome == "upgraded" {
			status.ReleaseVersion = recorded.To.Version
			if status.PreviousVersion == "" {
				return nil, "recovery-required"
			}
		}
		return status, recorded.Outcome
	}
	if action == "upgrade" {
		if diff := compareProxyVersions(current.Version, op.pin()); diff >= 0 {
			if diff > 0 {
				return status, "downgrade-refused"
			}
			return status, "already-pinned"
		}
	} else if status.PreviousVersion == "" {
		return status, "rollback-unavailable"
	}
	if !op.live(props) {
		return status, "service-not-active"
	}
	var target proxyReleaseBinary
	var candidate string
	if action == "upgrade" {
		stage, err := os.MkdirTemp(filepath.Dir(op.bin), ".release-fetch-*")
		if err != nil {
			return status, "storage-failed"
		}
		defer os.RemoveAll(stage)
		candidate = filepath.Join(stage, filepath.Base(op.bin))
		if op.fetch(ctx, candidate) != nil {
			return status, "release-unavailable"
		}
		target = proxyReleaseBinary{Version: op.pin(), Digest: proxyReleaseDigest(candidate)}
		if !target.valid() {
			return status, "release-unavailable"
		}
	} else {
		target = recorded.From
		if recorded.Outcome == "restart-recovered" {
			target = recorded.To
		}
		candidate = op.blob(target)
	}
	if !op.validate(ctx, candidate) {
		return status, "config-invalid"
	}
	props, err = op.properties(ctx)
	if err != nil {
		return nil, "unmanaged"
	}
	if !op.live(props) || proxyReleaseDigest(op.bin) != current.Digest {
		return nil, "service-not-active"
	}
	if err = os.Mkdir(op.dir(), 0700); err != nil && !os.IsExist(err) {
		return status, "storage-failed"
	}
	if !op.keep(op.bin, current) || !op.keep(candidate, target) || syncProxyReleasePath(filepath.Dir(op.bin)) != nil {
		return status, "storage-failed"
	}
	next := proxyReleaseRecord{ID: id, Action: action, From: current, To: target, Pending: true}
	if op.save(next) != nil {
		return nil, "storage-failed"
	}
	if op.replace(target) != nil {
		return op.recover(next)
	}
	props, ok := op.restart(ctx)
	if !ok {
		return op.recover(next)
	}
	done := next
	done.Pending, done.Outcome = false, "upgraded"
	if action == "rollback" {
		done.Outcome = "rolled-back"
	}
	if op.save(done) != nil {
		// Re-establish the recovery journal before changing the live binary again.
		if op.save(next) != nil {
			return nil, "recovery-required"
		}
		return op.recover(next)
	}
	op.prune(done)
	return op.status(props, target, done), done.Outcome
}

func (op proxyReleaseOperation) keep(path string, b proxyReleaseBinary) bool {
	dest := op.blob(b)
	if err := os.Link(path, dest); err != nil && !os.IsExist(err) {
		return false
	}
	return proxyReleaseDigest(dest) == b.Digest && syncProxyReleasePath(dest) == nil
}

func (op proxyReleaseOperation) prune(r proxyReleaseRecord) {
	entries, err := os.ReadDir(op.dir())
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if releaseDigestPattern.MatchString(name) && name != r.From.Digest && name != r.To.Digest {
			_ = os.Remove(filepath.Join(op.dir(), name))
		}
	}
}

func proxyReleaseSupported() bool {
	return runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
}

func (m *proxyNodeManager) systemRelease(xray bool) (proxyReleaseOperation, bool) {
	_, bin, _ := m.coreFiles(xray)
	_, unit, err := proxyServiceNames(filepath.Dir(bin))
	if err != nil || !proxyReleaseSupported() || !isRootUser() {
		return proxyReleaseOperation{}, false
	}
	fetch := m.fetchSingBox
	if xray {
		fetch = m.fetchXray
	}
	return proxyReleaseOperation{bin: bin, unit: filepath.Join("/etc/systemd/system", unit), run: runProxyOperationCommand,
		fetch: func(ctx context.Context, path string) error { return fetch(ctx, path, runtime.GOARCH) }, running: proxyReleaseRunning, settle: time.Second}, true
}

func (m *proxyNodeManager) changeProxyRelease(data []byte, task ProxyTask) (*ProxyCoreStatus, string) {
	if !validProxyCoreOperation(data, task) {
		return nil, "unmanaged"
	}
	op, ok := m.systemRelease(task.Core == "xray")
	if !ok || !proxyReleaseTrusted(op.bin, op.unit) {
		return nil, "unmanaged"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	return op.apply(ctx, task.ID, strings.TrimPrefix(task.Action, "core."))
}

func (m *proxyNodeManager) recoverProxyReleases() {
	for _, xray := range []bool{false, true} {
		if op, ok := m.systemRelease(xray); ok && proxyReleaseTrusted(op.bin, op.unit) {
			if r, err := op.read(); err == nil && r.Pending {
				_, _ = op.recover(r)
			}
		}
	}
}

func (m *proxyNodeManager) releasePending(xray bool) bool {
	op, ok := m.systemRelease(xray)
	if !ok {
		return false
	}
	r, err := op.read()
	return err != nil || r.Pending
}

func (op proxyReleaseOperation) clearHistory() error {
	// Clear the record before deleting backup files so reinstall cannot revive it.
	r, err := op.read()
	if err != nil || r.ID == "" {
		return err
	}
	if err := os.Remove(op.recordPath()); err != nil {
		return err
	}
	if err := syncProxyReleasePath(op.dir()); err != nil {
		return err
	}
	op.prune(proxyReleaseRecord{})
	return nil
}
