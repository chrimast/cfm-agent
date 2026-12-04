package cfprobe

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	proxyTaskMaxBytes = 16 << 10
	proxyDownloadMax  = 180 << 20
	proxyTaskHeader   = "X-CFSM-Proxy-Task"
	proxyResultHeader = "X-CFSM-Proxy-Result"
	proxyAckHeader    = "X-CFSM-Proxy-Result-Ack"
)

var proxyHostPattern = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

type ProxyTask struct {
	ProxyParameters
	ID            string `json:"id"`
	Action        string `json:"action"`
	NodeID        string `json:"node_id,omitempty"`
	Name          string `json:"name,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          int    `json:"port,omitempty"`
	SNI           string `json:"sni,omitempty"`
	Profile       string `json:"profile,omitempty"`
	Core          string `json:"core,omitempty"`
	Password      string `json:"password,omitempty"`
	Encryption    string `json:"encryption,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	ShortID       string `json:"short_id,omitempty"`
	Target        string `json:"target,omitempty"`
	MaxCandidates int    `json:"max_candidates,omitempty"`
	TimeoutMS     int    `json:"timeout_ms,omitempty"`
	Concurrency   int    `json:"concurrency,omitempty"`
	portSpecified bool
}

type ProxyNode struct {
	ProxyParameters
	PrivateKey string `json:"private_key,omitempty"`
	ID         string `json:"id"`
	Name       string `json:"name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	SNI        string `json:"sni"`
	UUID       string `json:"uuid,omitempty"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
	ShareURL   string `json:"share_url"`
	Profile    string `json:"profile,omitempty"`
	Password   string `json:"password,omitempty"`
	Encryption string `json:"encryption,omitempty"`
	Decryption string `json:"decryption,omitempty"`
}

type ProxyTaskResult struct {
	ID          string                   `json:"id"`
	Success     bool                     `json:"success"`
	Error       string                   `json:"error,omitempty"`
	Node        *ProxyNode               `json:"node,omitempty"`
	Results     []ProxyRealityScanResult `json:"results,omitempty"`
	CoreStatus  *ProxyCoreStatus         `json:"core_status,omitempty"`
	CoreOutcome string                   `json:"core_outcome,omitempty"`
}

type proxyReceipt struct {
	TaskHash string          `json:"task_hash"`
	Result   ProxyTaskResult `json:"result"`
	Acked    bool            `json:"acked,omitempty"`
}

type proxyNodeManager struct {
	root          string
	corePath      string
	nodesPath     string
	receiptPath   string
	client        *http.Client
	run           func(context.Context, string, ...string) ([]byte, error)
	service       func(context.Context, string) error
	install       func(context.Context) error
	xrayPath      string
	xrayService   func(context.Context, string) error
	xrayInstall   func(context.Context) error
	operate       func(context.Context, string, string) (*ProxyCoreStatus, error)
	realityScan   func(context.Context, ProxyTask) ([]ProxyRealityScanResult, error)
	scanLookup    func(context.Context, string) ([]net.IPAddr, error)
	scanDial      func(context.Context, string, string) (net.Conn, error)
	scanTLSConfig func(string) *tls.Config
}

func newProxyNodeManager(root string, run func(context.Context, string, ...string) ([]byte, error), service func(context.Context, string) error) *proxyNodeManager {
	if run == nil {
		run = func(ctx context.Context, bin string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, bin, args...).CombinedOutput()
		}
	}
	xrayService := service
	if service == nil {
		xrayService = func(ctx context.Context, action string) error {
			return systemProxyService(ctx, action, filepath.Join(root, "proxy", "xray"))
		}
		service = func(ctx context.Context, action string) error {
			return systemProxyService(ctx, action, filepath.Join(root, "proxy", "sing-box"))
		}
	}
	m := &proxyNodeManager{
		root:        filepath.Join(root, "proxy"),
		corePath:    filepath.Join(root, "proxy", "sing-box", "sing-box"),
		nodesPath:   filepath.Join(root, "proxy", "nodes.json"),
		receiptPath: filepath.Join(root, "proxy", "task-result.json"),
		client:      &http.Client{Timeout: 5 * time.Minute},
		run:         run,
		service:     service,
		xrayService: xrayService,
		xrayPath:    filepath.Join(root, "proxy", "xray", "xray"),
	}
	m.install = m.installSingBox
	m.xrayInstall = m.installXray
	m.operate = systemProxyOperation
	return m
}

func (m *proxyNodeManager) readReceipt() (proxyReceipt, error) {
	var receipt proxyReceipt
	data, err := os.ReadFile(m.receiptPath)
	if errors.Is(err, os.ErrNotExist) {
		return receipt, nil
	}
	if err != nil {
		return receipt, err
	}
	err = json.Unmarshal(data, &receipt)
	return receipt, err
}

func (m *proxyNodeManager) pendingResult() *ProxyTaskResult {
	receipt, err := m.readReceipt()
	if err != nil || receipt.Acked || receipt.Result.ID == "" {
		return nil
	}
	return &receipt.Result
}

func (m *proxyNodeManager) acknowledge(id string) error {
	if m == nil || id == "" {
		return nil
	}
	receipt, err := m.readReceipt()
	if err != nil {
		return err
	}
	if receipt.Result.ID == id && !receipt.Acked {
		receipt.Acked = true
		return writeProxyJSONAtomic(m.receiptPath, receipt)
	}
	return nil
}

func (m *proxyNodeManager) applyEncodedTask(encoded string) (*ProxyTaskResult, error) {
	return m.applyEncodedTaskFrom(encoded, "")
}

func (m *proxyNodeManager) applyEncodedTaskFrom(encoded, sourceIP string) (*ProxyTaskResult, error) {
	if m == nil {
		return nil, errors.New("代理节点管理不可用")
	}
	if len(encoded) == 0 || len(encoded) > proxyTaskMaxBytes {
		return nil, errors.New("代理任务长度无效")
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("代理任务编码无效")
	}
	if len(data) > proxyTaskMaxBytes {
		return nil, errors.New("代理任务过大")
	}
	var task ProxyTask
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&task); err != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("代理任务格式无效")
	}
	if task.Action == proxyRealityScanAction {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			return nil, errors.New("代理任务格式无效")
		}
		_, task.portSpecified = fields["port"]
	}
	if !safeProxyToken(task.ID) {
		return nil, errors.New("代理任务 ID 无效")
	}
	hash := sha256.Sum256(data)
	taskHash := hex.EncodeToString(hash[:])
	previous, err := m.readReceipt()
	if err != nil {
		return nil, err
	}
	if previous.Result.ID == task.ID {
		if previous.TaskHash != taskHash {
			return nil, errors.New("同一任务 ID 对应不同内容")
		}
		return &previous.Result, nil
	}
	if previous.Result.ID != "" && !previous.Acked {
		return nil, errors.New("上一个代理任务尚未确认")
	}
	result := ProxyTaskResult{ID: task.ID, Success: true}
	var node *ProxyNode
	var scanResults []ProxyRealityScanResult
	var scanErr error
	if task.Action == proxyRealityScanAction {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		if _, network, err := net.ParseCIDR(task.Target); err == nil && (!isPublicRealityIP(net.ParseIP(sourceIP)) || !network.Contains(net.ParseIP(sourceIP))) {
			scanErr = errProxyRealityInvalidTarget
		} else {
			scanResults, scanErr = m.executeRealityScan(ctx, task)
		}
		cancel()
	} else if task.Action == "core.upgrade" || task.Action == "core.rollback" {
		result.CoreStatus, result.CoreOutcome = m.changeProxyRelease(data, task)
		switch result.CoreOutcome {
		case "upgraded", "already-pinned", "rolled-back":
		default:
			err = errors.New(result.CoreOutcome)
		}
	} else if action := proxyCoreOperation(task.Action); action != "" {
		result.CoreStatus, err = m.executeCoreOperation(data, task, action)
	} else {
		node, err = m.executeTask(task)
	}
	if task.Action == proxyRealityScanAction {
		err = scanErr
	}
	if err != nil {
		result.Success = false
		result.Error = truncateProxyError(err.Error())
	}
	if node != nil {
		node.PrivateKey = ""
		node.Decryption = ""
		result.Node = node
	}
	if scanResults != nil {
		result.Results = scanResults
		for len(result.Results) > 0 {
			data, err := json.Marshal(result)
			if err == nil && base64.RawURLEncoding.EncodedLen(len(data)) <= 4096 {
				break
			}
			result.Results = result.Results[:len(result.Results)-1]
		}
		if len(result.Results) == 0 {
			result.Success = false
			result.Error = "reality scan result unavailable"
		}
	}
	receipt := proxyReceipt{TaskHash: taskHash, Result: result}
	if err := writeProxyJSONAtomic(m.receiptPath, receipt); err != nil {
		return nil, err
	}
	return &result, nil
}

func (m *proxyNodeManager) executeTask(task ProxyTask) (*ProxyNode, error) {
	if task.Action != proxyRealityScanAction && (task.Target != "" || task.MaxCandidates != 0 || task.TimeoutMS != 0 || task.Concurrency != 0) {
		return nil, errors.New("reality scan parameters require a reality.scan task")
	}
	if task.Action != "node.create" && task.Action != "node.update" && (task.ProxyParameters.present() || task.Password != "" || task.Encryption != "" || task.PublicKey != "" || task.ShortID != "") {
		return nil, errors.New("protocol parameters require a node create or update task")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	switch task.Action {
	case proxyRealityScanAction:
		_, err := m.executeRealityScan(ctx, task)
		return nil, err
	case "core.install", "core.remove":
		if task.Profile != "" || (task.Core != "" && task.Core != "xray") {
			return nil, errors.New("unsupported proxy core task")
		}
		xray := task.Core == "xray"
		if m.releasePending(xray) {
			return nil, errors.New("managed core release recovery is pending")
		}
		if task.Action == "core.install" {
			return nil, m.installCore(ctx, xray)
		}
		nodes, err := m.listNodes()
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			if (n.Profile == proxyProfileXray) == xray {
				return nil, errors.New("请先删除该内核的所有受管节点，再卸载内核")
			}
		}
		service, bin, config := m.coreFiles(xray)
		if err := service(ctx, "remove"); err != nil {
			return nil, err
		}
		if op, ok := m.systemRelease(xray); ok {
			if err := op.clearHistory(); err != nil {
				return nil, errors.New("managed core release history could not be cleared")
			}
		}
		for _, path := range []string{bin, config} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		return nil, nil
	case "node.create", "node.update", "node.delete":
		if task.Core != "" || (task.Profile != "" && task.Profile != proxyProfileAnyTLS && task.Profile != proxyProfileXray && task.Profile != proxyProfileHysteria2) {
			return nil, errors.New("unsupported proxy node profile")
		}
		return m.mutateNode(ctx, task)
	default:
		return nil, errors.New("不支持的代理操作")
	}
}

func (m *proxyNodeManager) installCore(ctx context.Context, xray bool) error {
	if xray {
		return m.xrayInstall(ctx)
	}
	return m.install(ctx)
}

func (m *proxyNodeManager) coreFiles(xray bool) (func(context.Context, string) error, string, string) {
	if xray {
		return m.xrayService, m.xrayPath, filepath.Join(filepath.Dir(m.xrayPath), "config.json")
	}
	return m.service, m.corePath, m.configPath()
}

func (m *proxyNodeManager) mutateNode(ctx context.Context, task ProxyTask) (*ProxyNode, error) {
	nodes, err := m.listNodes()
	if err != nil {
		return nil, err
	}
	next := append([]ProxyNode(nil), nodes...)
	index := -1
	for i := range next {
		if next[i].ID == task.NodeID {
			index = i
			break
		}
	}
	if !safeProxyToken(task.NodeID) {
		return nil, errors.New("节点 ID 无效")
	}
	xray := task.Profile == proxyProfileXray
	if m.releasePending(xray) {
		return nil, errors.New("managed core release recovery is pending")
	}
	if index >= 0 && next[index].Profile != task.Profile {
		return nil, errors.New("节点协议不可更改，任务协议必须匹配")
	}
	if task.Action != "node.delete" {
		if task.Action == "node.update" && index >= 0 && xray {
			old := next[index]
			task.Transport = defaultProxyString(task.Transport, old.Transport)
			// Explicit transport tasks preserve XHTTP path and padding until a reset is sent.
			if task.Transport == "xhttp" && old.Transport != "raw" {
				task.XHTTPPath = defaultProxyString(task.XHTTPPath, old.XHTTPPath)
				task.XHTTPPadding = defaultProxyString(task.XHTTPPadding, old.XHTTPPadding)
			}
		}
		name, host, sni, err := validateProxyNode(task)
		if err != nil {
			return nil, err
		}
		task.Name, task.Host, task.SNI = name, host, sni
		for _, n := range nodes {
			if n.ID != task.NodeID && n.Port == task.Port && (n.Profile == proxyProfileHysteria2) == (task.Profile == proxyProfileHysteria2) {
				return nil, errors.New("监听端口已由其他受管节点使用")
			}
		}
		if (task.Action == "node.create") == (index >= 0) {
			return nil, errors.New("节点状态与任务不匹配")
		}
		if task.Profile == proxyProfileHysteria2 {
			if err := validateHysteria2TLS(task); err != nil {
				return nil, err
			}
		}
		if task.XHTTPPath == "auto" {
			var path [16]byte
			if _, err := rand.Read(path[:]); err != nil {
				return nil, err
			}
			task.Transport = "xhttp"
			task.XHTTPPath = "/" + base64.RawURLEncoding.EncodeToString(path[:])
		}
		if err := m.installCore(ctx, xray); err != nil {
			return nil, err
		}
	}
	switch task.Action {
	case "node.create":
		node, err := m.newNode(ctx, task)
		if err != nil {
			return nil, err
		}
		next = append(next, node)
		index = len(next) - 1
	case "node.update":
		if xray && (task.Encryption == "auto" || task.Transport == "xhttp" && task.Flow == "xtls-rprx-vision") && next[index].Encryption == "none" {
			decryption, encryption, err := m.xrayEncryption(ctx)
			if err != nil {
				return nil, err
			}
			next[index].Decryption, next[index].Encryption = decryption, encryption
		}
		node, err := updateProxyNode(next[index], task)
		if err != nil {
			return nil, err
		}
		next[index] = node
	case "node.delete":
		if index < 0 {
			return nil, errors.New("节点不存在")
		}
		next = append(next[:index], next[index+1:]...)
	}
	if err := m.applyConfig(ctx, next, xray); err != nil {
		return nil, err
	}
	if task.Action == "node.delete" {
		return nil, nil
	}
	return &next[index], nil
}

func (m *proxyNodeManager) newNode(ctx context.Context, task ProxyTask) (ProxyNode, error) {
	node := ProxyNode{ProxyParameters: task.ProxyParameters, ID: task.NodeID, Name: task.Name, Host: task.Host, Port: task.Port, SNI: task.SNI, Profile: task.Profile}
	if task.Profile == proxyProfileHysteria2 {
		node.Password = task.Password
		node.ShareURL = buildProxyShareURL(node)
		return node, nil
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return ProxyNode{}, err
	}
	priv, pub := base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	shortBytes := make([]byte, 8)
	if _, err := rand.Read(shortBytes); err != nil {
		return ProxyNode{}, err
	}
	node.PublicKey, node.ShortID, node.PrivateKey = pub, hex.EncodeToString(shortBytes), priv
	if node.Profile == proxyProfileAnyTLS {
		var password [32]byte
		if _, err := rand.Read(password[:]); err != nil {
			return ProxyNode{}, err
		}
		node.Password = base64.RawURLEncoding.EncodeToString(password[:])
	} else {
		node.UUID, err = randomUUID()
		if err != nil {
			return ProxyNode{}, err
		}
	}
	if node.Profile == proxyProfileXray && task.Encryption != "none" {
		node.Decryption, node.Encryption, err = m.xrayEncryption(ctx)
		if err != nil {
			return ProxyNode{}, err
		}
	}
	if err := applyProxyCredentials(&node, task); err != nil {
		return ProxyNode{}, err
	}
	node.ShareURL = buildProxyShareURL(node)
	return node, nil
}

func updateProxyNode(old ProxyNode, task ProxyTask) (ProxyNode, error) {
	old.Name, old.Host, old.Port, old.SNI = task.Name, task.Host, task.Port, task.SNI
	old.ProxyParameters = task.ProxyParameters
	if old.Profile == proxyProfileHysteria2 {
		old.Password = task.Password
	} else if err := applyProxyCredentials(&old, task); err != nil {
		return old, err
	}
	old.ShareURL = buildProxyShareURL(old)
	return old, nil
}

func applyProxyCredentials(node *ProxyNode, task ProxyTask) error {
	if task.PublicKey != "" && task.PublicKey != node.PublicKey {
		return errors.New("REALITY 公钥必须与 Agent 保存的私钥配对")
	}
	if task.ShortID != "" {
		if raw, err := hex.DecodeString(task.ShortID); err != nil || len(raw) < 1 || len(raw) > 8 {
			return errors.New("REALITY Short ID 格式无效")
		}
		node.ShortID = strings.ToLower(task.ShortID)
	}
	if task.Password != "" {
		if node.Profile != proxyProfileAnyTLS || len([]rune(task.Password)) < 8 || len(task.Password) > 128 || strings.IndexFunc(task.Password, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return errors.New("AnyTLS 密码格式无效")
		}
		node.Password = task.Password
	}
	if task.Encryption != "" {
		if node.Profile != proxyProfileXray || (task.Encryption != "none" && task.Encryption != "auto" && task.Encryption != node.Encryption) {
			return errors.New("VLESS 加密参数必须与 Agent 保存的解密材料配对")
		}
		if task.Encryption == "none" {
			node.Encryption, node.Decryption = "none", "none"
		}
	}
	return nil
}

func validateProxyNode(task ProxyTask) (string, string, string, error) {
	name := strings.TrimSpace(task.Name)
	host := strings.TrimSpace(strings.Trim(task.Host, "[]"))
	sni := strings.TrimSpace(task.SNI)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n") {
		return "", "", "", errors.New("节点名称无效")
	}
	if task.Port < 1024 || task.Port > 65535 {
		return "", "", "", errors.New("监听端口必须在 1024–65535 之间")
	}
	for _, v := range []string{host, sni} {
		if net.ParseIP(v) == nil && (!proxyHostPattern.MatchString(v) || strings.Contains(v, "..")) {
			return "", "", "", errors.New("服务器地址或 Reality SNI 无效")
		}
	}
	sni = strings.ToLower(sni)
	if task.Profile == proxyProfileXray && task.Transport == "xhttp" && task.Flow == "xtls-rprx-vision" && task.Encryption == "none" {
		return "", "", "", errors.New("XHTTP Vision requires VLESS Encryption")
	}
	if err := task.ProxyParameters.validate(task.Profile, sni); err != nil {
		return "", "", "", err
	}
	return name, strings.ToLower(host), sni, nil
}

func buildVlessShareURL(n ProxyNode) string {
	q := url.Values{"encryption": {"none"}, "flow": {"xtls-rprx-vision"}, "security": {"reality"}, "sni": {n.SNI}, "fp": {"chrome"}, "pbk": {n.PublicKey}, "sid": {n.ShortID}, "type": {"tcp"}}
	return "vless://" + n.UUID + "@" + net.JoinHostPort(n.Host, fmt.Sprint(n.Port)) + "?" + q.Encode() + "#" + url.QueryEscape(n.Name)
}

func (m *proxyNodeManager) applyConfig(ctx context.Context, nodes []ProxyNode, xray bool) error {
	var cfg any
	if xray {
		cfg = xrayProxyConfig(nodes)
	} else {
		cfg = singBoxProxyConfig(nodes)
	}
	return m.writeCheckedConfig(ctx, xray, cfg, func() error { return writeProxyJSONAtomic(m.nodesPath, nodes) })
}

func (m *proxyNodeManager) writeCheckedConfig(ctx context.Context, xray bool, cfg any, saveNodes func() error) error {
	service, bin, path := m.coreFiles(xray)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	prev, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	candidate := path + ".candidate"
	if xray {
		candidate += ".json" // Xray infers the format from the file extension.
	}
	if err := writeProxyBytesAtomic(candidate, data); err != nil {
		return err
	}
	defer os.Remove(candidate)
	args := []string{"check", "-c", candidate}
	if xray {
		args = []string{"run", "-test", "-c", candidate}
	}
	if _, err := m.run(ctx, bin, args...); err != nil {
		return fmt.Errorf("%s 配置校验失败", filepath.Base(bin))
	}
	if err := os.Rename(candidate, path); err != nil {
		return err
	}
	applyErr := service(ctx, "restart")
	if applyErr == nil {
		applyErr = saveNodes()
	}
	if applyErr != nil {
		rollbackCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if prev != nil {
			if restoreErr := writeProxyBytesAtomic(path, prev); restoreErr != nil {
				return errors.New("应用节点配置失败，恢复配置失败")
			}
			if restoreErr := service(rollbackCtx, "restart"); restoreErr != nil {
				return errors.New("应用节点配置失败，旧服务恢复失败")
			}
		} else {
			if removeErr := os.Remove(path); removeErr != nil {
				return errors.New("应用节点配置失败，清理配置失败")
			}
			if removeErr := service(rollbackCtx, "remove"); removeErr != nil {
				return errors.New("应用节点配置失败，清理服务失败")
			}
		}
		return errors.New("应用节点配置失败，已回滚")
	}
	return nil
}

func (m *proxyNodeManager) configPath() string {
	return filepath.Join(m.root, "sing-box", "config.json")
}
func (m *proxyNodeManager) listNodes() ([]ProxyNode, error) {
	var nodes []ProxyNode
	b, e := os.ReadFile(m.nodesPath)
	if errors.Is(e, os.ErrNotExist) {
		return []ProxyNode{}, nil
	}
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(b, &nodes); e != nil {
		return nil, e
	}

	return nodes, nil
}
func safeProxyToken(s string) bool {
	if len(s) < 1 || len(s) > 80 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}
func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
func truncateProxyError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}
func writeProxyBytesAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
func writeProxyJSONAtomic(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return writeProxyBytesAtomic(path, b)
}

const proxySingBoxVersion = "1.14.6"

func (m *proxyNodeManager) installSingBox(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return errors.New("仅支持 Linux")
	}
	if os.Geteuid() != 0 {
		return errors.New("安装代理核心需要 root 权限")
	}
	if _, err := os.Stat(m.corePath); err == nil {
		return nil
	}
	return m.fetchSingBox(ctx, m.corePath, runtime.GOARCH)
}

func (m *proxyNodeManager) fetchSingBox(ctx context.Context, dest, arch string) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	const version = proxySingBoxVersion
	var expected string
	switch arch {
	case "amd64":
		expected = "002ddb6a750f9de0b4d3b6bfc57e4df1e94a14462754e9f3475ed3d2df95f0ab"
	case "arm64":
		expected = "60c04cc75eabc33a5fa4ca48ec2a73b6276be7e2d295615cc16f516efaec0f8a"
	default:
		return fmt.Errorf("sing-box 暂不支持架构 %s", arch)
	}
	assetURL := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s-musl.tar.gz", version, version, arch)
	req, err := http.NewRequestWithContext(ctx, "GET", assetURL, nil)
	if err != nil {
		return err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("下载 sing-box 失败: HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, ".sing-box-*.tgz")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hash), io.LimitReader(resp.Body, proxyDownloadMax+1))
	if err != nil {
		tmp.Close()
		return err
	}
	if n > proxyDownloadMax {
		tmp.Close()
		return errors.New("sing-box 发布包过大")
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("sing-box SHA256 校验失败")
	}
	stage, err := os.MkdirTemp(dir, ".sing-box-candidate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	candidate := filepath.Join(stage, "sing-box")
	if err := extractProxySingBox(tmpPath, candidate, version, arch); err != nil {
		return err
	}
	out, err := m.run(ctx, candidate, "version")
	if err != nil || strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]) != "sing-box version "+version {
		return errors.New("sing-box 二进制版本检查失败")
	}
	return os.Rename(candidate, dest)
}

func extractProxySingBox(archivePath, dest, version, arch string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	allowed := map[string]bool{"amd64": true, "arm64": true}
	if !allowed[arch] {
		return errors.New("unsupported architecture")
	}
	prefix := fmt.Sprintf("sing-box-%s-linux-%s-musl/", version, arch)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || h.Name != prefix+"sing-box" {
			continue
		}
		if h.Size < 1 || h.Size > 100<<20 {
			return errors.New("sing-box binary size invalid")
		}
		tmp := dest + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0700)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, tr, h.Size)
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := os.Rename(tmp, dest); err != nil {
			return err
		}
		return nil
	}
	return errors.New("sing-box archive does not contain the expected binary")
}

func proxyServiceNames(dir string) (core, unit string, err error) {
	switch dir {
	case "/etc/config/cf-probe/proxy/sing-box":
		return "sing-box", "cf-probe-proxy.service", nil
	case "/etc/config/cf-probe/proxy/xray":
		return "xray", "cf-probe-proxy-xray.service", nil
	default:
		return "", "", errors.New("只支持系统级 Agent 默认安装目录")
	}
}

func systemProxyService(ctx context.Context, action, dir string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("代理服务需要 Linux systemd root Agent")
	}
	core, unitName, err := proxyServiceNames(dir)
	if err != nil {
		return err
	}
	unitPath := filepath.Join("/etc/systemd/system", unitName)
	unit := proxyManagedUnit(core, dir)
	current, err := os.ReadFile(unitPath)
	if err == nil && string(current) != unit {
		return errors.New("同名 systemd 服务不归 CF-Monitor 管理")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	switch action {
	case "remove":
		if current == nil {
			return nil
		}
		if err := exec.CommandContext(ctx, "systemctl", "disable", "--now", unitName).Run(); err != nil {
			return fmt.Errorf("停止并禁用代理服务失败: %w", err)
		}
		if err := os.Remove(unitPath); err != nil {
			return err
		}
		return exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	case "restart":
		if current == nil {
			if err := writeProxyBytesAtomic(unitPath, []byte(unit)); err != nil {
				return err
			}
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
			return fmt.Errorf("systemd reload failed: %s", truncateProxyError(string(out)))
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "enable", unitName).CombinedOutput(); err != nil {
			return fmt.Errorf("systemd enable failed: %s", truncateProxyError(string(out)))
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "restart", unitName).CombinedOutput(); err != nil {
			return fmt.Errorf("systemd restart failed: %s", truncateProxyError(string(out)))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if out, err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", unitName).CombinedOutput(); err != nil {
			return fmt.Errorf("%s 未进入 active 状态: %s", core, truncateProxyError(string(out)))
		}
		return nil
	default:
		return errors.New("unsupported service action")
	}
}
