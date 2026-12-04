package cfprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	proxyRealityScanAction              = "reality.scan"
	proxyRealityDefaultPort             = 443
	proxyRealityDefaultTimeoutMS        = 2500
	proxyRealityMaxTimeoutMS            = 2500
	proxyRealityDefaultConcurrency      = 8
	proxyRealityMaxConcurrency          = 8
	proxyRealityMaxCandidates           = 16
	proxyRealityMinCIDRPrefixV4         = 24
	proxyRealityMinCIDRPrefixV6         = 120
	proxyRealityMaxCertificateSANs      = 32
	proxyRealityMaxCertificateNameBytes = 253
)

var (
	errProxyRealityInvalidTarget = errors.New("invalid reality scan target")
	errProxyRealityPrivateTarget = errors.New("reality scan target is not public")
)

// ProxyRealityScanResult contains only bounded TLS metadata. It never contains
// certificate DER/PEM, private keys, proxy credentials, or raw dial errors.
type ProxyRealityScanResult struct {
	Target             string   `json:"target"`
	IP                 string   `json:"ip"`
	Host               string   `json:"host"`
	Port               int      `json:"port"`
	SNI                string   `json:"sni,omitempty"`
	Dest               string   `json:"dest"`
	LatencyMS          int64    `json:"latency_ms"`
	Feasible           bool     `json:"feasible"`
	ALPN               string   `json:"alpn,omitempty"`
	SAN                []string `json:"san,omitempty"`
	CertificateSubject string   `json:"certificate_subject,omitempty"`
	CertificateIssuer  string   `json:"certificate_issuer,omitempty"`
	Error              string   `json:"error,omitempty"`
}

func normalizeProxyRealityTask(task ProxyTask) (ProxyTask, error) {
	if task.Action != proxyRealityScanAction || task.NodeID != "" || task.Profile != "" ||
		task.Core != "" || task.Name != "" || task.Host != "" || task.ProxyParameters.present() || task.Password != "" || task.Encryption != "" || task.PublicKey != "" || task.ShortID != "" {
		return task, errProxyRealityInvalidTarget
	}
	if task.portSpecified && task.Port == 0 {
		return task, errProxyRealityInvalidTarget
	}
	task.Target = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(task.Target), "."))
	if task.Target == "" || len(task.Target) > proxyRealityMaxCertificateNameBytes || !validProxyRealityTargetSyntax(task.Target) {
		return task, errProxyRealityInvalidTarget
	}
	if task.Port == 0 {
		task.Port = proxyRealityDefaultPort
	}
	if task.Port < 1 || task.Port > 65535 {
		return task, errProxyRealityInvalidTarget
	}
	if task.MaxCandidates == 0 {
		task.MaxCandidates = proxyRealityMaxCandidates
	}
	if task.MaxCandidates < 1 || task.MaxCandidates > proxyRealityMaxCandidates {
		return task, errProxyRealityInvalidTarget
	}
	if task.TimeoutMS == 0 {
		task.TimeoutMS = proxyRealityDefaultTimeoutMS
	}
	if task.TimeoutMS < 100 || task.TimeoutMS > proxyRealityMaxTimeoutMS {
		return task, errProxyRealityInvalidTarget
	}
	if task.Concurrency == 0 {
		task.Concurrency = min(proxyRealityDefaultConcurrency, task.MaxCandidates)
	}
	if task.Concurrency < 1 || task.Concurrency > proxyRealityMaxConcurrency || task.Concurrency > task.MaxCandidates {
		return task, errProxyRealityInvalidTarget
	}
	if task.SNI != "" {
		task.SNI = strings.ToLower(strings.TrimSpace(task.SNI))
		if !isPublicRealityDNSName(task.SNI) {
			return task, errProxyRealityInvalidTarget
		}
	} else if net.ParseIP(task.Target) == nil {
		// A hostname scan uses its normalized hostname as the TLS SNI unless
		// the caller explicitly supplies a different, allowlisted SNI.
		if _, _, err := net.ParseCIDR(task.Target); err != nil {
			task.SNI = task.Target
		}
	}
	if ip := net.ParseIP(task.Target); ip != nil && task.SNI != "" {
		return task, errProxyRealityInvalidTarget
	}
	if _, network, err := net.ParseCIDR(task.Target); err == nil {
		if network.String() != task.Target {
			return task, errProxyRealityInvalidTarget
		}
		bits := 128
		minPrefix := proxyRealityMinCIDRPrefixV6
		if network.IP.To4() != nil {
			bits = 32
			minPrefix = proxyRealityMinCIDRPrefixV4
		}
		prefix, _ := network.Mask.Size()
		if prefix < minPrefix || prefix >= bits || task.SNI != "" {
			return task, errProxyRealityInvalidTarget
		}
	}
	return task, nil
}

func validProxyRealityTargetSyntax(target string) bool {
	if ip := net.ParseIP(target); ip != nil {
		return isPublicRealityIP(ip)
	}
	if _, network, err := net.ParseCIDR(target); err == nil {
		return isPublicRealityIP(network.IP)
	}
	return isPublicRealityDNSName(target) && !strings.HasPrefix(target, "*.")
}

func validProxyRealityDNSName(name string) bool {
	if name == "" || len(name) > proxyRealityMaxCertificateNameBytes || strings.ContainsAny(name, "/\\:@?#[]%\x00\t\r\n ") {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !proxyDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// isPublicRealityDNSName excludes names reserved for local/test metadata. It
// intentionally does not invent a TLD allowlist, so ordinary public ccTLDs
// remain usable while reserved-looking SANs are never sent to the panel.
func isPublicRealityDNSName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if ip := net.ParseIP(strings.TrimPrefix(name, "*.")); ip != nil {
		return false
	}
	wildcard := strings.HasPrefix(name, "*.")
	if wildcard {
		name = strings.TrimPrefix(name, "*.")
	}
	if !validProxyRealityDNSName(name) || strings.HasSuffix(name, ".") {
		return false
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return false
	}
	switch labels[len(labels)-1] {
	case "example", "invalid", "localhost", "local", "internal", "test":
		return false
	}
	_ = wildcard
	return true
}

func isPublicRealityIP(ip net.IP) bool {
	return !proxyRealityForbiddenIP(ip)
}

func proxyRealityForbiddenIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		for _, network := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24"} {
			_, block, _ := net.ParseCIDR(network)
			if block.Contains(v4) {
				return true
			}
		}
		return false
	}
	_, documentation, _ := net.ParseCIDR("2001:db8::/32")
	return documentation.Contains(ip)
}

func scanProxyReality(ctx context.Context, task ProxyTask) ([]ProxyRealityScanResult, error) {
	return scanProxyRealityWithHooks(ctx, task, nil, nil, nil)
}

func scanProxyRealityWithHooks(ctx context.Context, task ProxyTask, lookup func(context.Context, string) ([]net.IPAddr, error), dial func(context.Context, string, string) (net.Conn, error), tlsConfig func(string) *tls.Config) ([]ProxyRealityScanResult, error) {
	task, err := normalizeProxyRealityTask(task)
	if err != nil {
		return nil, err
	}
	candidates, err := resolveProxyRealityCandidates(ctx, task, lookup)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, errProxyRealityPrivateTarget
	}
	if len(candidates) > task.MaxCandidates {
		candidates = candidates[:task.MaxCandidates]
	}
	results := make([]ProxyRealityScanResult, len(candidates))
	jobs := make(chan int)
	workers := task.Concurrency
	if workers > len(candidates) {
		workers = len(candidates)
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for index := range jobs {
				candidate := candidates[index]
				probeCtx, cancel := context.WithTimeout(ctx, time.Duration(task.TimeoutMS)*time.Millisecond)
				result := probeProxyRealityCandidateWithHooks(probeCtx, task.Target, candidate.IP, task.Port, candidate.SNI, candidate.DestHost, dial, tlsConfig)
				if result.Feasible {
					result.Error = proxyRealityIPPolicy(probeCtx, candidate.IP)
					result.Feasible = result.Error == ""
				}
				results[index] = result
				cancel()
			}
		}()
	}
	for index := range candidates {
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Feasible != results[j].Feasible {
			return results[i].Feasible
		}
		return results[i].LatencyMS < results[j].LatencyMS
	})
	return results, nil
}

type proxyRealityCandidate struct {
	IP       net.IP
	SNI      string
	DestHost string
}

func resolveProxyRealityCandidates(ctx context.Context, task ProxyTask, lookup func(context.Context, string) ([]net.IPAddr, error)) ([]proxyRealityCandidate, error) {
	if ip := net.ParseIP(task.Target); ip != nil {
		return []proxyRealityCandidate{{IP: ip, SNI: "", DestHost: ip.String()}}, nil
	}
	if _, network, err := net.ParseCIDR(task.Target); err == nil {
		if network.String() != task.Target {
			return nil, errProxyRealityInvalidTarget
		}
		candidates := make([]proxyRealityCandidate, 0, task.MaxCandidates)
		ip := append(net.IP(nil), network.IP.Mask(network.Mask)...)
		for network.Contains(ip) && len(candidates) < task.MaxCandidates {
			if !proxyRealityForbiddenIP(ip) {
				candidates = append(candidates, proxyRealityCandidate{IP: append(net.IP(nil), ip...), DestHost: ip.String()})
			}
			incrementProxyRealityIP(ip)
		}
		return candidates, nil
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	ips, err := lookup(ctx, task.Target)
	if err != nil {
		return nil, errors.New("dns_lookup_failed")
	}
	candidates := make([]proxyRealityCandidate, 0, len(ips))
	seen := make(map[string]struct{}, len(ips))
	for _, address := range ips {
		ip := address.IP
		if proxyRealityForbiddenIP(ip) {
			continue
		}
		key := ip.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		candidates = append(candidates, proxyRealityCandidate{IP: ip, SNI: firstNonEmptyProxyRealityString(task.SNI, task.Target), DestHost: task.Target})
	}
	return candidates, nil
}

func firstNonEmptyProxyRealityString(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}

func incrementProxyRealityIP(ip net.IP) {
	for index := len(ip) - 1; index >= 0; index-- {
		ip[index]++
		if ip[index] != 0 {
			return
		}
	}
}

func probeProxyRealityCandidate(ctx context.Context, target string, ip net.IP, port int, sni, destHost string) ProxyRealityScanResult {
	return probeProxyRealityCandidateWithHooks(ctx, target, ip, port, sni, destHost, nil, nil)
}

func probeProxyRealityCandidateWithHooks(ctx context.Context, target string, ip net.IP, port int, sni, destHost string, dial func(context.Context, string, string) (net.Conn, error), tlsConfig func(string) *tls.Config) ProxyRealityScanResult {
	result := ProxyRealityScanResult{Target: target, IP: ip.String(), Host: target, Port: port, SNI: sni, Dest: net.JoinHostPort(destHost, strconv.Itoa(port)), LatencyMS: -1}
	if sni == "" {
		result.Host = ip.String()
	}
	started := time.Now()
	if dial == nil {
		dialer := &net.Dialer{}
		dial = dialer.DialContext
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		result.Error = proxyRealityNetworkError(ctx, err)
		return result
	}
	defer conn.Close()
	config := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: sni, NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true} // Inspect the SAN and recheck any discovered SNI explicitly below.
	if tlsConfig != nil {
		if hooked := tlsConfig(sni); hooked != nil {
			config = hooked.Clone()
			if config.MinVersion == 0 {
				config.MinVersion = tls.VersionTLS13
			}
			if len(config.NextProtos) == 0 {
				config.NextProtos = []string{"h2", "http/1.1"}
			}
			if config.ServerName == "" {
				config.ServerName = sni
			}
		}
	}
	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		result.Error = proxyRealityNetworkError(ctx, err)
		return result
	}
	state := tlsConn.ConnectionState()
	result.LatencyMS = time.Since(started).Milliseconds()
	result.ALPN = state.NegotiatedProtocol
	if len(state.PeerCertificates) > 0 {
		certificate := state.PeerCertificates[0]
		result.SAN = boundedProxyRealitySANs(certificate.DNSNames, certificate.IPAddresses)
		result.CertificateSubject = boundedProxyRealityName(certificate.Subject.String())
		result.CertificateIssuer = boundedProxyRealityName(certificate.Issuer.String())
	}
	switch {
	case state.Version != tls.VersionTLS13:
		result.Error = "tls_version_not_supported"
	case len(state.PeerCertificates) == 0:
		result.Error = "certificate_missing"
	case sni == "":
		for _, name := range result.SAN {
			if !strings.HasPrefix(name, "*.") && proxyRealityNamePolicy(name) == "" {
				conn.Close()
				checked := probeProxyRealityCandidateWithHooks(ctx, target, ip, port, name, destHost, dial, tlsConfig)
				checked.Host = ip.String()
				return checked
			}
		}
		result.Error = "no_public_dns_san"
	case result.ALPN != "h2":
		result.Error = "h2_required"
	case state.PeerCertificates[0].VerifyHostname(sni) != nil:
		result.Error = "certificate_name_mismatch"
	default:
		result.Error = proxyRealityNamePolicy(sni)
		if result.Error == "" {
			result.Error = checkProxyRealityHTTPS(ctx, tlsConn, sni)
		}
	}
	result.Feasible = result.Error == ""
	return result
}

func checkProxyRealityHTTPS(ctx context.Context, conn *tls.Conn, sni string) string {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	transport := &http2.Transport{MaxHeaderListSize: 16 << 10}
	client, err := transport.NewClientConn(conn)
	if err != nil {
		return "https_check_failed"
	}
	defer client.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+sni+"/", nil)
	if err != nil {
		return "https_check_failed"
	}
	resp, err := client.RoundTrip(req)
	if err != nil {
		return "https_check_failed"
	}
	defer resp.Body.Close()
	if resp.Header.Get("CF-Ray") != "" || resp.Header.Get("CF-Cache-Status") != "" || strings.EqualFold(resp.Header.Get("Server"), "cloudflare") {
		return "cloudflare_cdn"
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "http_redirect"
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "https_check_failed"
	}
	return ""
}

func proxyRealityNetworkError(ctx context.Context, err error) string {
	var netErr net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	return "tls_handshake_failed"
}

func boundedProxyRealitySANs(names []string, ips []net.IP) []string {
	result := make([]string, 0, proxyRealityMaxCertificateSANs)
	seen := map[string]struct{}{}
	appendName := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if len(result) >= proxyRealityMaxCertificateSANs || !isPublicRealityDNSName(name) {
			return
		}
		if _, exists := seen[name]; exists {
			return
		}
		seen[name] = struct{}{}
		result = append(result, name)
	}
	for _, name := range names {
		appendName(name)
	}
	_ = ips // IP SANs are intentionally omitted from the DNS/SNI picker result.
	return result
}

func boundedProxyRealityName(name string) string {
	if len(name) > 512 {
		return name[:512]
	}
	return name
}

func (m *proxyNodeManager) executeRealityScan(ctx context.Context, task ProxyTask) ([]ProxyRealityScanResult, error) {
	normalized, err := normalizeProxyRealityTask(task)
	if err != nil {
		return nil, err
	}
	var results []ProxyRealityScanResult
	if m.realityScan == nil {
		results, err = scanProxyRealityWithHooks(ctx, normalized, m.scanLookup, m.scanDial, m.scanTLSConfig)
	} else {
		results, err = m.realityScan(ctx, normalized)
	}
	if err != nil {
		return nil, safeProxyRealityError(err)
	}
	if err := validateProxyRealityResults(normalized, results); err != nil {
		return nil, err
	}
	return results, nil
}

func safeProxyRealityError(err error) error {
	if err == nil {
		return nil
	}
	switch err.Error() {
	case errProxyRealityInvalidTarget.Error(), errProxyRealityPrivateTarget.Error(), "dns_lookup_failed":
		return err
	default:
		return errors.New("reality scan failed")
	}
}

func validateProxyRealityResults(task ProxyTask, results []ProxyRealityScanResult) error {
	if len(results) > task.MaxCandidates {
		return errors.New("invalid reality scan result")
	}
	for _, result := range results {
		ip := net.ParseIP(result.IP)
		expectedDest := net.JoinHostPort(result.IP, strconv.Itoa(task.Port))
		if net.ParseIP(task.Target) == nil {
			if _, _, cidrErr := net.ParseCIDR(task.Target); cidrErr != nil {
				expectedDest = net.JoinHostPort(task.Target, strconv.Itoa(task.Port))
			}
		}
		if ip == nil || !isPublicRealityIP(ip) || result.Target != task.Target || result.Port != task.Port || result.Dest != expectedDest {
			return errors.New("invalid reality scan result")
		}
		if task.SNI != "" {
			if result.SNI != task.SNI || result.Host != task.Target {
				return errors.New("invalid reality scan result")
			}
		} else if result.Host != result.IP || (result.SNI != "" && (!isPublicRealityDNSName(result.SNI) || strings.HasPrefix(result.SNI, "*."))) {
			return errors.New("invalid reality scan result")
		}
		if result.LatencyMS < -1 || result.LatencyMS > int64(task.TimeoutMS) || !validProxyRealityALPN(result.ALPN) || !validProxyRealityError(result.Error) || (result.Feasible && (result.Error != "" || result.ALPN != "h2" || result.SNI == "")) {
			return errors.New("invalid reality scan result")
		}
		if len(result.SAN) > proxyRealityMaxCertificateSANs {
			return errors.New("invalid reality scan result")
		}
		seen := map[string]bool{}
		for _, san := range result.SAN {
			if !isPublicRealityDNSName(san) || seen[san] {
				return errors.New("invalid reality scan result")
			}
			seen[san] = true
		}
		for _, text := range []string{result.CertificateSubject, result.CertificateIssuer} {
			if !safeProxyRealityText(text) {
				return errors.New("invalid reality scan result")
			}
		}
	}
	return nil
}

func validProxyRealityALPN(value string) bool {
	return value == "" || value == "h2" || value == "http/1.1"
}

func validProxyRealityError(value string) bool {
	switch value {
	case "", "timeout", "tls_handshake_failed", "tls_version_not_supported", "dns_lookup_failed", "non_public_address",
		"certificate_missing", "no_public_dns_san", "certificate_name_mismatch", "h2_required", "http_redirect",
		"https_check_failed", "cloudflare_cdn", "china_site", "ip_policy_unavailable":
		return true
	default:
		return false
	}
}

func safeProxyRealityText(value string) bool {
	if len(value) > 512 || strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	lower := strings.ToLower(value)
	for _, marker := range []string{"private_key", "decryption", "password", "secret", "begin certificate"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return true
}

func (m *proxyNodeManager) scanReality(ctx context.Context, task ProxyTask, sourceIP string) (ProxyTaskResult, error) {
	if task.Action != proxyRealityScanAction {
		return ProxyTaskResult{ID: task.ID}, errProxyRealityInvalidTarget
	}
	if sourceIP != "" && !isPublicRealityIP(net.ParseIP(sourceIP)) {
		return ProxyTaskResult{ID: task.ID}, errProxyRealityPrivateTarget
	}
	task, err := normalizeProxyRealityTask(task)
	if err != nil {
		return ProxyTaskResult{ID: task.ID}, err
	}
	if net.ParseIP(task.Target) != nil {
		return ProxyTaskResult{ID: task.ID}, errProxyRealityInvalidTarget
	}
	if _, network, err := net.ParseCIDR(task.Target); err == nil && sourceIP != "" && !network.Contains(net.ParseIP(sourceIP)) {
		return ProxyTaskResult{ID: task.ID}, errProxyRealityInvalidTarget
	}
	results, err := scanProxyRealityWithHooks(ctx, task, m.scanLookup, m.scanDial, m.scanTLSConfig)
	return ProxyTaskResult{ID: task.ID, Success: err == nil, Results: results}, err
}
