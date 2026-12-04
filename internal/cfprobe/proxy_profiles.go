package cfprobe

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	proxyProfileAnyTLS    = "anytls-reality"
	proxyProfileXray      = "xray-vless-xhttp-reality"
	proxyProfileHysteria2 = "hysteria2"
	xhttpPath             = "/"
	xhttpMode             = "stream-one"
	xhttpPadding          = "100-1000"
)

func buildProxyShareURL(n ProxyNode) string {
	if n.Profile == "" {
		return buildVlessShareURL(n)
	}
	address := net.JoinHostPort(n.Host, strconv.Itoa(n.Port))
	fragment := "#" + url.QueryEscape(n.Name)
	if n.Profile == proxyProfileHysteria2 {
		q := url.Values{"sni": {n.SNI}}
		if n.ObfsPassword != "" {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", n.ObfsPassword)
		}
		auth := strings.ReplaceAll(url.QueryEscape(n.Password), "+", "%20")
		return "hysteria2://" + auth + "@" + address + "?" + q.Encode() + fragment
	}
	q := url.Values{"fp": {defaultProxyString(n.Fingerprint, "chrome")}, "pbk": {n.PublicKey}, "security": {"reality"}, "sid": {n.ShortID}, "sni": {n.SNI}}
	if n.Profile == proxyProfileAnyTLS {
		if n.MinIdleSession != 0 {
			q.Set("min_idle_session", strconv.Itoa(n.MinIdleSession))
		}
		if n.IdleSessionCheckInterval != "" {
			q.Set("idle_session_check_interval", n.IdleSessionCheckInterval)
		}
		if n.IdleSessionTimeout != "" {
			q.Set("idle_session_timeout", n.IdleSessionTimeout)
		}
		password := strings.ReplaceAll(url.QueryEscape(n.Password), "+", "%20")
		return "anytls://" + password + "@" + address + "?" + q.Encode() + fragment
	}
	q.Set("encryption", n.Encryption)
	transport := defaultProxyString(n.Transport, "xhttp")
	q.Set("type", transport)
	if transport == "xhttp" {
		extra, _ := json.Marshal(map[string]string{"xPaddingBytes": defaultProxyString(n.XHTTPPadding, xhttpPadding)})
		q.Set("extra", string(extra))
		q.Set("mode", defaultProxyString(n.XHTTPMode, xhttpMode))
		q.Set("path", defaultProxyString(n.XHTTPPath, xhttpPath))
		if n.Flow != "" {
			q.Set("flow", n.Flow)
		}
	} else if n.Flow != "" {
		q.Set("flow", n.Flow)
	}
	return "vless://" + n.UUID + "@" + address + "?" + q.Encode() + fragment
}

func defaultProxyString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func singBoxProxyConfig(nodes []ProxyNode) map[string]any {
	inbounds := make([]any, 0, len(nodes))
	for _, n := range nodes {
		if n.Profile == proxyProfileXray {
			continue
		}
		if n.Profile == proxyProfileHysteria2 {
			inbound := map[string]any{
				"type": "hysteria2", "tag": "cfm-" + n.ID, "listen": "::", "listen_port": n.Port,
				"users":   []any{map[string]string{"name": n.ID, "password": n.Password}},
				"up_mbps": n.UpMbps, "down_mbps": n.DownMbps,
				"tls": map[string]any{"enabled": true, "server_name": n.SNI, "certificate_path": n.CertificatePath, "key_path": n.KeyPath},
			}
			if n.ObfsPassword != "" {
				inbound["obfs"] = map[string]string{"type": "salamander", "password": n.ObfsPassword}
			}
			inbounds = append(inbounds, inbound)
			continue
		}
		protocol := "vless"
		user := map[string]string{"name": n.ID, "uuid": n.UUID, "flow": "xtls-rprx-vision"}
		if n.Profile == proxyProfileAnyTLS {
			protocol = "anytls"
			user = map[string]string{"name": n.ID, "password": n.Password}
		}
		target, portText, _ := net.SplitHostPort(defaultProxyString(n.RealityTarget, net.JoinHostPort(n.SNI, "443")))
		port, _ := strconv.Atoi(portText)
		inbound := map[string]any{
			"type": protocol, "tag": "cfm-" + n.ID, "listen": "::", "listen_port": n.Port, "users": []any{user},
			"tls": map[string]any{"enabled": true, "server_name": n.SNI, "reality": map[string]any{
				"enabled": true, "handshake": map[string]any{"server": target, "server_port": port}, "private_key": n.PrivateKey, "short_id": []string{n.ShortID},
			}},
		}
		// sing-box only supports one inbound name, validated to equal SNI.
		if n.Profile == proxyProfileAnyTLS && len(n.PaddingScheme) > 0 {
			inbound["padding_scheme"] = n.PaddingScheme
		}
		inbounds = append(inbounds, inbound)
	}
	return map[string]any{"log": map[string]any{"level": "warn"}, "inbounds": inbounds, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
}

func xrayProxyConfig(nodes []ProxyNode) map[string]any {
	inbounds := make([]any, 0, len(nodes))
	for _, n := range nodes {
		if n.Profile != proxyProfileXray {
			continue
		}
		names := n.ServerNames
		if len(names) == 0 {
			names = []string{n.SNI}
		}
		transport := defaultProxyString(n.Transport, "xhttp")
		client := map[string]string{"id": n.UUID}
		stream := map[string]any{
			"network": transport, "security": "reality",
			"realitySettings": map[string]any{"target": defaultProxyString(n.RealityTarget, net.JoinHostPort(n.SNI, "443")), "serverNames": names, "privateKey": n.PrivateKey, "shortIds": []string{n.ShortID}},
		}
		if transport == "xhttp" {
			stream["xhttpSettings"] = map[string]any{"path": defaultProxyString(n.XHTTPPath, xhttpPath), "mode": defaultProxyString(n.XHTTPMode, xhttpMode), "extra": map[string]string{"xPaddingBytes": defaultProxyString(n.XHTTPPadding, xhttpPadding)}}
			if n.Flow != "" {
				client["flow"] = n.Flow
			}
		} else if n.Flow != "" {
			client["flow"] = n.Flow
		}
		inbounds = append(inbounds, map[string]any{
			"protocol": "vless", "tag": "cfm-" + n.ID, "listen": "::", "port": n.Port,
			"settings":       map[string]any{"clients": []any{client}, "decryption": n.Decryption},
			"streamSettings": stream,
		})
	}
	return map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": inbounds, "outbounds": []any{map[string]any{"protocol": "freedom", "tag": "direct"}}}
}

func (m *proxyNodeManager) xrayEncryption(ctx context.Context) (string, string, error) {
	const serverPrefix = "mlkem768x25519plus.native.600s."
	const clientPrefix = "mlkem768x25519plus.native.0rtt."
	invalid := errors.New("Xray VLESS Encryption 材料生成失败")
	output, err := m.run(ctx, m.xrayPath, "vlessenc")
	if err != nil || len(output) > 16<<10 {
		return "", "", invalid
	}
	// The first block is X25519 authentication. Ignore the separate ML-KEM example.
	_, block, ok := strings.Cut(string(output), "Authentication: X25519, not Post-Quantum")
	if !ok {
		return "", "", invalid
	}
	block, _, _ = strings.Cut(block, "Authentication:")
	var decryption, encryption string
	for line := range strings.SplitSeq(block, "\n") {
		field, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch field {
		case `"decryption"`:
			if decryption != "" || json.Unmarshal([]byte(value), &decryption) != nil {
				return "", "", invalid
			}
		case `"encryption"`:
			if encryption != "" || json.Unmarshal([]byte(value), &encryption) != nil {
				return "", "", invalid
			}
		}
	}
	private, hasPrivate := strings.CutPrefix(decryption, serverPrefix)
	public, hasPublic := strings.CutPrefix(encryption, clientPrefix)
	if !hasPrivate || !hasPublic || len(private) != 43 || len(public) != 43 || len(encryption) > 200 {
		return "", "", invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(private)
	if err != nil {
		return "", "", invalid
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) != public {
		return "", "", invalid
	}
	return decryption, encryption, nil
}
