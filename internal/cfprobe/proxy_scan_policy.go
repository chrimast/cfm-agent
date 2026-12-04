package cfprobe

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Cloudflare's public CDN prefixes (cloudflare.com/ips), supplemented by ASN and response headers.
var proxyRealityCloudflare = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, cidr := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	return prefixes
}()

func proxyRealityNamePolicy(name string) string {
	for _, suffix := range []string{"cn", "xn--fiqs8s", "xn--fiqz9s", "qq.com", "baidu.com", "bilibili.com"} {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return "china_site"
		}
	}
	return ""
}

var proxyRealityGeoClient = &http.Client{
	Transport:     &http.Transport{MaxIdleConnsPerHost: 8, MaxResponseHeaderBytes: 16 << 10},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func proxyRealityIPPolicy(ctx context.Context, ip net.IP) string {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return "ip_policy_unavailable"
	}
	addr = addr.Unmap()
	for _, prefix := range proxyRealityCloudflare {
		if prefix.Contains(addr) {
			return "cloudflare_cdn"
		}
	}
	// Send only the public destination IP. Fail closed on lookup failures.
	return proxyRealityGeoPolicy(ctx, proxyRealityGeoClient, "https://ipwho.is/"+addr.String()+"?fields=success,country_code,connection.asn")
}

func proxyRealityGeoPolicy(ctx context.Context, client *http.Client, endpoint string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "ip_policy_unavailable"
	}
	resp, err := client.Do(req)
	if err != nil {
		return "ip_policy_unavailable"
	}
	defer resp.Body.Close()
	var location struct {
		Success    bool   `json:"success"`
		Country    string `json:"country_code"`
		Connection struct {
			ASN int `json:"asn"`
		} `json:"connection"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&location) != nil || !location.Success || len(location.Country) != 2 || location.Connection.ASN <= 0 {
		return "ip_policy_unavailable"
	}
	if location.Connection.ASN == 13335 || location.Connection.ASN == 209242 {
		return "cloudflare_cdn"
	}
	if location.Country == "CN" {
		return "china_site"
	}
	return ""
}
