package cfprobe

import (
	"errors"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ProxyParameters contains optional overrides. Omitted fields use profile defaults.
type ProxyParameters struct {
	RealityTarget            string   `json:"dest,omitempty"`
	ServerNames              []string `json:"server_names,omitempty"`
	Fingerprint              string   `json:"fingerprint,omitempty"`
	Transport                string   `json:"transport,omitempty"`
	Flow                     string   `json:"flow,omitempty"`
	XHTTPPath                string   `json:"path,omitempty"`
	XHTTPMode                string   `json:"mode,omitempty"`
	XHTTPPadding             string   `json:"padding,omitempty"`
	PaddingScheme            []string `json:"padding_scheme,omitempty"`
	MinIdleSession           int      `json:"min_idle_session,omitempty"`
	IdleSessionCheckInterval string   `json:"idle_session_check_interval,omitempty"`
	IdleSessionTimeout       string   `json:"idle_session_timeout,omitempty"`
	UpMbps                   int      `json:"up_mbps,omitempty"`
	DownMbps                 int      `json:"down_mbps,omitempty"`
	ObfsPassword             string   `json:"obfs_password,omitempty"`
	CertificatePath          string   `json:"certificate_path,omitempty"`
	KeyPath                  string   `json:"key_path,omitempty"`
}

var (
	proxyDNSLabel  = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	proxyXHTTPPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]{0,127}$`)
	proxyDecimal   = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})$`)
)

func proxyParameterHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if !proxyDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func proxyParameterInt(s string, min, max int) (int, bool) {
	if !proxyDecimal.MatchString(s) {
		return 0, false
	}
	n, _ := strconv.Atoi(s)
	return n, n >= min && n <= max
}

func proxyPaddingRange(s string, min, max int) bool {
	lo, hi, ok := strings.Cut(s, "-")
	n, valid := proxyParameterInt(lo, min, max)
	if !valid {
		return false
	}
	if !ok {
		return true
	}
	_, valid = proxyParameterInt(hi, n, max)
	return valid
}

func validProxyPaddingScheme(scheme []string) bool {
	if len(scheme) == 0 {
		return true
	}
	stop, ok := strings.CutPrefix(scheme[0], "stop=")
	if !ok {
		return false
	}
	count, ok := proxyParameterInt(stop, 1, 16)
	if !ok || len(scheme) != count+1 {
		return false
	}
	for i, line := range scheme[1:] {
		if len(line) > 64 {
			return false
		}
		index, ranges, ok := strings.Cut(line, "=")
		if !ok || index != strconv.Itoa(i) {
			return false
		}
		for position, part := range strings.Split(ranges, ",") {
			if part == "c" && position > 0 {
				continue
			}
			if !strings.Contains(part, "-") || !proxyPaddingRange(part, 0, 1500) {
				return false
			}
		}
	}
	return true
}

func (p ProxyParameters) present() bool {
	return p.hasReality() || p.Transport != "" || p.Flow != "" || p.hasXHTTP() || p.hasAnyTLS() || p.hasHysteria2()
}

func (p ProxyParameters) hasReality() bool {
	return p.RealityTarget != "" || len(p.ServerNames) > 0 || p.Fingerprint != ""
}

func (p ProxyParameters) hasHysteria2() bool {
	return p.UpMbps != 0 || p.DownMbps != 0 || p.ObfsPassword != "" || p.CertificatePath != "" || p.KeyPath != ""
}

func (p ProxyParameters) hasXHTTP() bool {
	return p.XHTTPPath != "" || p.XHTTPMode != "" || p.XHTTPPadding != ""
}

func (p ProxyParameters) hasAnyTLS() bool {
	return len(p.PaddingScheme) > 0 || p.MinIdleSession != 0 || p.IdleSessionCheckInterval != "" || p.IdleSessionTimeout != ""
}

func (p ProxyParameters) validate(profile, sni string) error {
	if (profile == "" && p.present()) ||
		(profile != proxyProfileXray && (p.hasXHTTP() || p.Transport != "" || p.Flow != "")) ||
		(profile != proxyProfileAnyTLS && p.hasAnyTLS()) ||
		(profile != proxyProfileHysteria2 && p.hasHysteria2()) ||
		(profile == proxyProfileHysteria2 && p.hasReality()) {
		return errors.New("protocol parameters do not match proxy profile")
	}
	if p.Transport == "" {
		if p.Flow != "" {
			return errors.New("invalid flow")
		}
	} else if p.Transport == "raw" {
		if p.Flow != "" && p.Flow != "xtls-rprx-vision" {
			return errors.New("invalid flow")
		}
		if p.hasXHTTP() {
			return errors.New("xhttp parameters require xhttp transport")
		}
	} else if p.Transport == "xhttp" {
		if p.Flow != "" && p.Flow != "xtls-rprx-vision" {
			return errors.New("invalid flow")
		}
	} else {
		return errors.New("invalid transport")
	}
	if p.RealityTarget != "" {
		host, port, err := net.SplitHostPort(p.RealityTarget)
		_, validPort := proxyParameterInt(port, 1, 65535)
		if err != nil || !validPort || !proxyParameterHost(host) || net.JoinHostPort(host, port) != p.RealityTarget {
			return errors.New("invalid dest")
		}
	}
	if len(p.ServerNames) > 0 {
		if len(p.ServerNames) > 4 || (profile == proxyProfileAnyTLS && len(p.ServerNames) != 1) || !slices.Contains(p.ServerNames, sni) {
			return errors.New("invalid server_names")
		}
		seen := map[string]bool{}
		for _, name := range p.ServerNames {
			if name != strings.ToLower(name) || !proxyParameterHost(name) || seen[name] {
				return errors.New("invalid server_names")
			}
			seen[name] = true
		}
	}
	switch p.Fingerprint {
	case "", "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized":
	default:
		return errors.New("invalid fingerprint")
	}
	if p.XHTTPPath != "" && p.XHTTPPath != "auto" && !proxyXHTTPPath.MatchString(p.XHTTPPath) {
		return errors.New("invalid path")
	}
	switch p.XHTTPMode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
	default:
		return errors.New("invalid mode")
	}
	if p.XHTTPPadding != "" && !proxyPaddingRange(p.XHTTPPadding, 1, 4096) {
		return errors.New("invalid padding")
	}
	if !validProxyPaddingScheme(p.PaddingScheme) {
		return errors.New("invalid padding_scheme")
	}
	if p.MinIdleSession < 0 || p.MinIdleSession > 64 {
		return errors.New("invalid min_idle_session")
	}
	for _, duration := range []string{p.IdleSessionCheckInterval, p.IdleSessionTimeout} {
		if duration == "" {
			continue
		}
		seconds, suffix := strings.CutSuffix(duration, "s")
		if _, ok := proxyParameterInt(seconds, 1, 600); !suffix || !ok {
			return errors.New("invalid AnyTLS idle session duration")
		}
	}
	return nil
}
