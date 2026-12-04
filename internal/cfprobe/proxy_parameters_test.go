package cfprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestProxyCustomAnyTLSCredentials(t *testing.T) {
	m := testProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) { return nil, nil }, func(context.Context, string) error { return nil })
	raw := `{"id":"create","node_id":"edge","action":"node.create","profile":"anytls-reality","name":"edge","host":"proxy.example.com","port":2443,"sni":"example.com","password":"a custom@secret:/?","short_id":"aabb"}`
	result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	if err != nil || !result.Success || result.Node == nil {
		t.Fatalf("node creation failed: %v", err)
	}
	share, err := url.Parse(result.Node.ShareURL)
	if err != nil || share.User.Username() != "a custom@secret:/?" || share.Query().Get("sid") != "aabb" {
		t.Fatal("configured credentials did not reach share link")
	}
}

func TestProxyTypedParameters(t *testing.T) {
	for _, tc := range []struct {
		profile, binary       string
		params, query, config string
	}{
		{testXray, "CFM_TEST_XRAY", `"dest":"cdn.example.com:8443","server_names":["example.com","alt.example.com"],"fingerprint":"firefox","path":"/proxy/v2","mode":"stream-up","padding":"40-90"`, `{"fp":"firefox","path":"/proxy/v2","mode":"stream-up","extra":"{\"xPaddingBytes\":\"40-90\"}"}`, `{"streamSettings":{"realitySettings":{"target":"cdn.example.com:8443","serverNames":["example.com","alt.example.com"]},"xhttpSettings":{"path":"/proxy/v2","mode":"stream-up","extra":{"xPaddingBytes":"40-90"}}}}`},
		{testAnyTLS, "CFM_TEST_SING_BOX", `"dest":"[2001:db8::2]:8443","server_names":["example.com"],"fingerprint":"safari","padding_scheme":["stop=2","0=20-30","1=50-80"],"min_idle_session":3,"idle_session_check_interval":"20s","idle_session_timeout":"45s"`, `{"fp":"safari","min_idle_session":"3","idle_session_check_interval":"20s","idle_session_timeout":"45s"}`, `{"padding_scheme":["stop=2","0=20-30","1=50-80"],"tls":{"server_name":"example.com","reality":{"handshake":{"server":"2001:db8::2","server_port":8443}}}}`},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			var checkCount int
			m := testProxyNodeManager(t.TempDir(), func(ctx context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "vlessenc" && os.Getenv(tc.binary) == "" {
					return []byte("Authentication: X25519, not Post-Quantum\n\"decryption\": \"mlkem768x25519plus.native.600s.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n\"encryption\": \"mlkem768x25519plus.native.0rtt.L-V9o0fNYkMVKNqsX7spBzD_9oSvxM_C7ZCZX1jLO3Q\"\n"), nil
				}
				if args[0] != "vlessenc" {
					checkCount++
				}
				if binary := os.Getenv(tc.binary); binary != "" {
					return exec.CommandContext(ctx, binary, args...).CombinedOutput()
				}
				return nil, nil
			}, func(context.Context, string) error { return nil })
			create := `{"id":"create","node_id":"node","action":"node.create","profile":"` + tc.profile + `","name":"edge","host":"2001:db8::1","port":2443,"sni":"example.com",` + tc.params + `}`
			result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(create)))
			if err != nil || !result.Success {
				t.Fatalf("task failed: %v %+v", err, result)
			}
			_, _, path := m.coreFiles(tc.profile == testXray)
			cfg, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct{ Inbounds []map[string]any }
			if err := json.Unmarshal(cfg, &doc); err != nil || len(doc.Inbounds) != 1 {
				t.Fatal("expected one inbound", err)
			}
			var wantConfig, wantParams map[string]any
			for _, item := range []struct {
				raw  string
				dest *map[string]any
			}{{tc.config, &wantConfig}, {"{" + tc.params + "}", &wantParams}} {
				if err := json.Unmarshal([]byte(item.raw), item.dest); err != nil {
					t.Fatal(err)
				}
			}
			assertProxySubset(t, doc.Inbounds[0], wantConfig)
			for _, key := range []string{"min_idle_session", "idle_session_check_interval", "idle_session_timeout"} {
				if _, ok := doc.Inbounds[0][key]; ok {
					t.Errorf("client-only field %s in server config", key)
				}
			}
			data, err := json.Marshal(result.Node)
			if err != nil {
				t.Fatal(err)
			}
			var node map[string]any
			if err := json.Unmarshal(data, &node); err != nil {
				t.Fatal(err)
			}
			assertProxySubset(t, node, wantParams)
			if node["private_key"] != nil || node["decryption"] != nil {
				t.Fatal("server secrets in result")
			}
			share, err := url.Parse(result.Node.ShareURL)
			if err != nil {
				t.Fatal(err)
			}
			q := share.Query()
			var wantQuery map[string]string
			if err := json.Unmarshal([]byte(tc.query), &wantQuery); err != nil {
				t.Fatal(err)
			}
			for k, v := range wantQuery {
				if q.Get(k) != v {
					t.Errorf("query %s = %q, want %q", k, q.Get(k), v)
				}
			}
			for _, k := range []string{"dest", "server_names", "padding_scheme", "private_key", "decryption"} {
				if q.Has(k) {
					t.Errorf("server field %s in share URI", k)
				}
			}
			if err := m.acknowledge("create"); err != nil {
				t.Fatal(err)
			}
			update := wireTask(t, "node.update", "update", 2444, "profile", tc.profile)
			update.NodeID = "node"
			updated := runWireTask(t, m, update)
			for k := range wantParams {
				if _, ok := updated[k]; ok {
					t.Errorf("omitted update field %s did not reset", k)
				}
			}
			if checkCount != 2 {
				t.Errorf("config checks = %d, want 2", checkCount)
			}
		})
	}
}

func assertProxySubset(t *testing.T, got, want map[string]any) {
	t.Helper()
	for key, expected := range want {
		if nested, ok := expected.(map[string]any); ok {
			child, ok := got[key].(map[string]any)
			if !ok {
				t.Errorf("missing config object %s", key)
				continue
			}
			assertProxySubset(t, child, nested)
		} else if !reflect.DeepEqual(got[key], expected) {
			t.Errorf("%s = %v, want %v", key, got[key], expected)
		}
	}
}

func TestProxyTypedParametersRejectInvalidTasks(t *testing.T) {
	for _, tc := range []struct{ profile, fields string }{
		{testXray, `"dest":"/tmp/socket"`}, {testXray, `"dest":"evil.example:0"`}, {testXray, `"dest":"https://example.com:443"`},
		{testXray, `"server_names":["alt.example.com"]`}, {testXray, `"server_names":["example.com","*.example.com"]`}, {testAnyTLS, `"server_names":["example.com","alt.example.com"]`},
		{testXray, `"fingerprint":"invented"`}, {testXray, `"mode":"packet"`}, {testXray, `"path":"/x?inject=true"`}, {testXray, `"path":"/` + strings.Repeat("a", 128) + `"`}, {testXray, `"padding":"100-50"`},
		{testXray, `"padding_scheme":["stop=2","0=20-30"]`}, {testAnyTLS, `"mode":"auto"`}, {"", `"fingerprint":"firefox"`},
		{testAnyTLS, `"padding_scheme":["stop=2","0=20-30","0=50-80"]`}, {testAnyTLS, `"padding_scheme":["stop=2","0=20-30\n1=40-50"]`}, {testAnyTLS, `"padding_scheme":["stop=2","0=20-30000"]`},
		{testAnyTLS, `"min_idle_session":65`}, {testAnyTLS, `"idle_session_check_interval":"5ms"`}, {testAnyTLS, `"idle_session_timeout":"601s"`}, {testAnyTLS, `"min_idle_session":"3"`}, {testAnyTLS, `"config":{"inbounds":[]}`},
	} {
		t.Run(tc.fields, func(t *testing.T) {
			m := testProxyNodeManager(t.TempDir(), func(context.Context, string, ...string) ([]byte, error) {
				t.Error("invalid task ran core")
				return nil, nil
			}, func(context.Context, string) error { t.Error("invalid task reached service"); return nil })
			raw := `{"id":"task","node_id":"node","action":"node.create","profile":"` + tc.profile + `","name":"edge","host":"example.org","port":2443,"sni":"example.com",` + tc.fields + `}`
			result, err := m.applyEncodedTask(base64.RawURLEncoding.EncodeToString([]byte(raw)))
			if err == nil && result.Success {
				t.Fatal("invalid task accepted")
			}
		})
	}
}
