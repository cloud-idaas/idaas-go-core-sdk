package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func boolPtr(v bool) *bool {
	return &v
}

func strPtr(v string) *string {
	return &v
}

func TestProxyConfiguration_ProxyFields_DefaultsAndJSON(t *testing.T) {
	def := new(ProxyConfiguration)
	if def.UseEnvProxy != nil || def.UseHttpsProxy != nil || def.HttpsProxy != nil {
		t.Fatalf("DefaultProxyConfiguration proxy fields must default to nil, got %+v", def)
	}
	if def.AllowsProxyEnvFallback() {
		t.Fatal("DefaultProxyConfiguration must not enable AllowsProxyEnvFallback")
	}

	var cfg ProxyConfiguration
	payload := `{"useEnvProxy": true, "useHttpsProxy": true, "httpsProxy": " http://user:proxy-secret@proxy.example.invalid:3128 ", "noProxy": " pam1.invalid,pam2.invalid "}`
	if err := json.Unmarshal([]byte(payload), &cfg); err != nil {
		t.Fatalf("unexpected unmarshal error: %v", err)
	}
	if cfg.UseEnvProxy == nil || !*cfg.UseEnvProxy {
		t.Fatal("expected UseEnvProxy to be true")
	}
	if cfg.UseHttpsProxy == nil || !*cfg.UseHttpsProxy {
		t.Fatal("expected UseHttpsProxy to be true")
	}
	if cfg.HttpsProxy == nil || *cfg.HttpsProxy != "http://user:proxy-secret@proxy.example.invalid:3128" {
		t.Fatalf("unexpected trimmed HttpsProxy: %v", cfg.HttpsProxy)
	}
	if !cfg.AllowsProxyEnvFallback() {
		t.Fatal("JSON unmarshal with file proxy fields must enable AllowsProxyEnvFallback")
	}
	if strings.Contains(cfg.String(), "proxy-secret") {
		t.Fatalf("ProxyConfiguration.String leaked proxy credential: %s", cfg.String())
	}

	raw, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatalf("unexpected marshal error: %v", err)
	}
	var roundtrip ProxyConfiguration
	if err := json.Unmarshal(raw, &roundtrip); err != nil {
		t.Fatalf("unexpected roundtrip unmarshal error: %v", err)
	}
	if roundtrip.UseEnvProxy == nil || !*roundtrip.UseEnvProxy ||
		roundtrip.UseHttpsProxy == nil || !*roundtrip.UseHttpsProxy ||
		roundtrip.HttpsProxy == nil || *roundtrip.HttpsProxy != *cfg.HttpsProxy ||
		!roundtrip.AllowsProxyEnvFallback() {
		t.Fatalf("roundtrip mismatch: %+v", roundtrip)
	}

	clientCfg := &cfg
	cloned := clientCfg.Clone()
	if cloned == nil || cloned.UseEnvProxy == nil || !*cloned.UseEnvProxy ||
		cloned.UseHttpsProxy == nil || !*cloned.UseHttpsProxy ||
		cloned.HttpsProxy == nil ||
		!cloned.AllowsProxyEnvFallback() {
		t.Fatal("Clone must preserve all proxy fields")
	}
	*cloned.UseEnvProxy = false
	*cloned.UseHttpsProxy = false
	*cloned.HttpsProxy = "http://other.invalid:3128"
	if !*clientCfg.UseEnvProxy || !*clientCfg.UseHttpsProxy ||
		*clientCfg.HttpsProxy != "http://user:proxy-secret@proxy.example.invalid:3128" {
		t.Fatal("mutating cloned ProxyConfiguration must not affect original")
	}
}

func TestProxyConfiguration_ProxyFields_RejectInvalidTypesAndKnowKeys(t *testing.T) {
	for _, payload := range []string{
		`{"useEnvProxy": "false"}`,
		`{"useEnvProxy": 1}`,
		`{"useEnvProxy": null}`,
		`{"useEnvProxy": {}}`,
		`{"useHttpsProxy": "false"}`,
		`{"useHttpsProxy": 1}`,
		`{"httpsProxy": 123}`,
		`{"httpsProxy": true}`,
	} {
		var cfg ProxyConfiguration
		if err := json.Unmarshal([]byte(payload), &cfg); err == nil {
			t.Errorf("expected error for invalid proxy payload %s", payload)
		}
	}

	var nullOptCfg ProxyConfiguration
	if err := json.Unmarshal([]byte(`{"useHttpsProxy": null, "httpsProxy": null, "noProxy": null}`), &nullOptCfg); err != nil {
		t.Fatalf("null optional file proxy fields should clear cleanly: %v", err)
	}
	if nullOptCfg.UseHttpsProxy != nil || nullOptCfg.HttpsProxy != nil || nullOptCfg.AllowsProxyEnvFallback() {
		t.Fatalf("expected nil optional proxy fields without env fallback, got %+v", nullOptCfg)
	}

	for _, key := range []string{"useEnvProxy", "useHttpsProxy", "httpsProxy"} {
		if _, ok := knownHttpConfigKeys[key]; !ok {
			t.Errorf("knownHttpConfigKeys missing %q", key)
		}
	}

	var nilCfg *ProxyConfiguration
	if nilCfg.Clone() != nil || nilCfg.String() != "<nil>" {
		t.Fatal("nil receiver behavior mismatch")
	}
}

func TestConfigReaderLoadsHTTPAndProxyFromSameFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(path, []byte(`{"httpConfiguration":{"readTimeout":321,"useHttpsProxy":true,"httpsProxy":"http://proxy.invalid:3128"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, proxy, err := NewConfigReader().LoadWithPriorityWithProxy(path)
	if err != nil || cfg.HttpConfiguration.ReadTimeout != 321 || proxy.UseHttpsProxy == nil || !*proxy.UseHttpsProxy || proxy.HttpsProxy == nil || *proxy.HttpsProxy != "http://proxy.invalid:3128" {
		t.Fatalf("文件配置未完整解析：%v", err)
	}
}
