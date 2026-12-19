package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
)

func TestUserAgentJSONTypeFallback(t *testing.T) {
	for _, value := range []string{"[]", "{}", "123", "true"} {
		h := HttpConfiguration{UserAgent: "old"}
		input := `{"userAgent":` + value + `,"userAgentHostnameEnabled":"false","userAgentApplicationName":[],"readTimeout":4000}`
		if err := json.Unmarshal([]byte(input), &h); err != nil {
			t.Fatal(err)
		}
		if h.UserAgent != "" || h.UserAgentApplicationName != "" || h.UserAgentHostnameEnabled == nil || *h.UserAgentHostnameEnabled || h.ReadTimeout != 4000 {
			t.Fatal("invalid diagnostic settings were not isolated")
		}
	}
	for _, field := range []string{"unsafeIgnoreSslCert", "readTimeout"} {
		if json.Unmarshal([]byte(`{"userAgent":{},"`+field+`":[]}`), &HttpConfiguration{}) == nil {
			t.Fatal("must reject invalid " + field)
		}
	}
}

func TestParityFailureModes(t *testing.T) {
	for _, tt := range []struct {
		mode  enums.FailureMode
		stale enums.StaleValueBehavior
		want  enums.FailureMode
		bad   bool
	}{
		{"", "", enums.FailureModeLenient, false}, {"STRICT", "", "STRICT", false}, {"LENIENT", "", "LENIENT", false},
		{"FAIL_FAST", "", "STRICT", false}, {"FAIL_CLOSED", "", "STRICT", false}, {"FAIL_OPEN", "", "LENIENT", false},
		{"", "BLOCK", "STRICT", false}, {"", "ALLOW", "LENIENT", false}, {"", "REFRESH", "LENIENT", false},
		{"STRICT", "BLOCK", "STRICT", false}, {"LENIENT", "REFRESH", "LENIENT", false},
		{"STRICT", "ALLOW", "", true}, {"LENIENT", "BLOCK", "", true}, {"unknown", "", "", true}, {"", "unknown", "", true},
	} {
		t.Run(string(tt.mode)+string(tt.stale), func(t *testing.T) {
			c := validBaseConfig()
			c.FailureMode = tt.mode
			c.StaleValueBehavior = tt.stale
			got, err := c.EffectiveFailureMode()
			if (err != nil) != tt.bad || !tt.bad && got != tt.want {
				t.Fatalf("mode=%q err=%v", got, err)
			}
			if err = NewConfigValidator().Validate(c); (err != nil) != tt.bad {
				t.Fatalf("validator policy mismatch %v", err)
			}
		})
	}
}
func TestParityScopeAndSources(t *testing.T) {
	for _, scope := range []string{"", " ", "\n\t", "a|read b|read"} {
		c := validBaseConfig()
		c.Scope = scope
		if NewConfigValidator().Validate(c) == nil {
			t.Fatalf("scope %q accepted", scope)
		}
	}
	c := validBaseConfig()
	c.Scope = " a|write\ta|read a|read "
	if err := NewConfigValidator().Validate(c); err != nil || c.Scope != "a|read a|write" {
		t.Fatal(c.Scope, err)
	}
	c.AuthnConfiguration.AuthnMethod = enums.TokenAuthnMethodPlugin
	c.AuthnConfiguration.PluginName = "generic"
	if err := NewConfigValidator().Validate(c); err != nil {
		t.Fatal(err)
	}
	for _, method := range []enums.TokenAuthnMethod{enums.TokenAuthnMethodOidc, enums.TokenAuthnMethodPkcs7} {
		c.AuthnConfiguration.AuthnMethod = method
		c.AuthnConfiguration.ApplicationFederatedCredentialName = "federation"
		c.AuthnConfiguration.ClientDeployEnvironment = "CUSTOM"
		if NewConfigValidator().Validate(c) == nil {
			t.Fatal("default source not validated")
		}
		if err := NewConfigValidator().ValidateWithSources(c, method == enums.TokenAuthnMethodOidc, method == enums.TokenAuthnMethodPkcs7); err != nil {
			t.Fatal(err)
		}
		c.AuthnConfiguration.ApplicationFederatedCredentialName = ""
		if NewConfigValidator().ValidateWithSources(c, true, true) == nil {
			t.Fatal("missing federation accepted")
		}
	}
}
func TestParityHTTPMetadataClone(t *testing.T) {
	var h HttpConfiguration
	raw := `{"connectTimeout":2000,"readTimeout":60000,"unsafeIgnoreSSLCert":true,"userAgent":"custom/1.0","userAgentHostnameEnabled":false,"userAgentHostname":"host","userAgentApplicationName":"app","userAgentApplicationVersion":"1","userAgentDeploymentEnvironment":"test"}`
	if err := json.Unmarshal([]byte(raw), &h); err != nil {
		t.Fatal(err)
	}
	if h.UserAgent != "custom/1.0" || h.UserAgentHostnameEnabled == nil || *h.UserAgentHostnameEnabled || !h.UnsafeIgnoreSSLCert || h.UserAgentApplicationVersion != "1" {
		t.Fatalf("lost fields %#v", h)
	}
	c := validBaseConfig()
	c.HttpConfiguration = &h
	clone := c.Clone()
	clone.HttpConfiguration.UserAgent = "mutated/2.0"
	*clone.HttpConfiguration.UserAgentHostnameEnabled = true
	clone.AuthnConfiguration.PluginName = "other"
	if h.UserAgent != "custom/1.0" || *c.HttpConfiguration.UserAgentHostnameEnabled || c.AuthnConfiguration.PluginName != "" {
		t.Fatal("clone aliases source")
	}
	if (*IDaaSClientConfig)(nil).Clone() != nil {
		t.Fatal("nil clone")
	}
	for _, v := range []string{"bad\r\nheader", "bad\x00", "中文"} {
		h.UserAgentHostname = v
		if ValidateUserAgentConfiguration(&h) == nil {
			t.Fatal("illegal UA accepted")
		}
	}
	// ConfigValidator must remain non-blocking for malformed UA metadata or override.
	nonBlocking := validBaseConfig()
	nonBlocking.HttpConfiguration = &HttpConfiguration{
		UserAgent:                "bad\r\noverride",
		UserAgentHostname:        "bad\r\nhost",
		UserAgentApplicationName: "中文",
	}
	if err := NewConfigValidator().Validate(nonBlocking); err != nil {
		t.Fatalf("ConfigValidator should not block malformed UA metadata: %v", err)
	}
}

func TestStandaloneExchangeValidation(t *testing.T) {
	v := NewConfigValidator()
	if v.ValidateTokenExchange(nil) == nil {
		t.Fatal("nil accepted")
	}
	c := &IDaaSClientConfig{TokenEndpoint: "https://token.test"}
	if e := v.ValidateTokenExchange(c); e != nil {
		t.Fatal("unused identity fields required", e)
	}
}

func TestUserAgentLengthBoundaries(t *testing.T) {
	if e := ValidateUserAgentConfiguration(&HttpConfiguration{UserAgentApplicationName: strings.Repeat("a", 256)}); e != nil {
		t.Fatal(e)
	}
	if e := ValidateUserAgentConfiguration(&HttpConfiguration{UserAgentApplicationName: strings.Repeat("a", 257)}); e == nil {
		t.Fatal("oversize field accepted")
	}
	if e := ValidateUserAgentValue(strings.Repeat("a", 2048)); e != nil {
		t.Fatal(e)
	}
	for _, value := range []string{strings.Repeat("a", 2049), "bad\r\nheader", "bad\x7f"} {
		if ValidateUserAgentValue(value) == nil {
			t.Fatal("invalid final UA accepted")
		}
	}
}
