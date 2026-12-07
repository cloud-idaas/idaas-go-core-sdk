package http

import (
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
)

var errInvalidProxyConfig = stderrors.New("invalid proxy configuration")

// ResolvedProxyConfig holds the effective HTTPS proxy routing settings resolved
// during client initialization.
type ResolvedProxyConfig struct {
	UseHttpsProxy bool
	HttpsProxy    string
}

func lookupProxyEnv(name string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	lowerName := strings.ToLower(name)
	if lowerName != name {
		if lowerValue, ok := os.LookupEnv(lowerName); ok {
			logger.Default().Warn(
				context.Background(),
				fmt.Sprintf("Using lowercase proxy environment variable %s, prefer %s", lowerName, name),
				"event", "http.proxy.lowercaseEnvVar",
				"env", lowerName,
				"preferredEnv", name,
			)
			return lowerValue
		}
	}
	return ""
}

func parseEnvironmentProxyURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errInvalidProxyConfig
	}
	if (!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) ||
		parsed.Hostname() == "" || strings.ContainsAny(raw, "\r\n") {
		return nil, errInvalidProxyConfig
	}
	return parsed, nil
}

// ResolveProxyConfig resolves HTTPS proxy routing from explicit settings first,
// then JSON file fallback / useEnvProxy, and finally IDAAS_USE_HTTPS_PROXY / HTTPS_PROXY.
func ResolveProxyConfig(cfg *config.ProxyConfiguration) (ResolvedProxyConfig, error) {
	var useEnvProxy *bool
	if cfg != nil {
		if cfg.UseHttpsProxy != nil || cfg.HttpsProxy != nil {
			if cfg.UseHttpsProxy != nil && *cfg.UseHttpsProxy {
				httpsProxy := ""
				if cfg.HttpsProxy != nil {
					httpsProxy = strings.TrimSpace(*cfg.HttpsProxy)
				}
				if httpsProxy == "" {
					return ResolvedProxyConfig{UseHttpsProxy: false}, nil
				}
				return ResolvedProxyConfig{
					UseHttpsProxy: true,
					HttpsProxy:    httpsProxy,
				}, nil
			}
			if !cfg.AllowsProxyEnvFallback() {
				return ResolvedProxyConfig{UseHttpsProxy: false}, nil
			}
		} else {
			useEnvProxy = cfg.UseEnvProxy
		}
	}

	if useEnvProxy != nil {
		if !*useEnvProxy {
			return ResolvedProxyConfig{UseHttpsProxy: false}, nil
		}
	} else {
		enabled := strings.ToLower(strings.TrimSpace(lookupProxyEnv("IDAAS_USE_HTTPS_PROXY")))
		if enabled == "" || enabled == "false" {
			return ResolvedProxyConfig{UseHttpsProxy: false}, nil
		}
		if enabled != "true" {
			return ResolvedProxyConfig{}, errors.NewConfigError(constants.InvalidProxyConfiguration, "IDAAS_USE_HTTPS_PROXY must be true or false", nil)
		}
	}

	httpsProxy := strings.TrimSpace(lookupProxyEnv("HTTPS_PROXY"))
	if httpsProxy == "" {
		return ResolvedProxyConfig{UseHttpsProxy: false}, nil
	}
	// 环境变量兼容常见的 host:port 写法，显式配置仍要求 HTTP(S) URL。
	if !strings.Contains(httpsProxy, "://") {
		if _, _, err := net.SplitHostPort(httpsProxy); err == nil {
			httpsProxy = "http://" + httpsProxy
		}
	}
	return ResolvedProxyConfig{
		UseHttpsProxy: true,
		HttpsProxy:    httpsProxy,
	}, nil
}

func newProxyFuncFromResolved(resolved ResolvedProxyConfig, resolveErr error) (func(*http.Request) (*url.URL, error), error) {
	var proxyURL *url.URL
	parseErr := resolveErr
	if parseErr == nil {
		if !resolved.UseHttpsProxy || resolved.HttpsProxy == "" {
			return nil, nil
		}
		proxyURL, parseErr = parseEnvironmentProxyURL(resolved.HttpsProxy)
	}
	return func(req *http.Request) (*url.URL, error) {
		if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
			return nil, nil
		}
		hostname := req.URL.Hostname()
		if isInstanceMetadataHost(hostname) {
			return nil, nil
		}
		if parseErr != nil {
			return nil, parseErr
		}
		copied := *proxyURL
		if proxyURL.User != nil {
			user := *proxyURL.User
			copied.User = &user
		}
		return &copied, nil
	}, parseErr
}
