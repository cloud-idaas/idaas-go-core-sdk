package http

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/logger"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
)

const (
	// sdkName 是 UA 中的组件标识，与仓库名及 module 路径的最后一段一致。
	sdkName = "idaas-go-core-sdk"

	// modulePath 是 go.mod 中声明的 module 路径，用于在
	// debug.ReadBuildInfo().Deps 中匹配本 SDK 的依赖版本。
	modulePath = "github.com/cloud-idaas/idaas-go-core-sdk"
)

// sdkVersion 可由发布流水线通过 -ldflags 注入：
//
//	go build -ldflags "-X github.com/cloud-idaas/idaas-go-core-sdk/http.sdkVersion=$(git describe --tags)"
//
// -X 要求字符串变量。未注入时，resolveSdkVersion 优先读取消费者的模块构建信息，
// 无可用版本时返回占位值 "unknown"；源码中不固定发布版本。
var sdkVersion = "0.0.0-dev"

const (
	defaultSdkVersion       = "unknown"
	maxUserAgentFieldLength = 128
	maxUserAgentLength      = 512
)

func isUnstampedVersion(v string) bool {
	v = strings.TrimSpace(v)
	return v == "" || v == "0.0.0-dev" || v == "(devel)" || v == defaultSdkVersion
}

// resolvedVersion 缓存 resolveSdkVersion 的结果，避免每次 BuildUserAgent 都调用 debug.ReadBuildInfo。
var (
	resolvedVersion string
	resolveOnce     sync.Once
)

// resolveSdkVersion 按优先级解析 SDK 版本号：
//  1. -ldflags 注入的 sdkVersion（非空且非默认占位值）——显式注入优先于自动推断
//  2. debug.ReadBuildInfo() 中匹配 modulePath 的模块版本（库消费者场景）
//  3. "unknown" 兜底
func resolveSdkVersion() string {
	resolveOnce.Do(func() {
		// 1. -ldflags 注入的值（非默认占位值时视为有效注入）。
		if v := strings.TrimSpace(sdkVersion); !isUnstampedVersion(v) {
			if len(v) <= maxUserAgentFieldLength && userAgentProductToken(v) {
				resolvedVersion = v
			} else {
				resolvedVersion = defaultSdkVersion
			}
			return
		}

		// 2. 从消费者二进制的构建信息中查找本 SDK 模块版本。
		if info, ok := debug.ReadBuildInfo(); ok {
			modules := make([]*debug.Module, 0, 1+len(info.Deps))
			modules = append(modules, &info.Main)
			modules = append(modules, info.Deps...)
			for _, dep := range modules {
				if dep == nil || dep.Path != modulePath {
					continue
				}
				selected := dep
				if selected.Replace != nil {
					selected = selected.Replace
				}
				v := strings.TrimSpace(selected.Version)
				if !isUnstampedVersion(v) && len(v) <= maxUserAgentFieldLength && userAgentProductToken(v) {
					resolvedVersion = v
					return
				}
				break
			}
		}

		// 3. 兜底。
		resolvedVersion = defaultSdkVersion
	})
	return resolvedVersion
}

// GetSdkVersion 返回当前 SDK 版本号。
//
// 依次使用 -ldflags 注入值、消费者依赖模块版本、"unknown" 占位值。
//
// Experimental: beta API.
func GetSdkVersion() string {
	return resolveSdkVersion()
}

func resolveGoVersion() string {
	v := strings.TrimSpace(runtime.Version())
	v = strings.TrimPrefix(v, "go")
	if v == "" || !userAgentProductToken(v) {
		return defaultSdkVersion
	}
	return v
}

func resolveOSField(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || !userAgentProductToken(v) {
		return defaultSdkVersion
	}
	return v
}

func buildUserAgentPrefix(components []string) string {
	parts := make([]string, 0, len(components)+2)
	parts = append(parts, components...)
	parts = append(parts, "Go/"+resolveGoVersion(),
		fmt.Sprintf("OS(%s; %s)", resolveOSField(runtime.GOOS), resolveOSField(runtime.GOARCH)))
	return strings.Join(parts, " ")
}

var localHostname = os.Hostname

func validateUserAgentOverride(raw string) (string, bool) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7E {
			return "", false
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxUserAgentLength {
		return "", false
	}
	return trimmed, true
}

func sanitizeUserAgentField(fieldName, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) <= maxUserAgentFieldLength && userAgentProductToken(trimmed) && !strings.Contains(trimmed, "--") && !strings.HasPrefix(trimmed, "-") && !strings.HasSuffix(trimmed, "-") {
		return trimmed
	}

	var b strings.Builder
	b.Grow(len(trimmed))
	lastDash := false
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch < 0x20 || ch == 0x7F || ch > 0x7E {
			continue
		}
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '.' || ch == '_' || ch == '+' || ch == '-' {
			if ch == '-' {
				if !lastDash {
					b.WriteByte('-')
					lastDash = true
				}
			} else {
				b.WriteByte(ch)
				lastDash = false
			}
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}

	sanitized := strings.Trim(b.String(), "-")
	if len(sanitized) > maxUserAgentFieldLength {
		sanitized = strings.TrimRight(sanitized[:maxUserAgentFieldLength], "-")
	}
	logger.Default().Warn(context.Background(),
		"User-Agent metadata field sanitized or omitted",
		"event", "http.userAgent.sanitized",
		"field", fieldName,
	)
	return sanitized
}

func composeUserAgent(components []string, h *config.HttpConfiguration) string {
	if h != nil && h.UserAgent != "" {
		if override, ok := validateUserAgentOverride(h.UserAgent); ok {
			return override
		}
		logger.Default().Warn(context.Background(),
			"invalid httpConfiguration.userAgent override; falling back to default User-Agent",
			"event", "http.userAgent.invalidOverride",
		)
	}

	prefix := buildUserAgentPrefix(components)
	var optional []string

	enabled := h == nil || h.UserAgentHostnameEnabled == nil || *h.UserAgentHostnameEnabled
	if enabled {
		rawHost := ""
		if h != nil {
			rawHost = h.UserAgentHostname
		}
		var host string
		if strings.TrimSpace(rawHost) != "" {
			host = sanitizeUserAgentField("hostname", rawHost)
		} else if detected, err := localHostname(); err == nil {
			host = sanitizeUserAgentField("hostname", detected)
		}
		if host != "" {
			optional = append(optional, "hostname/"+host)
		}
	}
	if h != nil {
		if app := sanitizeUserAgentField("app", h.UserAgentApplicationName); app != "" {
			optional = append(optional, "app/"+app)
		}
		if appVer := sanitizeUserAgentField("app-version", h.UserAgentApplicationVersion); appVer != "" {
			optional = append(optional, "app-version/"+appVer)
		}
		if dep := sanitizeUserAgentField("deployment", h.UserAgentDeploymentEnvironment); dep != "" {
			optional = append(optional, "deployment/"+dep)
		}
	}

	if len(optional) == 0 {
		return prefix
	}
	ua := prefix + " " + strings.Join(optional, " ")
	if len(ua) <= maxUserAgentLength {
		return ua
	}

	dropped := false
	for len(optional) > 0 && len(prefix+" "+strings.Join(optional, " ")) > maxUserAgentLength {
		optional = optional[:len(optional)-1]
		dropped = true
	}
	if dropped {
		logger.Default().Warn(context.Background(),
			"User-Agent exceeded 512-byte limit; dropped optional diagnostic tokens",
			"event", "http.userAgent.truncated",
		)
	}
	if len(optional) == 0 {
		return prefix
	}
	return prefix + " " + strings.Join(optional, " ")
}

func resolveExplicitUserAgent(headers map[string]string) (string, bool) {
	if len(headers) == 0 {
		return "", false
	}
	var uaKeys []string
	for k := range headers {
		if strings.EqualFold(k, constants.HeaderUserAgent) {
			uaKeys = append(uaKeys, k)
		}
	}
	if len(uaKeys) == 0 {
		return "", false
	}
	sort.Strings(uaKeys)
	var chosen string
	hasValid := false
	hadInvalid := false
	for _, k := range uaKeys {
		if v, ok := validateUserAgentOverride(headers[k]); ok {
			chosen = v
			hasValid = true
		} else {
			hadInvalid = true
		}
	}
	if hadInvalid {
		logger.Default().Warn(context.Background(),
			"invalid explicit User-Agent header ignored",
			"event", "http.userAgent.invalidHeader",
		)
	}
	if hasValid {
		return chosen, true
	}
	return "", true
}

// BuildUserAgent includes the local hostname by default. To omit it, use
// BuildUserAgentWithConfiguration with UserAgentHostnameEnabled set to false.
// Credentials are never included.
func BuildUserAgent() string { ua, _ := BuildUserAgentWithConfiguration(nil); return ua }

// BuildUserAgentWithConfiguration includes only locally obtained host metadata.
func BuildUserAgentWithConfiguration(h *config.HttpConfiguration) (string, error) {
	return composeUserAgent([]string{fmt.Sprintf("%s/%s", sdkName, resolveSdkVersion())}, h), nil
}

type userAgentClient struct {
	delegate HttpClient
	value    string
}

// WithUserAgentConfiguration applies metadata even to a custom HTTP client.
// The caller's explicit User-Agent header remains authoritative when valid.
func WithUserAgentConfiguration(client HttpClient, h *config.HttpConfiguration) (HttpClient, error) {
	value, err := BuildUserAgentWithConfiguration(h)
	if err != nil {
		return nil, err
	}
	return &userAgentClient{delegate: client, value: value}, nil
}
func (c *userAgentClient) Execute(request *domain.HttpRequest) (*domain.HttpResponse, error) {
	return c.ExecuteContext(context.Background(), request)
}
func (c *userAgentClient) ExecuteContext(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, error) {
	resp, _, err := c.executeWithRetryMetadata(ctx, request)
	return resp, err
}

// executeWithRetryMetadata forwards receive-time hints through UA wrapping.
func (c *userAgentClient) executeWithRetryMetadata(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, retry.Metadata, error) {
	if request == nil {
		return ExecuteContextWithRetryMetadata(c.delegate, ctx, request)
	}
	snapshot := *request
	snapshot.Headers = make(map[string]string, len(request.Headers)+1)
	for k, v := range request.Headers {
		if strings.EqualFold(k, constants.HeaderUserAgent) {
			continue
		}
		snapshot.Headers[k] = v
	}
	if explicitUA, hasExplicit := resolveExplicitUserAgent(request.Headers); hasExplicit && explicitUA != "" {
		snapshot.Headers[constants.HeaderUserAgent] = explicitUA
	} else {
		snapshot.Headers[constants.HeaderUserAgent] = c.value
	}
	return ExecuteContextWithRetryMetadata(c.delegate, ctx, &snapshot)
}
func (c *userAgentClient) Get(rawURL string, headers map[string]string) (*domain.HttpResponse, error) {
	return c.Execute(&domain.HttpRequest{Method: enums.HttpMethodGet, URL: rawURL, Headers: headers})
}
func (c *userAgentClient) Post(rawURL string, headers map[string]string, body interface{}) (*domain.HttpResponse, error) {
	return c.Execute(&domain.HttpRequest{Method: enums.HttpMethodPost, URL: rawURL, Headers: headers, Body: body, ContentType: enums.ContentTypeJson})
}

// ResolvedProxyConfig 返回底层客户端的代理快照；嵌套的 User-Agent 装饰器逐层透传。
func (c *userAgentClient) ResolvedProxyConfig() *config.ProxyConfiguration {
	return ProxyConfigSnapshot(c.delegate)
}

func (c *userAgentClient) RequireVerifiedTLS() error {
	if client, ok := c.delegate.(interface{ RequireVerifiedTLS() error }); ok {
		return client.RequireVerifiedTLS()
	}
	return nil
}

func (c *userAgentClient) CloseIdleConnections() {
	if closer, ok := c.delegate.(ResourceCloser); ok {
		closer.CloseIdleConnections()
	}
}
