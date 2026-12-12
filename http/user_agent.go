package http

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/cloud-idaas/idaas-go-core-sdk/config"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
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
// 无可用版本时返回占位值；源码中不固定发布版本。
var sdkVersion = "0.0.0-dev"

const defaultSdkVersion = "0.0.0-dev"

// resolvedVersion 缓存 resolveSdkVersion 的结果，避免每次 BuildUserAgent 都调用 debug.ReadBuildInfo。
var (
	resolvedVersion string
	resolveOnce     sync.Once
)

// resolveSdkVersion 按优先级解析 SDK 版本号：
//  1. -ldflags 注入的 sdkVersion（非空且非默认占位值）——显式注入优先于自动推断
//  2. debug.ReadBuildInfo().Deps 中匹配 modulePath 的依赖版本（库消费者场景）
//  3. "0.0.0-dev" 兜底
func resolveSdkVersion() string {
	resolveOnce.Do(func() {
		// 1. -ldflags 注入的值（非默认占位值时视为有效注入）。
		if sdkVersion != "" && sdkVersion != defaultSdkVersion {
			resolvedVersion = sdkVersion
			return
		}

		// 2. 从消费者二进制的依赖列表中查找本 SDK 模块版本。
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, dep := range info.Deps {
				if dep.Path == modulePath {
					v := strings.TrimSpace(dep.Version)
					if dep.Replace != nil {
						v = strings.TrimSpace(dep.Replace.Version)
					}
					if v != "" && v != "(devel)" && v != defaultSdkVersion {
						resolvedVersion = v
						return
					}
					break
				}
			}
		}

		// 3. 兜底。
		resolvedVersion = defaultSdkVersion
	})
	return resolvedVersion
}

// GetSdkVersion 返回当前 SDK 版本号。
//
// 依次使用 -ldflags 注入值、消费者依赖模块版本、"0.0.0-dev" 占位值。
//
// Experimental: beta API.
func GetSdkVersion() string {
	return resolveSdkVersion()
}

// baseUserAgent builds runtime and SDK version metadata without credentials.
//
// 格式：idaas-go-core-sdk/<version> (<goos>; <goarch>) go/<goversion>
// 例如：idaas-go-core-sdk/0.1.0 (linux; amd64) go/go1.21.5
//
// 带上 Go 版本是为了让服务端能在出现"仅某个 Go 版本复现"的问题时快速定位
// （典型如 TLS 栈、http2 行为随 Go 版本变化）。此基础部分不含主机标识或凭证。
func baseUserAgent() string {
	return fmt.Sprintf("%s/%s (%s; %s) go/%s",
		sdkName, resolveSdkVersion(), runtime.GOOS, runtime.GOARCH, runtime.Version())
}

var localHostname = os.Hostname

// BuildUserAgent includes the local hostname by default. To omit it, use
// BuildUserAgentWithConfiguration with UserAgentHostnameEnabled set to false.
// Credentials are never included.
func BuildUserAgent() string { ua, _ := BuildUserAgentWithConfiguration(nil); return ua }

// BuildUserAgentWithConfiguration includes only locally obtained host metadata.
func BuildUserAgentWithConfiguration(h *config.HttpConfiguration) (string, error) {
	if err := config.ValidateUserAgentConfiguration(h); err != nil {
		return "", err
	}
	ua := baseUserAgent()
	enabled := h == nil || h.UserAgentHostnameEnabled == nil || *h.UserAgentHostnameEnabled
	host := ""
	if enabled {
		if h != nil {
			host = h.UserAgentHostname
		}
		if host == "" {
			var err error
			host, err = localHostname()
			if err != nil {
				host = ""
			}
			if config.ValidateUserAgentConfiguration(&config.HttpConfiguration{UserAgentHostname: host}) != nil {
				host = ""
			}
		}
	}
	appendValue := func(name, value string) {
		if value != "" {
			ua += " " + name + "/" + url.PathEscape(value)
		}
	}
	appendValue("hostname", host)
	if h != nil {
		appendValue("app", h.UserAgentApplicationName)
		appendValue("app-version", h.UserAgentApplicationVersion)
		appendValue("deployment", h.UserAgentDeploymentEnvironment)
	}
	if err := config.ValidateUserAgentValue(ua); err != nil {
		return "", err
	}
	return ua, nil
}

type userAgentClient struct {
	delegate HttpClient
	value    string
}

// WithUserAgentConfiguration applies metadata even to a custom HTTP client.
// The caller's explicit User-Agent header remains authoritative.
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
	explicit := false
	for k, v := range request.Headers {
		snapshot.Headers[k] = v
		if strings.EqualFold(k, "User-Agent") {
			explicit = true
		}
	}
	if !explicit {
		snapshot.Headers["User-Agent"] = c.value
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
