package provider

import "context"

type OidcTokenProvider interface {
	GetOidcToken() (string, error)
	// GetOidcTokenWithContext 获取 OIDC Token,带 context。
	// 默认 GCP/Azure 共享来源中，取消 ctx 只结束当前调用的等待；共享的
	// 元数据请求由来源宿主生命周期及整体超时控制，不受单个等待者取消影响。
	GetOidcTokenWithContext(ctx context.Context) (string, error)
}
