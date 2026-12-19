package oauth2

import (
	"context"
	"encoding/json"
	"strconv"

	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	"github.com/cloud-idaas/idaas-go-core-sdk/enums"
	"github.com/cloud-idaas/idaas-go-core-sdk/errors"
	sdkhttp "github.com/cloud-idaas/idaas-go-core-sdk/http"
	internalretry "github.com/cloud-idaas/idaas-go-core-sdk/internal/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/retry"
	"github.com/cloud-idaas/idaas-go-core-sdk/util"
)

// postFormForTokenResponse sends a standard token request without a caller context.
func (u *OAuth2TokenUtil) postFormForTokenResponse(endpoint, formEncoded string) (*credential.IDaaSTokenResponse, error) {
	var tokenResp credential.IDaaSTokenResponse
	if err := u.postFormWithHeaders(endpoint, formEncoded, nil, &tokenResp); err != nil {
		return nil, err
	}
	return &tokenResp, nil
}

func (u *OAuth2TokenUtil) postFormForTokenResponseWithContext(
	ctx context.Context, endpoint, formEncoded string,
) (*credential.IDaaSTokenResponse, error) {
	var tokenResp credential.IDaaSTokenResponse
	if err := u.postFormWithHeadersWithContext(ctx, endpoint, formEncoded, nil, &tokenResp); err != nil {
		return nil, err
	}
	return &tokenResp, nil
}

// postFormForTokenWithContext 用于 device authorization endpoint 等非 token-response 的 form POST。
func (u *OAuth2TokenUtil) postFormForTokenWithContext(
	ctx context.Context, endpoint, formEncoded string, out interface{},
) error {
	return u.postFormWithHeadersWithContext(ctx, endpoint, formEncoded, nil, out)
}

func (u *OAuth2TokenUtil) postFormWithHeadersForTokenResponseWithContext(
	ctx context.Context,
	endpoint, formEncoded string,
	extraHeaders map[string]string,
) (*credential.IDaaSTokenResponse, error) {
	var tokenResp credential.IDaaSTokenResponse
	if err := u.postFormWithHeadersWithContext(ctx, endpoint, formEncoded, extraHeaders, &tokenResp); err != nil {
		return nil, err
	}
	return &tokenResp, nil
}

// postFormWithHeaders preserves the context-free entry point.
func (u *OAuth2TokenUtil) postFormWithHeaders(endpoint, formEncoded string, extraHeaders map[string]string, out interface{}) error {
	return u.postFormWithHeadersWithContext(context.Background(), endpoint, formEncoded, extraHeaders, out)
}

func (u *OAuth2TokenUtil) postFormWithHeadersWithContext(ctx context.Context, endpoint, formEncoded string, extraHeaders map[string]string, out interface{}) error {
	return u.postFormWithValidation(ctx, endpoint, formEncoded, extraHeaders, out, nil)
}

// postFormWithValidation keeps response-specific validation beside the HTTP
// response so local validation errors retain the server's request ID.
func (u *OAuth2TokenUtil) postFormWithValidation(
	ctx context.Context, endpoint, formEncoded string,
	extraHeaders map[string]string, out interface{},
	validate func(*credential.IDaaSTokenResponse) error,
) (failure error) {
	headers := make(map[string]string, 1+len(extraHeaders))
	headers[constants.HeaderContentType] = constants.ContentTypeFormUrlEncoded
	for k, v := range extraHeaders {
		// 调用方约定不会覆盖 Content-Type；如果传了，以底层规范为准（保留 form-urlencoded）
		if k == constants.HeaderContentType {
			continue
		}
		headers[k] = v
	}

	requestStartedAt := time.Now()
	resp, metadata, err := sdkhttp.ExecuteContextWithRetryMetadata(u.httpClient, ctx, &domain.HttpRequest{
		Method:      enums.HttpMethodPost,
		URL:         endpoint,
		Headers:     headers,
		Body:        formEncoded,
		ContentType: enums.ContentTypeForm,
	})
	defer func() { failure = errors.WithRetryMetadata(failure, metadata) }()
	if err != nil {
		return tokenTransportFailure(err, metadata)
	}
	if !resp.IsSuccess() {
		return parseOAuth2ErrorWithRetryMetadata(resp, metadata)
	}
	if popErr := checkEmbeddedPopAuthFailure(resp); popErr != nil {
		metadata = internalretry.EmbeddedUnauthorized(metadata)
		return popErr
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		// 带 requestId：解析失败意味着服务端返回预期外结构，正是最需对账的场景。
		return errors.NewEncodingError(
			constants.EncodeFailed,
			"Failed to parse token response",
			err,
		).WithRequestId(resp.RequestId())
	}
	// 只对 IDaaSTokenResponse 做完整性校验（access_token 非空、token_type=Bearer），不影响其他 out 类型。
	if tokenResp, ok := out.(*credential.IDaaSTokenResponse); ok {
		// received_at in a server body is not a trusted client clock.
		tokenResp.ReceivedAt = time.Now()
		err := tokenResp.Normalize(requestStartedAt, tokenResp.ReceivedAt)
		if err == nil && validate != nil {
			err = validate(tokenResp)
		}
		if err != nil {
			// ValidateLocalToken 返回的 CredentialError Cause=nil → RequestId() 返回空串。
			// 服务端返回了 2xx 但 access_token 缺失 / token_type 非 Bearer 等异常,
			// 正是最需要 requestId 去跟服务端对账的场景,此处补齐,与上方 JSON 解析失败路径一致。
			if credErr, ok := err.(*errors.CredentialError); ok {
				return credErr.WithRequestId(resp.RequestId())
			}
			return err
		}
	}
	return nil
}

// parseOAuth2Error 把非 2xx 响应转换为错误，分类规则与 Java/Python 一致：
//   - 4xx：body 是 OAuth2 标准错误时返回 *OAuth2Error，否则返回 Code=ClientError 的 *HttpError。
//   - 5xx：返回 *ServerError，上面解析出的 *OAuth2Error/*HttpError 作为 Cause 保留，
//     调用方可用 errors.As(&serverErr) 判断"可重试"，也仍可用 errors.As(&oauthErr) 读标准 error code。
//
// 入参收整个 *domain.HttpResponse 而非 (statusCode, body)，因为 requestId 可能在响应头里。
func parseOAuth2Error(resp *domain.HttpResponse) error {
	return parseOAuth2ErrorWithRetryMetadata(resp, retry.Snapshot(resp.StatusCode, resp.Headers))
}

func parseOAuth2ErrorWithRetryMetadata(resp *domain.HttpResponse, metadata retry.Metadata) (failure error) {
	defer func() { failure = errors.WithRetryMetadata(failure, metadata) }()
	statusCode := resp.StatusCode
	requestId := resp.RequestId()

	// Keep a bounded prefix only for explicit diagnostics and protocol handling.
	// Response bodies must never be included in automatic error summaries.
	truncatedBody := util.TruncateForError(resp.Body, 512)

	var oauthErr errors.OAuth2Error
	if jsonErr := json.Unmarshal(resp.Body, &oauthErr); jsonErr == nil && oauthErr.OAuthCode != "" {
		if !errors.IsBoundedErrorCode(oauthErr.OAuthCode) {
			oauthErr.OAuthCode = constants.OAuth2Failed
		}
		oauthErr.HTTPStatus = statusCode
		oauthErr.RawBody = truncatedBody
		parsed := errors.WithRetryMetadata(oauthErr.WithRequestId(requestId), metadata).(*errors.OAuth2Error)
		if statusCode >= 500 {
			// Never copy response diagnostics into automatic logs. Raw fields remain
			// available through errors.As for explicitly controlled troubleshooting.
			return errors.NewServerError(
				oauthErr.OAuthCode,
				"OAuth2 server error",
				statusCode,
				parsed,
			).WithRequestId(requestId)
		}
		return parsed
	}
	// Non-standard bodies are untrusted diagnostics, including opaque secrets
	// with no recognizable field name. Do not reflect them in error messages.
	code := constants.ClientError
	if statusCode >= 500 {
		code = constants.ServerError
	}
	httpErr := errors.NewHttpError(
		code,
		"HTTP request failed (HTTP "+strconv.Itoa(statusCode)+")",
		statusCode,
		nil,
	).WithRequestId(requestId)
	httpErr.RawBody = truncatedBody
	httpErr = errors.WithRetryMetadata(httpErr, metadata).(*errors.HttpError)
	if statusCode >= 500 {
		return errors.NewServerError(
			constants.ServerError,
			"HTTP request failed (HTTP "+strconv.Itoa(statusCode)+")",
			statusCode,
			httpErr,
		).WithRequestId(requestId)
	}
	return httpErr
}

var popExpectedBusinessFields = []string{
	"access_token",
	"id_token",
	"device_code",
	"data",
	"credential",
	"cloudAccountRoleAccessCredential",
	"alibabaCloudStsToken",
	"awsStsToken",
	"tencentCloudStsToken",
}

func checkEmbeddedPopAuthFailure(resp *domain.HttpResponse) error {
	if !resp.IsEmbeddedPopUnauthorized(popExpectedBusinessFields...) {
		return nil
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(resp.Body, &fields)
	var desc string
	for _, key := range []string{"message", "Message", "error_description"} {
		if raw, ok := fields[key]; ok {
			if err := json.Unmarshal(raw, &desc); err == nil && desc != "" {
				break
			}
		}
	}
	requestId := resp.RequestId()
	truncatedBody := util.TruncateForError(resp.Body, 512)
	oauthErr := errors.NewOAuth2Error(401, "401", desc, truncatedBody, nil).WithRequestId(requestId)
	return oauthErr
}
