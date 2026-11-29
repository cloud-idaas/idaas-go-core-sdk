package errors

// ConfigError 配置错误 (extends ClientError)
type ConfigError struct {
	ClientError
}

// WithRequestId sets the request ID while preserving the ConfigError type.
func (e *ConfigError) WithRequestId(requestId string) *ConfigError {
	e.ClientError.requestId = requestId
	return e
}

// NewConfigError 创建 ConfigError
func NewConfigError(code, message string, cause error) *ConfigError {
	return &ConfigError{
		ClientError: ClientError{
			Code:    code,
			Message: message,
			Cause:   cause,
		},
	}
}
