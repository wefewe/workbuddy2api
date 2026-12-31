package upstream

import "net/http"

// Throttled groups the client-facing 429 responses. Only ErrSoftRate
// consumes an account-level or per-account model cooldown.
func (kind ErrKind) Throttled() bool {
	return kind == ErrSoftRate || kind == ErrUpstreamQueue || kind == ErrModelBusy
}

// StopsReplay 表示服务端已经明确拒绝、限流或要求等待。此时不能对原请求
// 自动切换账号、路径、压缩方式或内容重试。认证错误仍由 StopAuthDispatch 记账。
func (e *Error) StopsReplay() bool {
	if e == nil {
		return false
	}
	if e.retryDisabled || e.RetryAfter > 0 || e.Code == "11158" || e.Code == "14003" || StopAuthDispatch(e.Kind) || e.Kind.Throttled() {
		return true
	}
	switch e.Kind {
	case ErrHardCredit, ErrWafBlock, ErrAccountFault, ErrContentBlocked:
		return true
	}
	switch e.Status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusPaymentRequired, http.StatusTooManyRequests:
		return true
	}
	return false
}

// Authorization 之外的账号标识也不能被重定向转发。保留原线路和超时，
// 不修改共享客户端，也不将上下游会话 Cookie 混用。
func credentialClient(client *http.Client) *http.Client {
	return &http.Client{
		Transport: client.Transport, Timeout: client.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func redirectError(status int) *Error {
	if status >= 300 && status < 400 {
		return &Error{Status: status, Kind: ErrAuthGateway, Msg: authSummary(ErrAuthGateway)}
	}
	return nil
}

// 连接在错误正文读完前断开时，保留已经收到的拒绝状态。不要将残缺正文作为
// 凭据失效证据，也不能按可换号重试的传输错误处理。
func incompleteRejection(resp *http.Response) *Error {
	if resp.StatusCode == http.StatusUnauthorized {
		return &Error{Status: resp.StatusCode, Kind: ErrAuthGateway, Msg: authSummary(ErrAuthGateway)}
	}
	if ue := HTTPError(resp.StatusCode, resp.Header, ""); ue.StopsReplay() {
		return ue
	}
	return nil
}
