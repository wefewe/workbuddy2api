package upstream

// AuthFailureReason is the complete set of identity failures stored in pool
// state. Never persist response bodies, authentication challenges or tokens.
func AuthFailureReason(kind ErrKind) string {
	switch kind {
	case ErrSessionDead:
		return "12153 session dead"
	case ErrAuthRejected:
		return "401 auth rejected"
	case ErrTokenRevoked:
		return "401 token revoked"
	case ErrTokenExpired:
		return "401 token expired"
	case ErrAccountRestricted:
		return "account restricted by upstream (policy restriction)"
	default:
		return ""
	}
}

// ImmediateAuthFailure distinguishes a definitive refusal from failures which
// must be confirmed. A refresh 12153 can race a legitimate credential update.
// An expired access token can still be renewed on the same account.
func ImmediateAuthFailure(kind ErrKind, refresh bool) bool {
	switch kind {
	case ErrAccountRestricted, ErrTokenRevoked:
		return true
	case ErrSessionDead:
		return !refresh
	case ErrTokenExpired:
		return refresh
	default:
		return false
	}
}
