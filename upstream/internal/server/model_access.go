package server

import "strings"

// normalizeHiddenModels 归一化模型黑名单：裸名作用于两域，cn:/global: 只作用于对应域。
func normalizeHiddenModels(in []string) map[string]struct{} {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(in)*2)
	for _, model := range in {
		model = strings.TrimSpace(model)
		if model == "" {
			continue
		}
		if prefix, bare, ok := strings.Cut(model, ":"); ok && (prefix == "cn" || prefix == "global") {
			out[prefix+":"+bare] = struct{}{}
		} else {
			out["cn:"+model] = struct{}{}
			out["global:"+model] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// normalizeAllowedModels 归一化模型白名单；空列表或全空条目表示未启用。
func normalizeAllowedModels(in []string) (map[string]struct{}, bool) {
	if len(in) == 0 {
		return nil, false
	}
	out := make(map[string]struct{}, len(in)*2)
	for _, model := range in {
		model = strings.TrimSpace(model)
		if model == "" {
			continue
		}
		if prefix, bare, ok := strings.Cut(model, ":"); ok && (prefix == "cn" || prefix == "global") {
			out[prefix+":"+bare] = struct{}{}
		} else {
			out["cn:"+model] = struct{}{}
			out["global:"+model] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func modelAccessKey(realm, bare string) string {
	if realm == "" {
		realm = "cn"
	}
	return realm + ":" + bare
}

func (h *Handler) hiddenModel(realm, bare string) bool {
	if bare == "" {
		return false
	}
	_, ok := h.modelHidden[modelAccessKey(realm, bare)]
	return ok
}

func (h *Handler) allowedModel(realm, bare string) bool {
	if !h.modelAllowlist {
		return true
	}
	if bare == "" {
		return false
	}
	_, ok := h.modelAllowed[modelAccessKey(realm, bare)]
	return ok
}
