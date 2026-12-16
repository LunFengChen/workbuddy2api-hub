package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"strings"
)

func diskRealmHint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		host = strings.ToLower(raw)
	}
	for _, domain := range []string{"copilot.tencent.com", "codebuddy.cn", "workbuddy.cn", "workbuddy.ai", "codebuddy.ai"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			if strings.HasSuffix(domain, ".ai") {
				return "intl"
			}
			return "cn"
		}
	}
	return ""
}

func anonymousAPIKeyUser(token string) string {
	suffix := token
	if len(suffix) > 8 {
		suffix = suffix[len(suffix)-8:]
	}
	return "anonymous_" + suffix
}

func diskIdentity(doc diskCredential, info diskAccountDetails, opts *diskAccountOptions) (realm, base string, h map[string]string, profile string, ok bool) {
	realm = doc.Realm
	token := doc.AccessToken
	if strings.ContainsAny(token, " \r\n\t") || strings.TrimSpace(doc.UID) == "" {
		return
	}
	isStaticKey := staticKey(token)
	if isStaticKey {
		if realm != "" && realm != "cn" || len(token) <= 3 {
			return
		}
		realm = "cn"
	} else {
		var claims struct {
			Iss          string
			EnterpriseID string `json:"enterprise_id"`
		}
		if parts := strings.Split(token, "."); len(parts) == 3 {
			raw, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
			if e == nil && json.Valid(raw) {
				if !unambiguousJSON(raw) || json.Unmarshal(raw, &claims) != nil {
					return
				}
				if sub, _ := tokenClaims(token); sub != "" && sub != doc.UID {
					return
				}
				if info.EnterpriseID == "" {
					info.EnterpriseID = claims.EnterpriseID
				}
			}
		}
		hint := diskRealmHint(claims.Iss)
		if hint == "" {
			hint = diskRealmHint(info.Domain)
		}
		if realm == "" {
			realm = hint
		}
		if hint != "" && hint != realm {
			return
		}
	}
	if realm != "cn" && realm != "intl" {
		return
	}
	domain, origin, lang := "www.workbuddy.ai", "https://www.workbuddy.ai", "en-US"
	if realm == "cn" {
		domain, origin, lang = "copilot.tencent.com", "https://www.codebuddy.cn", "zh-CN"
		if info.Product == "vscode" {
			domain = "www.workbuddy.cn"
		}
	}
	base = "https://" + domain
	if override := strings.TrimSpace(os.Getenv("WB_CN_CHAT_UPSTREAM")); realm == "cn" && info.Product != "vscode" && override != "" {
		u, e := url.Parse(override)
		if e != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
			return
		}
		// Cleartext overrides are restricted to isolated loopback deployments.
		if u.Scheme != "https" && (u.Scheme != "http" || !net.ParseIP(u.Hostname()).IsLoopback() && u.Hostname() != "localhost") {
			return
		}
		base = strings.TrimRight(override, "/")
	}
	var turn, msg, conv string
	if info.Product == "vscode" {
		turn, msg, conv = newChatID("", 16), newChatID("", 16), newChatID("", 16)
	} else {
		turn, msg = newUUID7Hex(), newUUID7Hex()
		conv = newUUID7String()
	}
	h = map[string]string{
		"Content-Type": "application/json", "Accept": "application/json",
		"Authorization": "Bearer " + token, "X-User-Id": doc.UID, "X-Domain": domain,
		"X-Agent-Intent": "craft", "X-Agent-Type": "main", "X-Product": "SaaS",
		"X-Conversation-ID": conv, "X-Conversation-Request-ID": turn, "X-Conversation-Message-ID": msg, "X-Request-ID": msg,
	}
	if isStaticKey {
		h["X-API-Key"] = token
		if info.Product != "vscode" {
			// Official API-key storage has no auth.domain and reports an
			// anonymous user id derived from the key's last 8 characters.
			delete(h, "X-Domain")
			h["X-User-Id"] = anonymousAPIKeyUser(token)
		}
	}
	if info.EnterpriseID != "" {
		h["X-Enterprise-Id"] = info.EnterpriseID
		h["X-Tenant-Id"] = info.EnterpriseID
	}
	switch info.Product {
	case "", "workbuddy":
		ver, cliVer, product := "5.12.5", "2.181.0", "workbuddy-ai"
		if realm == "cn" {
			ver, cliVer, product = "5.11.3", "2.176.0", "WorkBuddy"
		}
		h["X-IDE-Name"], h["X-IDE-Type"], h["X-IDE-Version"] = "WorkBuddy", "WorkBuddy", ver
		h["X-Agent-Purpose"] = "conversation"
		h["X-Agent-Runtime"] = "other"
		h["X-Client-Version"], h["X-Client-Platform"], h["X-Client-Product"] = ver, identityClientPlatform(), product
		h["X-Private-Data"] = "true"
		h["X-Requested-With"] = "XMLHttpRequest"
		h["x-codebuddy-request"] = "1"
		h["User-Agent"] = "WorkBuddy/" + ver + " " + product + "/" + ver + " CLI/" + cliVer
		h["baggage"] = "codebuddy.session_id=" + conv + ",codebuddy.conversation_request_id=" + turn
		h["x-stainless-arch"] = identityArch()
		h["x-stainless-lang"] = "js"
		h["x-stainless-os"] = identityOS()
		h["x-stainless-package-version"] = "7.39.0"
		h["x-stainless-retry-count"] = "0"
		h["x-stainless-runtime"] = "node"
		h["x-stainless-runtime-version"] = identityNodeVersion()
		setWireTraceHeaders(h, true)
		if opts.Compat {
			profile = "desktop_compat"
		}
	case "cli":
		profile = "cli"
		h["X-IDE-Name"], h["X-IDE-Type"], h["X-IDE-Version"] = "CLI", "CLI", "2.181.0"
		h["X-Agent-Purpose"] = "conversation"
		h["X-Agent-Runtime"] = "other"
		h["User-Agent"] = "CLI/2.181.0 CodeBuddy/2.181.0"
		h["X-Private-Data"] = "false"
		if info.EnterpriseID != "" {
			h["X-Private-Data"] = "true"
		}
		h["X-Requested-With"] = "XMLHttpRequest"
		h["x-codebuddy-request"] = "1"
		h["baggage"] = "codebuddy.session_id=" + conv + ",codebuddy.conversation_request_id=" + turn
		h["x-stainless-arch"] = identityArch()
		h["x-stainless-lang"] = "js"
		h["x-stainless-os"] = identityOS()
		h["x-stainless-package-version"] = "7.39.0"
		h["x-stainless-retry-count"] = "0"
		h["x-stainless-runtime"] = "node"
		h["x-stainless-runtime-version"] = identityNodeVersion()
		setWireTraceHeaders(h, true)
	case "vscode":
		profile = "vscode"
		h["X-IDE-Name"], h["X-IDE-Type"], h["X-IDE-Version"] = "VSCode", "VSCode", "1.119.0"
		h["X-Product-Version"], h["X-Env-ID"] = "4.12.39997873", "production"
		h["User-Agent"] = "VSCode/1.119.0 CodeBuddy/4.12.39997873"
		h["X-Request-ID"], h["X-Request-Trace-Id"], h["X-Model-ID"] = turn, newChatID("", 16), "snapshot"
		if realm == "intl" {
			h["X-Private-Data"] = "true"
		}
		h["Accept"] = "application/json, text/plain, */*"
		h["Origin"], h["Referer"], h["Accept-Language"] = origin, origin+"/", lang
		h["X-Requested-With"], h["X-CodeBuddy-Request"] = "XMLHttpRequest", "1"
	default:
		return
	}
	if profile != "vscode" {
		h["X-Agent-Purpose"] = "conversation"
		h["X-Root-Request-ID"] = turn
	}
	if info.DeviceToken == "" {
		info.DeviceToken = info.Device
	}
	if realm == "cn" && profile != "cli" && info.DeviceToken != "" {
		h["X-Device-Token"] = info.DeviceToken
	} else if profile == "vscode" && info.EnterpriseID == "" {
		h["X-Device-Token-Error"] = "sdk_not_initialized"
	}
	if opts.Identity.Private == "true" || opts.Identity.Private == "false" {
		h["X-Private-Data"] = opts.Identity.Private
	}
	for _, v := range h {
		if strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) != -1 {
			return
		}
	}
	ok = true
	return
}
