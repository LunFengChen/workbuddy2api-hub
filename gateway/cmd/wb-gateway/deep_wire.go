package main

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Keep the internal ledger id separate from provider message and turn ids.
// The account snapshot is immutable, including when a retry changes accounts.
func prepareDeepWire(plan *nativePlan, base map[string]string, profile, model, sessionKey string) error {
	u := &plan.Upstream
	sdkProfile := profile == "" || profile == "desktop_compat" || profile == "cli"
	var msg, turn string
	if profile == "vscode" {
		msg = newChatID("", 16)
		turn = msg
	} else {
		msg, turn = newUUID7Hex(), newUUID7Hex()
	}
	var oldTurn, oldConv, oldBaggage string
	for k, v := range base {
		switch strings.ToLower(k) {
		case "x-conversation-request-id":
			oldTurn = v
		case "x-conversation-id":
			oldConv = v
		case "baggage":
			oldBaggage = v
		}
	}
	// The policy snapshot builds headers once per account; the official
	// desktop/CLI client keeps X-Conversation-ID stable per (account, session)
	// and only generates a fresh UUIDv7 when the request has no session key.
	// VSCode uses its 32-hex chat id per request.
	conv := oldConv
	if sdkProfile {
		if derived := conversationIDFor(plan.Upstream.AccountUID, sessionKey); derived != "" {
			conv = derived
		} else {
			conv = newUUID7String()
		}
	} else if profile == "vscode" {
		conv = newChatID("", 16)
	}
	h := make(map[string]string, len(base)+8)
	for k, v := range base {
		switch strings.ToLower(k) {
		case "x-request-id", "x-conversation-message-id":
			v = msg
		case "x-root-request-id", "x-conversation-request-id", "x-turn-request-id":
			v = turn
		case "x-conversation-id":
			v = conv
		case "x-model-id":
			v = model
		case "baggage":
			if !sdkProfile {
				if oldTurn != "" {
					v = strings.ReplaceAll(v, oldTurn, turn)
				}
				if oldConv != "" && oldConv != conv {
					v = strings.ReplaceAll(v, oldConv, conv)
				}
			}
		case "content-encoding", "content-length", "content-type", "accept":
			continue
		}
		h[k] = v
	}
	h["Content-Type"] = "application/json"
	if profile == "vscode" {
		h["Accept"] = "application/json, text/plain, */*"
	} else {
		// The official CLI's OpenAI SDK sends Accept: application/json even
		// with stream:true; SSE is requested through the body.
		h["Accept"] = "application/json"
	}
	if sdkProfile {
		if conv != "" {
			h["baggage"] = "codebuddy.session_id=" + conv + ",codebuddy.conversation_request_id=" + turn
		} else if oldBaggage != "" {
			h["baggage"] = oldBaggage
			if oldTurn != "" {
				h["baggage"] = strings.ReplaceAll(h["baggage"], oldTurn, turn)
			}
		}
		setWireTraceHeaders(h, true)

		var data map[string]any
		dec := json.NewDecoder(bytes.NewReader(u.Body))
		dec.UseNumber()
		if err := dec.Decode(&data); err != nil || data == nil {
			if err != nil {
				return err
			}
			return errProtocolInput
		}
		for _, key := range []string{"metadata", "conversation_id", "previous_response_id", "store", "prompt_cache_retention"} {
			delete(data, key)
		}
		if data["cache_retention"] == nil {
			data["cache_retention"] = "long"
		}
		if shouldInjectReasoningSummary(data) {
			data["reasoning_summary"] = "auto"
		}
		msgs := chatList(data["messages"])
		for i := len(msgs) - 1; i >= 0; i-- {
			m := chatMap(msgs[i])
			if m == nil || strings.ToLower(chatString(m["role"])) != "user" {
				continue
			}
			if chatString(m["conversationRequestId"]) == "" {
				m["conversationRequestId"] = turn
				if chatString(m["agent"]) == "" {
					m["agent"] = "cli"
				}
			}
			break
		}
		if data["extra_vars"] == nil {
			if ev := buildOfficialExtraVars(data, conv, model, cliVersionFromUA(h["User-Agent"])); ev != nil {
				data["extra_vars"] = ev
			}
		}
		raw, err := marshalChatBodyOrdered(data)
		if err != nil {
			return err
		}
		u.Body = raw
	}
	if sdkProfile || profile == "vscode" {
		compressed, err := gzipOfficialBody(u.Body)
		if err != nil {
			return err
		}
		u.Body = compressed
		u.Encoding = "gzip"
		if sdkProfile {
			h["Content-Encoding"] = "gzip"
		}
	}
	u.Headers = h
	if sdkProfile {
		staticAuth := false
		for k, v := range h {
			if strings.EqualFold(k, "X-API-Key") && v != "" {
				staticAuth = true
			}
		}
		u.Wire = buildWireHeaders(h, staticAuth)
	} else {
		u.Wire = nil
	}
	return nil
}
