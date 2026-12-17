package main

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// newUUID7String returns an RFC 9562 UUIDv7 in canonical hyphenated form.
// The official CLI conversation and context-window ids use this shape.
func newUUID7String() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	_, _ = rand.Read(b[6:])
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	s := hex.EncodeToString(b[:])
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

// newUUID7Hex is the 32-hex form used by X-Request-ID and
// X-Conversation-Request-ID on the official CLI wire.
func newUUID7Hex() string {
	return strings.ReplaceAll(newUUID7String(), "-", "")
}

func randomWireHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// conversationIDFor mirrors backend/wb_identity.py conversation_id_for: a
// stable dashed UUID derived from (account uid, session key). Official desktop
// / CLI reuses X-Conversation-ID within one session; without a session key it
// returns "" and the caller generates a fresh UUIDv7 per request.
func conversationIDFor(uid, sessionKey string) string {
	key := strings.TrimSpace(sessionKey)
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(uid + "|" + key))
	b := []byte(hex.EncodeToString(sum[:])[:32])
	b[12] = '4'
	b[16] = 'a'
	h := string(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// contextWindowIDFor mirrors backend/wb_identity.py context_window_id_for.
// The official CLI keeps session.contextWindow.id stable across turns of the
// same conversation; deriving it from the conversation id avoids a fresh
// random UUID on every request.
func contextWindowIDFor(conv string) string {
	text := strings.TrimSpace(conv)
	if text == "" {
		return newUUID7String()
	}
	sum := sha256.Sum256([]byte("context-window|" + text))
	b := []byte(hex.EncodeToString(sum[:])[:32])
	b[12] = '7'
	b[16] = 'a'
	h := string(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func identityOS() string {
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_OS")); v != "" {
		return v
	}
	return "MacOS"
}

func identityArch() string {
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_ARCH")); v != "" {
		return v
	}
	return "arm64"
}

func identityNodeVersion() string {
	if v := strings.TrimSpace(os.Getenv("WB_IDENTITY_NODE_VERSION")); v != "" {
		return v
	}
	return "v22.21.1"
}

func identityClientPlatform() string {
	name := strings.ToLower(strings.TrimSpace(identityOS()))
	switch name {
	case "macos", "darwin":
		return "macos"
	case "windows", "win32":
		return "windows"
	case "":
		return "macos"
	default:
		return name
	}
}

// setWireTraceHeaders refreshes the W3C/B3 trace family per request. The
// official CLI main request is a child span: b3 has a parent segment and
// X-B3-ParentSpanId is present.
func setWireTraceHeaders(h map[string]string, withParent bool) {
	trace := randomWireHex(16)
	span := randomWireHex(8)
	parent := randomWireHex(8)
	h["traceparent"] = "00-" + trace + "-" + span + "-01"
	if withParent {
		h["b3"] = trace + "-" + span + "-1-" + parent
		h["X-B3-ParentSpanId"] = parent
	} else {
		h["b3"] = trace + "-" + span + "-1"
		delete(h, "X-B3-ParentSpanId")
	}
	h["X-B3-TraceId"] = trace
	h["X-B3-SpanId"] = span
	h["X-B3-Sampled"] = "1"
	h["X-Trace-ID"] = trace
}

// buildWireHeaders emits the exact official header order and casing captured
// from the 5.12.5 desktop sidecar (CLI 2.181.0 / OpenAI Node SDK 7.39.0).
func buildWireHeaders(h map[string]string, staticAuth bool) []wireHeader {
	lookup := make(map[string]string, len(h))
	for k, v := range h {
		lookup[strings.ToLower(k)] = v
	}
	order := []string{
		"Accept", "Content-Type", "X-Requested-With",
		"x-stainless-arch", "x-stainless-lang", "x-stainless-os",
		"x-stainless-package-version", "x-stainless-retry-count",
		"x-stainless-runtime", "x-stainless-runtime-version",
		"X-Conversation-ID", "X-Agent-Purpose",
		"X-IDE-Type", "X-IDE-Name", "X-IDE-Version",
		"X-Agent-Intent", "X-Agent-Runtime",
		"X-Client-Version", "X-Client-Platform", "X-Client-Product",
		"X-Private-Data", "x-codebuddy-request",
	}
	if staticAuth {
		order = append(order, "X-API-Key", "Authorization")
	}
	order = append(order,
		"X-Request-ID", "X-Conversation-Message-ID",
		"X-Conversation-Request-ID", "X-Root-Request-ID",
		"X-Agent-Type", "baggage", "Content-Encoding",
		"traceparent", "b3", "X-B3-TraceId", "X-B3-ParentSpanId",
		"X-B3-SpanId", "X-B3-Sampled", "X-Trace-ID",
	)
	if !staticAuth {
		order = append(order, "Authorization")
	}
	order = append(order,
		"X-User-Id", "X-Enterprise-Id", "X-Department-Info",
		"X-Tenant-Id", "X-Domain", "X-Product", "User-Agent",
	)
	out := make([]wireHeader, 0, len(h)+len(order))
	used := make(map[string]bool, len(h))
	add := func(name string) {
		lk := strings.ToLower(name)
		if used[lk] {
			return
		}
		used[lk] = true
		v, ok := lookup[lk]
		if !ok || wireReservedHeader(name) || strings.ContainsAny(v, "\r\n") {
			return
		}
		out = append(out, wireHeader{Name: name, Value: v})
	}
	for _, name := range order {
		add(name)
	}
	// Preserve any extra headers (e.g. CN device token) deterministically.
	var rest []string
	for k := range h {
		if !used[strings.ToLower(k)] {
			rest = append(rest, k)
		}
	}
	sort.Slice(rest, func(i, j int) bool {
		a, b := strings.ToLower(rest[i]), strings.ToLower(rest[j])
		if a == b {
			return rest[i] < rest[j]
		}
		return a < b
	})
	for _, k := range rest {
		lk := strings.ToLower(k)
		if wireReservedHeader(k) || strings.ContainsAny(h[k], "\r\n") {
			continue
		}
		used[lk] = true
		out = append(out, wireHeader{Name: k, Value: h[k]})
	}
	return out
}

var chatBodyFieldOrder = []string{
	"model", "messages", "tools", "tool_choice", "temperature", "top_p", "top_k",
	"max_tokens", "max_completion_tokens", "stream", "stream_options",
	"reasoning_effort", "reasoningEffort", "thinking", "verbosity",
	"presence_penalty", "frequency_penalty", "repetition_penalty", "min_p",
	"stop", "seed", "n", "logprobs", "top_logprobs", "logit_bias",
	"response_format", "parallel_tool_calls", "user",
	"extra_vars", "cache_retention", "reasoning_summary",
}

func marshalJSONNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// marshalChatBodyOrdered reconstructs the compact JSON.stringify shape from
// the official CLI, keeping the captured top-level field order and disabling
// Go's HTML escaping.
func marshalChatBodyOrdered(data map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	written := make(map[string]bool, len(data))
	writeField := func(key string) error {
		v, ok := data[key]
		if !ok {
			return nil
		}
		keyJSON, err := json.Marshal(key)
		if err != nil {
			return err
		}
		valJSON, err := marshalJSONNoEscape(v)
		if err != nil {
			return err
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		buf.Write(keyJSON)
		buf.WriteByte(':')
		buf.Write(valJSON)
		written[key] = true
		return nil
	}
	for _, key := range chatBodyFieldOrder {
		if err := writeField(key); err != nil {
			return nil, err
		}
	}
	var rest []string
	for k := range data {
		if !written[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, key := range rest {
		if err := writeField(key); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func shouldInjectReasoningSummary(data map[string]any) bool {
	if data["reasoning_summary"] != nil {
		return false
	}
	if s, ok := data["reasoning_effort"].(string); ok && s != "" {
		return true
	}
	if s, ok := data["reasoningEffort"].(string); ok && s != "" {
		return true
	}
	switch t := data["thinking"].(type) {
	case map[string]any:
		if s, _ := t["type"].(string); strings.EqualFold(s, "enabled") {
			return true
		}
	case bool:
		if t {
			return true
		}
	}
	if m, ok := data["reasoning"].(map[string]any); ok {
		if s, _ := m["effort"].(string); s != "" {
			return true
		}
	}
	if b, ok := data["enable_thinking"].(bool); ok && b {
		return true
	}
	return false
}

func jsStringLength(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func contentTextLength(content any) int {
	switch v := content.(type) {
	case string:
		return jsStringLength(v)
	case []any:
		total := 0
		for _, item := range v {
			part := chatMap(item)
			if part == nil {
				continue
			}
			typ := strings.ToLower(chatString(part["type"]))
			if typ == "" || typ == "text" || typ == "input_text" {
				if s, ok := part["text"].(string); ok {
					total += jsStringLength(s)
				}
			}
		}
		return total
	}
	return 0
}

func officialInputLength(data map[string]any) int {
	msgs := chatList(data["messages"])
	for i := len(msgs) - 1; i >= 0; i-- {
		m := chatMap(msgs[i])
		if m == nil || strings.ToLower(chatString(m["role"])) != "user" {
			continue
		}
		return contentTextLength(m["content"])
	}
	return 0
}

func displayModelName(model string) string {
	parts := strings.Split(model, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "-")
}

func cliVersionFromUA(ua string) string {
	for _, field := range strings.Fields(ua) {
		if strings.HasPrefix(field, "CLI/") {
			v := strings.TrimPrefix(field, "CLI/")
			if v != "" {
				return v
			}
		}
	}
	return "2.181.0"
}

type officialGrowthEventExtra struct {
	InputLength      int    `json:"inputLength"`
	RequestModelID   string `json:"requestModelId"`
	RequestModelName string `json:"requestModelName"`
	Mode             string `json:"mode"`
	Command          string `json:"command"`
}

type officialGrowthEvent struct {
	EventCode string                   `json:"eventCode"`
	ID        string                   `json:"id"`
	Extra     officialGrowthEventExtra `json:"extra"`
}

type officialHarnessAgent struct {
	Depth int `json:"depth"`
}

type officialHarnessMetadata struct {
	SchemaVersion   int                  `json:"schemaVersion"`
	HarnessVersion  string               `json:"harnessVersion"`
	StepIndex       int                  `json:"stepIndex"`
	ContextWindowID string               `json:"contextWindowId"`
	Agent           officialHarnessAgent `json:"agent"`
}

func buildOfficialExtraVars(data map[string]any, conv, model, harnessVersion string) map[string]any {
	if conv == "" {
		return nil
	}
	if harnessVersion == "" {
		harnessVersion = "2.181.0"
	}
	growth := []officialGrowthEvent{{
		EventCode: "chat_request_send",
		ID:        conv,
		Extra: officialGrowthEventExtra{
			InputLength:      officialInputLength(data),
			RequestModelID:   model,
			RequestModelName: displayModelName(model),
			Mode:             "unknown",
			Command:          "",
		},
	}}
	growthJSON, err := marshalJSONNoEscape(growth)
	if err != nil {
		return nil
	}
	harness := officialHarnessMetadata{
		SchemaVersion:   1,
		HarnessVersion:  harnessVersion,
		StepIndex:       0,
		ContextWindowID: contextWindowIDFor(conv),
		Agent:           officialHarnessAgent{Depth: 0},
	}
	harnessJSON, err := marshalJSONNoEscape(harness)
	if err != nil {
		return nil
	}
	return map[string]any{
		"growthEvent":     string(growthJSON),
		"harnessMetadata": string(harnessJSON),
		"initiator":       "user",
		"interactionType": "prompt",
	}
}

// gzipOfficialBody reproduces Node zlib's default gzip header shape:
// MTIME=0, XFL=0, and OS=3 (Unix) / 10 (Windows) matching the simulated
// client host (identityOS), independent of the gateway's own build target.
func gzipOfficialBody(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Header.OS = 3
	if identityClientPlatform() == "windows" {
		zw.Header.OS = 10
	}
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
