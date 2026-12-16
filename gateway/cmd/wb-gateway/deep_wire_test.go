package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"testing"
)

func TestDeepWire(t *testing.T) {
	conv := "01a27dde-7b6f-7336-86b9-477e90d40823"
	base := map[string]string{"X-Conversation-ID": conv, "X-Conversation-Message-ID": "msg", "X-Request-ID": "msg", "X-Root-Request-ID": "turn", "X-Conversation-Request-ID": "turn", "X-Model-ID": "snapshot", "baggage": "request=turn"}
	last := ""
	for _, profile := range []string{"", "cli", "vscode", "desktop_compat"} {
		p, err := deepProtocol("chat", map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hello"}}}, "deepseek-v4.1-flash-sg", "You are a helpful assistant.")
		if err != nil {
			t.Fatal(err)
		}
		if err = prepareDeepWire(&p, base, profile, p.Model); err != nil {
			t.Fatal(err)
		}
		h := p.Upstream.Headers
		id := h["X-Request-ID"]
		turn := h["X-Conversation-Request-ID"]
		wantBaggage := "codebuddy.session_id=" + conv + ",codebuddy.conversation_request_id=" + turn
		if profile == "vscode" {
			wantBaggage = "request=" + turn
		}
		if id == last || len(id) != 32 || len(turn) != 32 || h["X-Conversation-Message-ID"] != id || h["X-Root-Request-ID"] != turn || h["baggage"] != wantBaggage || h["X-Model-ID"] != p.Model || base["X-Request-ID"] != "msg" {
			t.Fatal(profile)
		}
		last = id
		z, e := gzip.NewReader(bytes.NewReader(p.Upstream.Body))
		if e != nil {
			t.Fatal(e)
		}
		defer z.Close()
		d := json.NewDecoder(z)
		var obj map[string]any
		if err = d.Decode(&obj); err != nil {
			t.Fatal(err)
		}
		msgs := chatList(obj["messages"])
		if len(msgs) != 2 || chatMap(msgs[0])["role"] != "system" || obj["model"] != p.Model {
			t.Fatal("body")
		}
		if profile != "vscode" {
			if obj["cache_retention"] != "long" || obj["extra_vars"] == nil {
				t.Fatal("sdk body fields")
			}
			if chatMap(msgs[1])["conversationRequestId"] != turn || chatMap(msgs[1])["agent"] != "cli" {
				t.Fatal("turn")
			}
			if len(p.Upstream.Wire) == 0 || p.Upstream.Headers["Content-Encoding"] != "gzip" {
				t.Fatal("wire headers")
			}
			if len(p.Upstream.Body) < 10 || !bytes.Equal(p.Upstream.Body[:10], []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03}) {
				t.Fatalf("gzip header: %x", p.Upstream.Body[:min(10, len(p.Upstream.Body))])
			}
		}
	}
}
