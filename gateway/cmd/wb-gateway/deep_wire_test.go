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
		if err = prepareDeepWire(&p, base, profile, p.Model, ""); err != nil {
			t.Fatal(err)
		}
		h := p.Upstream.Headers
		id := h["X-Request-ID"]
		turn := h["X-Conversation-Request-ID"]
		newConv := h["X-Conversation-ID"]
		if newConv == conv {
			t.Fatal("stale conversation id reused", profile)
		}
		wantBaggage := "codebuddy.session_id=" + newConv + ",codebuddy.conversation_request_id=" + turn
		if profile == "vscode" {
			wantBaggage = "request=" + turn
			if len(newConv) != 32 {
				t.Fatal("vscode conversation id shape")
			}
		} else if len(newConv) != 36 || newConv[14] != '7' {
			t.Fatal("sdk conversation id shape", profile)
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

func TestDeepWireSessionConversationAndContextWindow(t *testing.T) {
	if got := conversationIDFor("u1", "session-a"); got != "ddf213a7-fee2-4605-a740-013962f69781" {
		t.Fatalf("conversationIDFor mismatch: %q", got)
	}
	if got := conversationIDFor("u1", "  "); got != "" {
		t.Fatalf("empty session should not derive: %q", got)
	}
	base := map[string]string{
		"X-Conversation-ID":         "01a27dde-7b6f-7336-86b9-477e90d40823",
		"X-Conversation-Message-ID": "msg",
		"X-Request-ID":              "msg",
		"X-Root-Request-ID":         "turn",
		"X-Conversation-Request-ID": "turn",
		"baggage":                   "codebuddy.session_id=01a27dde-7b6f-7336-86b9-477e90d40823,codebuddy.conversation_request_id=turn",
	}
	run := func(uid, session string) (headers map[string]string, body map[string]any) {
		t.Helper()
		p, err := deepProtocol("chat", map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hello"}}}, "deepseek-v4.1-flash-sg", "You are a helpful assistant.")
		if err != nil {
			t.Fatal(err)
		}
		p.Upstream.AccountUID = uid
		if err := prepareDeepWire(&p, base, "desktop_compat", p.Model, session); err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(bytes.NewReader(p.Upstream.Body))
		if err != nil {
			t.Fatal(err)
		}
		defer z.Close()
		if err := json.NewDecoder(z).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return p.Upstream.Headers, body
	}
	h1, b1 := run("u1", "session-a")
	h2, b2 := run("u1", "session-a")
	hOtherSession, _ := run("u1", "session-b")
	hOtherUID, _ := run("u2", "session-a")
	conv := "ddf213a7-fee2-4605-a740-013962f69781"
	if h1["X-Conversation-ID"] != conv || h2["X-Conversation-ID"] != conv ||
		h1["baggage"] != "codebuddy.session_id="+conv+",codebuddy.conversation_request_id="+h1["X-Conversation-Request-ID"] {
		t.Fatalf("session conv not stable: %q %q %q", h1["X-Conversation-ID"], h2["X-Conversation-ID"], h1["baggage"])
	}
	if hOtherSession["X-Conversation-ID"] == conv || hOtherUID["X-Conversation-ID"] == conv {
		t.Fatal("conversation id not isolated by session/account")
	}
	growthOf := func(body map[string]any, conv string) map[string]any {
		ev := chatMap(body["extra_vars"])
		var growth []map[string]any
		if err := json.Unmarshal([]byte(chatString(ev["growthEvent"])), &growth); err != nil || len(growth) != 1 {
			t.Fatalf("growthEvent: %v", ev["growthEvent"])
		}
		if growth[0]["id"] != conv {
			t.Fatalf("growth id %v want %s", growth[0]["id"], conv)
		}
		return chatMap(growth[0]["extra"])
	}
	growthOf(b1, conv)
	growthOf(b2, conv)
	harnessOf := func(body map[string]any) map[string]any {
		ev := chatMap(body["extra_vars"])
		var harness map[string]any
		if err := json.Unmarshal([]byte(chatString(ev["harnessMetadata"])), &harness); err != nil {
			t.Fatal(err)
		}
		return harness
	}
	hw1, hw2 := harnessOf(b1), harnessOf(b2)
	if hw1["contextWindowId"] != contextWindowIDFor(conv) || hw1["contextWindowId"] != hw2["contextWindowId"] ||
		hw1["stepIndex"] != float64(0) {
		t.Fatalf("harness context window not stable: %v %v", hw1, hw2)
	}
	// Without a session key the old snapshot conversation id must not stick.
	hNo1, _ := run("u1", "")
	hNo2, _ := run("u1", "")
	if hNo1["X-Conversation-ID"] == base["X-Conversation-ID"] || hNo1["X-Conversation-ID"] == hNo2["X-Conversation-ID"] {
		t.Fatalf("no-session conv should be fresh per request: %q %q", hNo1["X-Conversation-ID"], hNo2["X-Conversation-ID"])
	}
}
