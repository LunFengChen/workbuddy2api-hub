package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func fakeOAuthIdentity(t *testing.T) (map[string]string, string, string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"sub": "testuid123",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iss": "https://www.workbuddy.ai/auth/realms/copilot",
	})
	token := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
	doc := diskCredential{UID: "testuid123", Realm: "intl", AccessToken: token}
	info := diskAccountDetails{Product: "workbuddy", Domain: "www.workbuddy.ai"}
	_, _, h, _, ok := diskIdentity(doc, info, &diskAccountOptions{})
	if !ok {
		t.Fatal("identity rejected")
	}
	return h, token, "testuid123"
}

func TestWindowsAndMacX64IdentityOverridesFollowSimulatedHost(t *testing.T) {
	t.Setenv("WB_IDENTITY_OS", "Windows")
	t.Setenv("WB_IDENTITY_ARCH", "x64")
	h, _, _ := fakeOAuthIdentity(t)
	if h["X-Client-Platform"] != "windows" || h["x-stainless-os"] != "Windows" || h["x-stainless-arch"] != "x64" {
		t.Fatalf("windows identity: platform=%q os=%q arch=%q", h["X-Client-Platform"], h["x-stainless-os"], h["x-stainless-arch"])
	}
	body, err := gzipOfficialBody([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(body) < 10 || body[9] != 10 {
		t.Fatalf("windows gzip OS byte: %x", body[:min(10, len(body))])
	}
	t.Setenv("WB_IDENTITY_OS", "MacOS")
	t.Setenv("WB_IDENTITY_ARCH", "x64")
	h, _, _ = fakeOAuthIdentity(t)
	if h["X-Client-Platform"] != "macos" || h["x-stainless-os"] != "MacOS" || h["x-stainless-arch"] != "x64" {
		t.Fatalf("mac x64 identity: platform=%q os=%q arch=%q", h["X-Client-Platform"], h["x-stainless-os"], h["x-stainless-arch"])
	}
	body, err = gzipOfficialBody([]byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(body) < 10 || body[9] != 3 {
		t.Fatalf("mac gzip OS byte: %x", body[:min(10, len(body))])
	}
}

func TestOfficialDesktopIdentityAndWireOrder(t *testing.T) {
	h, token, uid := fakeOAuthIdentity(t)
	if h["X-Client-Version"] != "5.12.5" || h["X-Client-Platform"] != "macos" || h["X-Client-Product"] != "workbuddy-ai" {
		t.Fatalf("client identity: %q %q %q", h["X-Client-Version"], h["X-Client-Platform"], h["X-Client-Product"])
	}
	if h["User-Agent"] != "WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0" {
		t.Fatalf("ua: %q", h["User-Agent"])
	}
	if h["X-IDE-Type"] != "WorkBuddy" || h["X-IDE-Name"] != "WorkBuddy" || h["X-IDE-Version"] != "5.12.5" {
		t.Fatal("ide identity")
	}
	if h["x-stainless-package-version"] != "7.39.0" || h["x-stainless-os"] != "MacOS" || h["x-stainless-arch"] != "arm64" || h["x-stainless-runtime-version"] != "v22.21.1" {
		t.Fatal("stainless identity")
	}
	if h["x-stainless-timeout"] != "" || h["Origin"] != "" || h["Referer"] != "" || h["Accept-Language"] != "" || h["X-CodeBuddy-Request"] != "" {
		t.Fatal("unexpected legacy browser headers")
	}
	if h["X-Requested-With"] != "XMLHttpRequest" || h["x-codebuddy-request"] != "1" || h["X-Product"] != "SaaS" || h["X-Private-Data"] != "true" {
		t.Fatal("common headers")
	}
	if h["Authorization"] != "Bearer "+token || h["X-User-Id"] != uid || h["X-Domain"] != "www.workbuddy.ai" {
		t.Fatal("oauth headers")
	}
	baseConv := h["X-Conversation-ID"]
	if len(baseConv) != 36 || baseConv[14] != '7' || !strings.Contains("89ab", string(baseConv[19])) {
		t.Fatalf("conv not UUIDv7: %q", baseConv)
	}

	p, err := deepProtocol("chat", map[string]any{
		"messages":         []any{map[string]any{"role": "user", "content": "hello"}},
		"reasoning_effort": "high",
	}, "deepseek-v4.1-flash", "You are CodeBuddy.")
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareDeepWire(&p, h, "", p.Model, ""); err != nil {
		t.Fatal(err)
	}
	u := p.Upstream
	wantNames := []string{
		"Accept", "Content-Type", "X-Requested-With",
		"x-stainless-arch", "x-stainless-lang", "x-stainless-os",
		"x-stainless-package-version", "x-stainless-retry-count",
		"x-stainless-runtime", "x-stainless-runtime-version",
		"X-Conversation-ID", "X-Agent-Purpose",
		"X-IDE-Type", "X-IDE-Name", "X-IDE-Version",
		"X-Agent-Intent", "X-Agent-Runtime",
		"X-Client-Version", "X-Client-Platform", "X-Client-Product",
		"X-Private-Data", "x-codebuddy-request",
		"X-Request-ID", "X-Conversation-Message-ID",
		"X-Conversation-Request-ID", "X-Root-Request-ID",
		"X-Agent-Type", "baggage", "Content-Encoding",
		"traceparent", "b3", "X-B3-TraceId", "X-B3-ParentSpanId",
		"X-B3-SpanId", "X-B3-Sampled", "X-Trace-ID",
		"Authorization", "X-User-Id", "X-Domain", "X-Product", "User-Agent",
	}
	if len(u.Wire) != len(wantNames) {
		t.Fatalf("wire headers len=%d want %d: %+v", len(u.Wire), len(wantNames), u.Wire)
	}
	values := map[string]string{}
	for i, name := range wantNames {
		if u.Wire[i].Name != name {
			t.Fatalf("wire[%d]=%q want %q", i, u.Wire[i].Name, name)
		}
		values[name] = u.Wire[i].Value
	}
	if values["Accept"] != "application/json" || values["Content-Encoding"] != "gzip" {
		t.Fatal("accept/content-encoding")
	}
	if values["X-Request-ID"] != values["X-Conversation-Message-ID"] || values["X-Conversation-Request-ID"] != values["X-Root-Request-ID"] {
		t.Fatal("id pairing")
	}
	if len(values["X-Request-ID"]) != 32 || values["X-Request-ID"][12] != '7' {
		t.Fatalf("request id not UUIDv7 hex: %q", values["X-Request-ID"])
	}
	conv := values["X-Conversation-ID"]
	if conv == baseConv || len(conv) != 36 || conv[14] != '7' || !strings.Contains("89ab", string(conv[19])) {
		t.Fatalf("fresh conv not UUIDv7: %q", conv)
	}
	wantBaggage := "codebuddy.session_id=" + conv + ",codebuddy.conversation_request_id=" + values["X-Conversation-Request-ID"]
	if values["baggage"] != wantBaggage {
		t.Fatalf("baggage %q", values["baggage"])
	}
	b3parts := strings.Split(values["b3"], "-")
	if len(b3parts) != 4 || b3parts[1] != values["X-B3-SpanId"] || b3parts[2] != "1" || b3parts[3] != values["X-B3-ParentSpanId"] {
		t.Fatalf("b3 %q", values["b3"])
	}
	if values["traceparent"] != "00-"+values["X-Trace-ID"]+"-"+values["X-B3-SpanId"]+"-01" {
		t.Fatalf("traceparent %q", values["traceparent"])
	}
	if len(u.Body) < 10 || !bytes.Equal(u.Body[:10], []byte{0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3}) {
		t.Fatalf("gzip header %x", u.Body[:min(10, len(u.Body))])
	}
	zr, err := gzip.NewReader(bytes.NewReader(u.Body))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	zr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), `{"model":"deepseek-v4.1-flash","messages":[`) || !strings.Contains(string(raw), `"extra_vars":{`) || !strings.Contains(string(raw), `"cache_retention":"long","reasoning_summary":"auto"}`) {
		t.Fatalf("body shape: %.300s", raw)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	msgs := chatList(obj["messages"])
	lastMsg := chatMap(msgs[len(msgs)-1])
	if lastMsg["agent"] != "cli" || lastMsg["conversationRequestId"] != values["X-Conversation-Request-ID"] {
		t.Fatalf("last message fields: %v", lastMsg)
	}
	ev := chatMap(obj["extra_vars"])
	var growth []map[string]any
	if err := json.Unmarshal([]byte(chatString(ev["growthEvent"])), &growth); err != nil || len(growth) != 1 {
		t.Fatalf("growthEvent: %v", ev["growthEvent"])
	}
	if growth[0]["eventCode"] != "chat_request_send" || growth[0]["id"] != conv {
		t.Fatal("growth event fields")
	}
	extra := chatMap(growth[0]["extra"])
	if extra["inputLength"] != float64(5) || extra["requestModelName"] != "Deepseek-V4.1-Flash" {
		t.Fatalf("growth extra: %v", extra)
	}
	var harness map[string]any
	if err := json.Unmarshal([]byte(chatString(ev["harnessMetadata"])), &harness); err != nil || harness["harnessVersion"] != "2.181.0" || harness["contextWindowId"] != contextWindowIDFor(conv) {
		t.Fatalf("harnessMetadata: %v", ev["harnessMetadata"])
	}

	reqURL, _ := url.Parse("https://www.workbuddy.ai/v2/chat/completions")
	wire, err := buildRawRequestBytes(reqURL, "POST", u.Wire, u.Body, false)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitN(string(wire), "\r\n\r\n", 2)
	headerLines := strings.Split(lines[0], "\r\n")
	if headerLines[0] != "POST /v2/chat/completions HTTP/1.1" {
		t.Fatal(headerLines[0])
	}
	wantTail := []string{
		fmt.Sprintf("Content-Length: %d", len(u.Body)),
		"Accept-Encoding: gzip, compress, deflate, br",
		"Host: www.workbuddy.ai",
		"Connection: keep-alive",
	}
	gotTail := headerLines[len(headerLines)-len(wantTail):]
	for i := range wantTail {
		if gotTail[i] != wantTail[i] {
			t.Fatalf("wire tail[%d]=%q want %q", i, gotTail[i], wantTail[i])
		}
	}
}

func TestOfficialClientHelloJA3(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rawCh := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		length := int(binary.BigEndian.Uint16(header[3:5]))
		body := make([]byte, length)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		rawCh <- append(header, body...)
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wireTLSHandshake(context.Background(), conn, "www.workbuddy.ai")
	_ = conn.Close()
	var raw []byte
	select {
	case raw = <-rawCh:
	case <-time.After(5 * time.Second):
		t.Fatal("no ClientHello captured")
	}
	ja3, err := ja3FromClientHello(raw)
	if err != nil {
		t.Fatal(err)
	}
	const wantJA3 = "771,4865-4866-4867-49199-49195-49200-49196-49191-52393-52392-49161-49171-49162-49172-156-157-47-53,0-23-65281-10-11-35-13-51-45-43,29-23-24,0"
	if ja3 != wantJA3 {
		t.Fatalf("JA3 mismatch:\n got %s\nwant %s", ja3, wantJA3)
	}
	sum := md5.Sum([]byte(ja3))
	if hex.EncodeToString(sum[:]) != "71dc8c533dd919ae9f4963224a4ba8fd" {
		t.Fatal("JA3 md5 mismatch")
	}
}

func ja3FromClientHello(raw []byte) (string, error) {
	var handshake []byte
	for off := 0; off+5 <= len(raw); {
		typ := raw[off]
		ln := int(binary.BigEndian.Uint16(raw[off+3 : off+5]))
		if off+5+ln > len(raw) {
			return "", fmt.Errorf("truncated record")
		}
		if typ == 22 {
			handshake = append(handshake, raw[off+5:off+5+ln]...)
		}
		off += 5 + ln
	}
	if len(handshake) < 4 || handshake[0] != 1 {
		return "", fmt.Errorf("not ClientHello")
	}
	bodyLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if len(handshake) < 4+bodyLen {
		return "", fmt.Errorf("truncated ClientHello")
	}
	body := handshake[4 : 4+bodyLen]
	if len(body) < 34 {
		return "", fmt.Errorf("short ClientHello")
	}
	off := 34
	if off >= len(body) {
		return "", fmt.Errorf("short session")
	}
	off += 1 + int(body[off])
	if off+2 > len(body) {
		return "", fmt.Errorf("short ciphers")
	}
	cipherLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+cipherLen > len(body) {
		return "", fmt.Errorf("bad ciphers")
	}
	var ciphers []string
	for pos := off; pos < off+cipherLen; pos += 2 {
		ciphers = append(ciphers, fmt.Sprint(binary.BigEndian.Uint16(body[pos:pos+2])))
	}
	off += cipherLen
	if off >= len(body) {
		return "", fmt.Errorf("short compression")
	}
	off += 1 + int(body[off])
	if off+2 > len(body) {
		return "", fmt.Errorf("short extensions")
	}
	extLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := off + extLen
	if end > len(body) {
		return "", fmt.Errorf("bad extensions")
	}
	var exts, groups, ecpf []string
	var extData = map[uint16][]byte{}
	for off+4 <= end {
		typ := binary.BigEndian.Uint16(body[off : off+2])
		ln := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+ln > end {
			return "", fmt.Errorf("bad extension")
		}
		data := body[off : off+ln]
		exts = append(exts, fmt.Sprint(typ))
		extData[typ] = data
		off += ln
	}
	if gd := extData[10]; len(gd) >= 2 {
		gl := int(binary.BigEndian.Uint16(gd[:2]))
		for pos := 2; pos < 2+gl && pos+2 <= len(gd); pos += 2 {
			groups = append(groups, fmt.Sprint(binary.BigEndian.Uint16(gd[pos:pos+2])))
		}
	}
	if ed := extData[11]; len(ed) >= 1 {
		n := int(ed[0])
		for pos := 1; pos < 1+n && pos < len(ed); pos++ {
			ecpf = append(ecpf, fmt.Sprint(ed[pos]))
		}
	}
	if _, ok := extData[16]; ok {
		return "", fmt.Errorf("ALPN unexpectedly present")
	}
	ecpfField := ""
	if len(ecpf) > 0 {
		ecpfField = ecpf[0]
	}
	return "771," + strings.Join(ciphers, "-") + "," + strings.Join(exts, "-") + "," + strings.Join(groups, "-") + "," + ecpfField, nil
}

func TestRawWireTransportRoundTripReuse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type capture struct {
		lines []string
		body  []byte
	}
	caps := make(chan capture, 4)
	accepts := make(chan int, 2)
	go func() {
		serverConns := 0
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			serverConns++
			accepts <- serverConns
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for n := 0; n < 2; n++ {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					lines := []string{strings.TrimRight(line, "\r\n")}
					contentLen := 0
					for {
						h, err := br.ReadString('\n')
						if err != nil {
							return
						}
						h = strings.TrimRight(h, "\r\n")
						if h == "" {
							break
						}
						lines = append(lines, h)
						if strings.HasPrefix(strings.ToLower(h), "content-length:") {
							fmt.Sscanf(strings.TrimSpace(h[len("content-length:"):]), "%d", &contentLen)
						}
					}
					body := make([]byte, contentLen)
					if _, err := io.ReadFull(br, body); err != nil {
						return
					}
					caps <- capture{lines: lines, body: body}
					if n == 0 {
						io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"+
							"6\r\ndata:\n\r\nc\r\nhello world!\r\n0\r\n\r\n")
					} else {
						var gz bytes.Buffer
						zw := gzip.NewWriter(&gz)
						zw.Write([]byte("data: second\n\n"))
						zw.Close()
						fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", gz.Len())
						c.Write(gz.Bytes())
					}
				}
			}(conn)
		}
	}()
	rt := newRawWireTransport()
	headers := []wireHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "x-stainless-arch", Value: "arm64"},
		{Name: "Content-Encoding", Value: "gzip"},
		{Name: "traceparent", Value: "00-abc-def-01"},
		{Name: "User-Agent", Value: "WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0"},
	}
	u := &url.URL{Scheme: "http", Host: ln.Addr().String(), Path: "/v2/chat/completions"}
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest("POST", u.String(), nil)
		body := []byte(fmt.Sprintf("payload-%d", i))
		resp, err := rt.RoundTrip(context.Background(), req, headers, body)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && string(got) != "data:\nhello world!" {
			t.Fatalf("first body %q", got)
		}
		if i == 1 && string(got) != "data: second\n\n" {
			t.Fatalf("second body %q", got)
		}
		cap := <-caps
		if cap.lines[0] != "POST /v2/chat/completions HTTP/1.1" {
			t.Fatal(cap.lines[0])
		}
		last := cap.lines[len(cap.lines)-4:]
		want := []string{
			fmt.Sprintf("Content-Length: %d", len(body)),
			"Accept-Encoding: gzip, compress, deflate, br",
			"Host: " + ln.Addr().String(),
			"Connection: keep-alive",
		}
		for j := range want {
			if last[j] != want[j] {
				t.Fatalf("req %d tail[%d]=%q want %q\nall=%v", i, j, last[j], want[j], cap.lines)
			}
		}
	}
	if first := <-accepts; first != 1 {
		t.Fatal("unexpected")
	}
	select {
	case n := <-accepts:
		if n != 1 {
			t.Fatalf("connection was not reused: accepts=%d", n)
		}
	case <-time.After(50 * time.Millisecond):
	}
}

func TestRawWireTLSRoundTrip(t *testing.T) {
	seen := make(chan []string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		seen <- []string{r.Header.Get("Accept"), r.Header.Get("User-Agent"), r.Header.Get("x-stainless-arch")}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: ok\n\n")
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	old := wireTLSRootCAs
	wireTLSRootCAs = pool
	defer func() { wireTLSRootCAs = old }()

	rt := newRawWireTransport()
	headers := []wireHeader{
		{Name: "Accept", Value: "application/json"},
		{Name: "x-stainless-arch", Value: "arm64"},
		{Name: "User-Agent", Value: "WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0"},
	}
	req, _ := http.NewRequest("POST", srv.URL+"/v2/chat/completions", nil)
	resp, err := rt.RoundTrip(context.Background(), req, headers, []byte(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !strings.Contains(string(body), "data: ok") {
		t.Fatalf("body=%q err=%v", body, err)
	}
	got := <-seen
	if got[0] != "application/json" || got[1] != "WorkBuddy/5.12.5 workbuddy-ai/5.12.5 CLI/2.181.0" || got[2] != "arm64" {
		t.Fatalf("server saw %v", got)
	}
}
