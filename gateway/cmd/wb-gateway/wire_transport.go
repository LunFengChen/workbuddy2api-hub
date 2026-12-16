package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	utls "github.com/refraction-networking/utls"
)

// wireHeader keeps the exact header name casing and emission order. Go's
// net/http canonicalizes names and sorts map keys, which is observable on the
// wire and does not match the official Electron/BoringSSL HTTP/1.1 client.
type wireHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// wireTLSRootCAs is only replaced by tests. Nil means the system pool.
var wireTLSRootCAs *x509.CertPool

var officialCipherSuites = []uint16{
	tls.TLS_AES_128_GCM_SHA256,
	tls.TLS_AES_256_GCM_SHA384,
	tls.TLS_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

var officialSigAlgs = []utls.SignatureScheme{
	0x0403,
	0x0804,
	0x0401,
	0x0503,
	0x0805,
	0x0501,
	0x0806,
	0x0601,
	0x0201,
}

// officialHelloSpec reproduces the Electron 37.10.3 / BoringSSL ClientHello
// captured from the official 5.12.5 desktop sidecar: no ALPN, X25519 key
// share, X25519/P-256/P-384 groups and the 18 BoringSSL cipher suites.
func officialHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin:         tls.VersionTLS12,
		TLSVersMax:         tls.VersionTLS13,
		CipherSuites:       officialCipherSuites,
		CompressionMethods: []byte{0},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.UtlsExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{
				Renegotiation: utls.RenegotiateOnceAsClient,
			},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{
				utls.X25519,
				utls.CurveP256,
				utls.CurveP384,
			}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SessionTicketExtension{},
			&utls.SignatureAlgorithmsExtension{
				SupportedSignatureAlgorithms: officialSigAlgs,
			},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{
				{Group: utls.X25519},
			}},
			&utls.PSKKeyExchangeModesExtension{
				Modes: []uint8{utls.PskModeDHE},
			},
			&utls.SupportedVersionsExtension{Versions: []uint16{
				tls.VersionTLS13,
				tls.VersionTLS12,
			}},
		},
	}
}

// rawWireTransport speaks HTTP/1.1 with pseudo-header order/casing preserved
// and a BoringSSL-compatible uTLS ClientHello. It keeps one readLoop goroutine
// per persistent connection so idle peer closes are detected without probing
// (which would poison an idle TLS connection).
type rawWireTransport struct {
	dial dialFunc
	mu   sync.Mutex
	idle map[string][]*wirePersistConn
}

func newRawWireTransport() *rawWireTransport {
	return &rawWireTransport{
		dial: dialUpstream((&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext),
		idle: make(map[string][]*wirePersistConn),
	}
}

type wireCall struct {
	method   string
	respCh   chan wireResponse
	bodyDone chan bool
	idleAck  chan struct{}
}

type wireResponse struct {
	resp *http.Response
	err  error
}

type wirePersistConn struct {
	conn     net.Conn
	br       *bufio.Reader
	rt       *rawWireTransport
	key      string
	reqCh    chan *wireCall
	closed   chan struct{}
	closeOne sync.Once
	idleAtMu sync.Mutex
	idleAt   time.Time
}

func (pc *wirePersistConn) closeConn() {
	pc.closeOne.Do(func() {
		_ = pc.conn.Close()
		close(pc.closed)
	})
}

func (pc *wirePersistConn) isClosed() bool {
	select {
	case <-pc.closed:
		return true
	default:
		return false
	}
}

func (rt *rawWireTransport) newPersistConn(conn net.Conn, br *bufio.Reader, key string) *wirePersistConn {
	pc := &wirePersistConn{
		conn:   conn,
		br:     br,
		rt:     rt,
		key:    key,
		reqCh:  make(chan *wireCall, 1),
		closed: make(chan struct{}),
	}
	go pc.readLoop()
	return pc
}

func (rt *rawWireTransport) takeIdle(key string) *wirePersistConn {
	now := time.Now()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	list := rt.idle[key]
	for len(list) > 0 {
		last := len(list) - 1
		pc := list[last]
		list = list[:last]
		rt.idle[key] = list
		if pc.isClosed() || now.Sub(pc.idleSince()) > 90*time.Second {
			pc.closeConn()
			continue
		}
		return pc
	}
	delete(rt.idle, key)
	return nil
}

// idleSince is stored separately from readLoop state to avoid a data race.
func (pc *wirePersistConn) idleSince() time.Time {
	pc.idleAtMu.Lock()
	defer pc.idleAtMu.Unlock()
	return pc.idleAt
}

func (rt *rawWireTransport) putIdle(pc *wirePersistConn) {
	pc.idleAtMu.Lock()
	pc.idleAt = time.Now()
	pc.idleAtMu.Unlock()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if pc.isClosed() {
		return
	}
	list := rt.idle[pc.key]
	if len(list) >= 64 {
		old := list[0]
		list = list[1:]
		old.closeConn()
	}
	rt.idle[pc.key] = append(list, pc)
}

func (pc *wirePersistConn) readLoop() {
	defer pc.closeConn()
	for {
		// While idle this Peek detects FIN/RST from the peer without touching
		// the TLS state and without consuming any response byte.
		if _, err := pc.br.Peek(1); err != nil {
			select {
			case call := <-pc.reqCh:
				select {
				case call.respCh <- wireResponse{err: err}:
				default:
				}
			default:
			}
			return
		}
		var call *wireCall
		select {
		case call = <-pc.reqCh:
		case <-pc.closed:
			return
		}
		var resp *http.Response
		for {
			r, err := http.ReadResponse(pc.br, &http.Request{Method: call.method})
			if err != nil {
				select {
				case call.respCh <- wireResponse{err: err}:
				default:
				}
				return
			}
			if r.StatusCode >= 100 && r.StatusCode < 200 {
				_ = r.Body.Close()
				continue
			}
			resp = r
			break
		}
		fb := &wireFramingBody{
			body:     resp.Body,
			pc:       pc,
			call:     call,
			expected: resp.ContentLength,
			chunked:  wireIsChunked(resp),
			noReuse:  resp.Close,
		}
		resp.Body = fb
		call.respCh <- wireResponse{resp: resp}
		select {
		case reuse := <-call.bodyDone:
			if !reuse {
				return
			}
			rt := pc.rt
			rt.putIdle(pc)
			close(call.idleAck)
		case <-pc.closed:
			return
		}
	}
}

func wireIsChunked(resp *http.Response) bool {
	for _, te := range resp.TransferEncoding {
		if strings.EqualFold(te, "chunked") {
			return true
		}
	}
	return false
}

// wireFramingBody wraps http.ReadResponse's body so readLoop can safely return
// the connection to the pool only after the response body has been consumed.
type wireFramingBody struct {
	body     io.ReadCloser
	pc       *wirePersistConn
	call     *wireCall
	expected int64
	chunked  bool
	noReuse  bool
	read     int64
	sawEOF   bool
	done     bool
	stop     func() bool
}

func (b *wireFramingBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	b.read += int64(n)
	if err == io.EOF {
		b.sawEOF = true
		reuse := !b.noReuse && b.cleanComplete()
		b.finish(reuse)
	} else if err != nil {
		b.finish(false)
	}
	return n, err
}

func (b *wireFramingBody) Close() error {
	if b.done {
		return nil
	}
	err := b.body.Close()
	if !b.done {
		reuse := !b.noReuse && b.cleanComplete()
		b.finish(reuse)
	}
	return err
}

func (b *wireFramingBody) cleanComplete() bool {
	if b.chunked || b.expected < 0 {
		return b.sawEOF
	}
	return b.read >= b.expected
}

func (b *wireFramingBody) finish(reuse bool) {
	if b.done {
		return
	}
	b.done = true
	if b.stop != nil {
		if b.stop() == false {
			// The request context was already cancelled and the watcher may
			// have set an expired deadline on the socket.
			reuse = false
		}
	}
	if reuse {
		if b.pc.isClosed() || b.pc.br.Buffered() != 0 {
			reuse = false
		} else {
			_ = b.pc.conn.SetDeadline(time.Time{})
		}
	}
	if !reuse {
		b.pc.closeConn()
		return
	}
	select {
	case b.call.bodyDone <- true:
		select {
		case <-b.call.idleAck:
		case <-b.pc.closed:
		}
	case <-b.pc.closed:
	}
}

type wireDecodedBody struct {
	r       io.Reader
	closers []io.Closer
}

func (b *wireDecodedBody) Read(p []byte) (int, error) { return b.r.Read(p) }
func (b *wireDecodedBody) Close() error {
	var first error
	for _, c := range b.closers {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func hostHeaderValue(u *url.URL) string {
	host := u.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !((strings.EqualFold(u.Scheme, "https") && port == "443") || (strings.EqualFold(u.Scheme, "http") && port == "80")) {
		return host + ":" + port
	}
	return host
}

func wireReservedHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "connection", "content-length", "accept-encoding", "transfer-encoding", "proxy-connection", "proxy-authorization", "keep-alive", "upgrade", "te", "trailer":
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "x-wb-internal-") || lower == "idempotency-key" || lower == "x-idempotency-key"
}

func buildRawRequestBytes(u *url.URL, method string, headers []wireHeader, body []byte, absolute bool) ([]byte, error) {
	var buf bytes.Buffer
	target := u.RequestURI()
	if target == "" {
		target = "/"
	}
	if absolute {
		target = strings.ToLower(u.Scheme) + "://" + hostHeaderValue(u) + target
	}
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", method, target)
	seen := make(map[string]bool)
	for _, h := range headers {
		name, value := h.Name, h.Value
		if name == "" || strings.ContainsAny(name, "\r\n:") || strings.ContainsAny(value, "\r\n") {
			return nil, errors.New("invalid wire header")
		}
		lower := strings.ToLower(name)
		if wireReservedHeader(name) || seen[lower] {
			continue
		}
		seen[lower] = true
		buf.WriteString(name)
		buf.WriteString(": ")
		buf.WriteString(value)
		buf.WriteString("\r\n")
	}
	if method == http.MethodPost || len(body) > 0 {
		buf.WriteString("Content-Length: ")
		buf.WriteString(strconv.Itoa(len(body)))
		buf.WriteString("\r\n")
	}
	buf.WriteString("Accept-Encoding: gzip, compress, deflate, br\r\n")
	buf.WriteString("Host: ")
	buf.WriteString(hostHeaderValue(u))
	buf.WriteString("\r\n")
	buf.WriteString("Connection: keep-alive\r\n\r\n")
	buf.Write(body)
	return buf.Bytes(), nil
}

func (rt *rawWireTransport) RoundTrip(ctx context.Context, req *http.Request, headers []wireHeader, body []byte) (*http.Response, error) {
	u := req.URL
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("unsupported upstream URL")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	proxy, _ := ctx.Value(proxyContextKey{}).(*url.URL)
	key := wireConnKey(scheme, u.Hostname(), u.Port(), proxy,
		wireCredentialDiscriminator(headers))
	pc := rt.takeIdle(key)
	if pc == nil {
		conn, br, err := rt.dialTarget(ctx, scheme, u.Hostname(), u.Port(), proxy)
		if err != nil {
			return nil, err
		}
		pc = rt.newPersistConn(conn, br, key)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = pc.conn.SetDeadline(time.Now())
	})
	call := &wireCall{
		method:   req.Method,
		respCh:   make(chan wireResponse, 1),
		bodyDone: make(chan bool, 1),
		idleAck:  make(chan struct{}),
	}
	absolute := false
	if proxy != nil && scheme == "http" && (proxy.Scheme == "http" || proxy.Scheme == "https") {
		absolute = true
	}
	rawReq, err := buildRawRequestBytes(u, req.Method, headers, body, absolute)
	if err != nil {
		stop()
		pc.closeConn()
		return nil, err
	}
	select {
	case pc.reqCh <- call:
	default:
		stop()
		pc.closeConn()
		return nil, errors.New("connection busy")
	}
	if _, err := pc.conn.Write(rawReq); err != nil {
		stop()
		pc.closeConn()
		return nil, err
	}
	var wr wireResponse
	select {
	case wr = <-call.respCh:
	case <-pc.closed:
		select {
		case wr = <-call.respCh:
		default:
			wr = wireResponse{err: io.ErrUnexpectedEOF}
		}
	case <-ctx.Done():
		stop()
		pc.closeConn()
		return nil, ctx.Err()
	}
	if wr.err != nil {
		stop()
		pc.closeConn()
		return nil, wr.err
	}
	resp := wr.resp
	if fb, ok := resp.Body.(*wireFramingBody); ok {
		fb.stop = stop
	} else {
		stop()
	}
	if err := wrapWireDecompression(resp); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	resp.Request = req
	return resp, nil
}

func wrapWireDecompression(resp *http.Response) error {
	raw := strings.TrimSpace(resp.Header.Get("Content-Encoding"))
	if raw == "" || strings.EqualFold(raw, "identity") {
		return nil
	}
	var encs []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" && part != "identity" {
			encs = append(encs, part)
		}
	}
	if len(encs) == 0 {
		return nil
	}
	body := resp.Body
	r := io.Reader(body)
	var closers []io.Closer
	for i := len(encs) - 1; i >= 0; i-- {
		switch encs[i] {
		case "gzip", "x-gzip":
			zr, err := gzip.NewReader(r)
			if err != nil {
				_ = body.Close()
				return err
			}
			closers = append(closers, zr)
			r = zr
		case "deflate":
			zr, err := zlib.NewReader(r)
			if err != nil {
				_ = body.Close()
				return err
			}
			closers = append(closers, zr)
			r = zr
		case "br":
			r = brotli.NewReader(r)
		default:
			_ = body.Close()
			return fmt.Errorf("unsupported content encoding %q", encs[i])
		}
	}
	closers = append(closers, body)
	resp.Body = &wireDecodedBody{r: r, closers: closers}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	resp.Uncompressed = true
	return nil
}

// wireCredentialDiscriminator keeps different accounts on separate TCP/TLS
// connections even when they share the same upstream host and proxy. The
// official client has one connection per user/device; pooling several
// accounts over one TLS session would link them in upstream observations.
func wireCredentialDiscriminator(headers []wireHeader) string {
	var auth, apiKey, userID string
	for _, h := range headers {
		switch strings.ToLower(h.Name) {
		case "authorization":
			auth = h.Value
		case "x-api-key":
			apiKey = h.Value
		case "x-user-id":
			userID = h.Value
		}
	}
	if auth == "" && apiKey == "" && userID == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(auth + "\x00" + apiKey + "\x00" + userID))
	return hex.EncodeToString(sum[:16])
}

func wireConnKey(scheme, host, port string, proxy *url.URL, discriminator string) string {
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	key := scheme + "://" + net.JoinHostPort(strings.ToLower(host), port)
	if discriminator == "" {
		discriminator = "anonymous"
	}
	key += "|cred=" + discriminator
	if proxy != nil {
		key = proxy.Scheme + "://" + proxy.Host + "|" + key
	}
	return key
}

func (rt *rawWireTransport) dialTarget(ctx context.Context, scheme, host, port string, proxy *url.URL) (net.Conn, *bufio.Reader, error) {
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(host, port)
	var conn net.Conn
	var err error
	if proxy == nil {
		conn, err = rt.dial(ctx, "tcp", target)
		if err != nil {
			return nil, nil, err
		}
		if scheme == "https" {
			tconn, terr := wireTLSHandshake(ctx, conn, host)
			if terr != nil {
				_ = conn.Close()
				return nil, nil, terr
			}
			conn = tconn
		}
		return conn, bufio.NewReaderSize(conn, 32*1024), nil
	}
	switch proxy.Scheme {
	case "http", "https":
		paddr := proxy.Host
		if proxy.Port() == "" {
			if proxy.Scheme == "https" {
				paddr = net.JoinHostPort(proxy.Hostname(), "443")
			} else {
				paddr = net.JoinHostPort(proxy.Hostname(), "80")
			}
		}
		conn, err = rt.dial(ctx, "tcp", paddr)
		if err != nil {
			return nil, nil, err
		}
		if proxy.Scheme == "https" {
			tconn, terr := wireTLSHandshake(ctx, conn, proxy.Hostname())
			if terr != nil {
				_ = conn.Close()
				return nil, nil, terr
			}
			conn = tconn
		}
		if scheme == "http" {
			return conn, bufio.NewReaderSize(conn, 32*1024), nil
		}
		br := bufio.NewReader(conn)
		if err := wireProxyConnect(ctx, conn, br, target, proxy.User); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		if br.Buffered() != 0 {
			_ = conn.Close()
			return nil, nil, errors.New("proxy sent unexpected bytes after CONNECT")
		}
		tconn, terr := wireTLSHandshake(ctx, conn, host)
		if terr != nil {
			_ = conn.Close()
			return nil, nil, terr
		}
		return tconn, bufio.NewReaderSize(tconn, 32*1024), nil
	case "socks5", "socks5h":
		paddr := proxy.Host
		if proxy.Port() == "" {
			paddr = net.JoinHostPort(proxy.Hostname(), "1080")
		}
		conn, err = rt.dial(ctx, "tcp", paddr)
		if err != nil {
			return nil, nil, err
		}
		if err := wireSocks5Connect(ctx, conn, host, port, proxy.User); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		if scheme == "https" {
			tconn, terr := wireTLSHandshake(ctx, conn, host)
			if terr != nil {
				_ = conn.Close()
				return nil, nil, terr
			}
			conn = tconn
		}
		return conn, bufio.NewReaderSize(conn, 32*1024), nil
	default:
		return nil, nil, errors.New("unsupported proxy scheme")
	}
}

func wireTLSHandshake(ctx context.Context, conn net.Conn, serverName string) (net.Conn, error) {
	cfg := &utls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    wireTLSRootCAs,
	}
	uconn := utls.UClient(conn, cfg, utls.HelloCustom)
	if err := uconn.ApplyPreset(officialHelloSpec()); err != nil {
		return nil, err
	}
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := uconn.HandshakeContext(hctx); err != nil {
		return nil, err
	}
	return uconn, nil
}

func wireProxyBasicAuth(user *url.Userinfo) string {
	if user == nil {
		return ""
	}
	pass, _ := user.Password()
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user.Username()+":"+pass))
}

func wireProxyConnect(ctx context.Context, conn net.Conn, br *bufio.Reader, target string, user *url.Userinfo) error {
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if user != nil {
		buf.WriteString("Proxy-Authorization: ")
		buf.WriteString(wireProxyBasicAuth(user))
		buf.WriteString("\r\n")
	}
	buf.WriteString("\r\n")
	if _, err := conn.Write(buf.Bytes()); err != nil {
		return err
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return fmt.Errorf("proxy CONNECT failed: %s", resp.Status)
	}
	return nil
}

func wireSocks5Connect(ctx context.Context, conn net.Conn, host, port string, user *url.Userinfo) error {
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	defer conn.SetDeadline(time.Time{})
	methods := []byte{0x00}
	if user != nil {
		methods = append(methods, 0x02)
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 {
		return errors.New("socks5: bad version")
	}
	switch hdr[1] {
	case 0x00:
	case 0x02:
		if user == nil {
			return errors.New("socks5: authentication required")
		}
		pass, _ := user.Password()
		u, p := []byte(user.Username()), []byte(pass)
		if len(u) > 255 || len(p) > 255 {
			return errors.New("socks5: credentials too long")
		}
		auth := append([]byte{0x01, byte(len(u))}, u...)
		auth = append(auth, byte(len(p)))
		auth = append(auth, p...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		var ar [2]byte
		if _, err := io.ReadFull(conn, ar[:]); err != nil {
			return err
		}
		if ar[0] != 0x01 || ar[1] != 0x00 {
			return errors.New("socks5: authentication failed")
		}
	default:
		return errors.New("socks5: no acceptable authentication method")
	}
	pnum, err := strconv.Atoi(port)
	if err != nil || pnum < 0 || pnum > 65535 {
		return errors.New("socks5: invalid port")
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("socks5: hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(pnum>>8), byte(pnum))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var rep [4]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		return fmt.Errorf("socks5: connect failed (%d)", rep[1])
	}
	switch rep[3] {
	case 0x01:
		var skip [4 + 2]byte
		_, err = io.ReadFull(conn, skip[:])
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err == nil {
			skip := make([]byte, int(l[0])+2)
			_, err = io.ReadFull(conn, skip)
		}
	case 0x04:
		var skip [16 + 2]byte
		_, err = io.ReadFull(conn, skip[:])
	default:
		return errors.New("socks5: bad address type")
	}
	return err
}
