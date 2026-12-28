package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kgretzky/evilginx2/log"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

var FINGERPRINT_TYPES = []string{"chrome", "firefox", "safari", "ios", "randomized"}

// how long a failed h2 probe is remembered before retrying h2 for that host
const h2ReprobeInterval = 10 * time.Minute

func fingerprintHello(fp string) utls.ClientHelloID {
	switch fp {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "randomized":
		return utls.HelloRandomized
	default:
		return utls.HelloChrome_Auto
	}
}

// newFingerprintUConn builds a uTLS UConn with the requested ClientHello preset
// and forces the ALPN list that actually goes on the wire.
//
// Presets for chrome/firefox/safari/ios carry their own baked-in ALPN extension
// (["h2","http/1.1"]) that OVERRIDES Config.NextProtos while the preset is
// applied. Passing NextProtos: ["http/1.1"] alone does not stop those presets
// from advertising h2 - the HTTP/1.1 fallback transport would then end up
// speaking HTTP/1.1 into an HTTP/2 connection ("malformed HTTP response").
// To make the requested ALPN effective we materialise the preset as a
// ClientHelloSpec, replace its ALPN extension, and apply it with HelloCustom.
func newFingerprintUConn(rawConn net.Conn, host string, fp string, alpn []string) (*utls.UConn, error) {
	cfg := &utls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
		NextProtos:         alpn,
	}
	hello := fingerprintHello(fp)

	// HelloRandomized has no static spec; uTLS derives its (optional) ALPN
	// extension from Config.NextProtos, so the plain path is correct here.
	if fp == "randomized" {
		return utls.UClient(rawConn, cfg, hello), nil
	}

	spec, err := utls.UTLSIdToSpec(hello)
	if err != nil {
		return nil, err
	}
	replaced := false
	for i, ext := range spec.Extensions {
		if _, ok := ext.(*utls.ALPNExtension); ok {
			spec.Extensions[i] = &utls.ALPNExtension{AlpnProtocols: alpn}
			replaced = true
		}
	}
	if !replaced && len(alpn) > 0 {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: alpn})
	}

	uc := utls.UClient(rawConn, cfg, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uc, nil
}

// utlsDialContext dials raw TCP (through the configured proxy dialer when
// present) and wraps the connection in a uTLS client using the given
// ClientHello preset with the exact ALPN list requested.
//
// When requireH2 is true the handshake must negotiate h2 - otherwise the dial
// fails immediately instead of letting http2.Transport write the HTTP/2
// preface into an HTTP/1.1 connection.
func utlsDialContext(proxyDial func(network, addr string) (net.Conn, error), fp string, alpn []string, requireH2 bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var rawConn net.Conn
		if proxyDial != nil {
			rawConn, err = proxyDial(network, addr)
		} else {
			rawConn, err = (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		uc, err := newFingerprintUConn(rawConn, host, fp, alpn)
		if err != nil {
			rawConn.Close()
			return nil, err
		}
		if err := uc.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		if requireH2 {
			if cs := uc.ConnectionState(); cs.NegotiatedProtocol != "h2" {
				uc.Close()
				return nil, fmt.Errorf("fingerprint: server did not negotiate h2 (got %q)", cs.NegotiatedProtocol)
			}
		}
		return uc, nil
	}
}

type h2Probe struct {
	ok bool
	at time.Time
}

// hybridRoundTripper prefers HTTP/2 (uTLS-dialed) and falls back to HTTP/1.1
// per host. The h2 decision is cached per hostname with a TTL so a transient
// h2 failure does not pin the host to the h1 path forever.
type hybridRoundTripper struct {
	h1   *http.Transport
	h2   *http2.Transport
	mu   sync.Mutex
	seen map[string]h2Probe
}

func (rt *hybridRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()

	rt.mu.Lock()
	st, known := rt.seen[host]
	rt.mu.Unlock()

	tryH2 := !known || st.ok || time.Since(st.at) > h2ReprobeInterval
	if !tryH2 {
		return rt.h1.RoundTrip(req)
	}

	// Buffer the body once so an h2 failure can be retried over h1 without
	// losing it. Without this, a POST whose body was consumed by the failed h2
	// attempt is replayed with an empty body (credential posts silently die).
	var bodyBytes []byte
	hasBody := req.Body != nil && req.Body != http.NoBody
	if hasBody {
		var err error
		bodyBytes, err = io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		req.ContentLength = int64(len(bodyBytes))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyBytes)), nil
		}
	}

	resp, err := rt.h2.RoundTrip(req)
	if err == nil {
		rt.mu.Lock()
		rt.seen[host] = h2Probe{ok: true, at: time.Now()}
		rt.mu.Unlock()
		return resp, nil
	}

	rt.mu.Lock()
	rt.seen[host] = h2Probe{ok: false, at: time.Now()}
	rt.mu.Unlock()

	if hasBody {
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}
	return rt.h1.RoundTrip(req)
}

func newFingerprintedRoundTripper(proxyDial func(network, addr string) (net.Conn, error), fp string) http.RoundTripper {
	dialH1 := utlsDialContext(proxyDial, fp, []string{"http/1.1"}, false)
	dialH2 := utlsDialContext(proxyDial, fp, []string{"h2", "http/1.1"}, true)

	// When DialTLSContext is set, net/http ignores TLSClientConfig — the
	// custom dial performs the handshake itself (via uTLS). Keeping
	// TLSClientConfig here would be a no-op and misleading.
	h1 := &http.Transport{
		DialTLSContext:        dialH1,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	h2 := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			return dialH2(ctx, network, addr)
		},
	}
	return &hybridRoundTripper{h1: h1, h2: h2, seen: make(map[string]h2Probe)}
}

// getFingerprintRT returns the cached, fingerprinted RoundTripper for the
// currently configured type, or nil when fingerprinting is disabled.
//
// [FIX 4] Proxy dialer state participates in the cache key so that
// `config proxy ...` changes after the RT is built invalidate the cache and
// rebuild with the new dialer. Without this, enabling a proxy at runtime after
// fingerprinting was already active would silently keep using the old (or nil)
// dialer until the process was restarted.
func (p *HttpProxy) getFingerprintRT() (http.RoundTripper, error) {
	p.fp_mtx.Lock()
	defer p.fp_mtx.Unlock()

	fp := p.cfg.GetFingerprint()
	if fp == "" || fp == "off" {
		return nil, nil
	}
	if !stringExists(fp, FINGERPRINT_TYPES) {
		return nil, fmt.Errorf("invalid fingerprint type: %s", fp)
	}

	var proxyDial func(network, addr string) (net.Conn, error)
	proxyKey := "direct"
	if p.Proxy != nil && p.Proxy.Tr != nil && p.Proxy.Tr.Dial != nil {
		proxyDial = p.Proxy.Tr.Dial
		proxyKey = fmt.Sprintf("proxy:%p", proxyDial)
	}

	cacheKey := fp + "|" + proxyKey
	if p.fp_rt != nil && p.fp_rt_fp == cacheKey {
		return p.fp_rt, nil
	}
	p.fp_rt = newFingerprintedRoundTripper(proxyDial, fp)
	p.fp_rt_fp = cacheKey
	return p.fp_rt, nil
}

// applyFingerprint validates the configured type at startup.
func (p *HttpProxy) applyFingerprint() error {
	fp := p.cfg.GetFingerprint()
	if fp == "" || fp == "off" {
		return nil
	}
	if !stringExists(fp, FINGERPRINT_TYPES) {
		return fmt.Errorf("invalid fingerprint type: %s", fp)
	}
	log.Info("tls fingerprint impersonation: %s (http/2 upstream enabled)", fp)
	return nil
}

// refreshFingerprint invalidates the cached RoundTripper so the next request
// rebuilds it with the new configuration. No restart is required.
func (p *HttpProxy) refreshFingerprint() error {
	p.fp_mtx.Lock()
	p.fp_rt = nil
	p.fp_rt_fp = ""
	p.fp_mtx.Unlock()
	return p.applyFingerprint()
}
