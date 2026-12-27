package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/kgretzky/evilginx2/log"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

var FINGERPRINT_TYPES = []string{"chrome", "firefox", "safari", "ios", "randomized"}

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

// utlsDialContext dials raw TCP (through the configured proxy dialer when
// present) and wraps the connection in a uTLS client using the given
// ClientHello preset. alpn is applied explicitly so the HTTP/1.1 fallback path
// never advertises "h2" (which would cause http.Transport to frame h1 over an
// h2 connection - a silent, hard-to-debug breakage).
func utlsDialContext(proxyDial func(network, addr string) (net.Conn, error), fp string, alpn []string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	hello := fingerprintHello(fp)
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
		uc := utls.UClient(rawConn, &utls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
			NextProtos:         alpn,
		}, hello)
		if err := uc.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		return uc, nil
	}
}

// hybridRoundTripper prefers HTTP/2 (uTLS-dialed) and falls back to HTTP/1.1
// per host. The h2 decision is cached per hostname so a target that does not
// support h2 does not pay the failed-attempt cost on every request.
type hybridRoundTripper struct {
	h1   *http.Transport
	h2   *http2.Transport
	mu   sync.Mutex
	seen map[string]bool
}

func (rt *hybridRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Hostname()
	rt.mu.Lock()
	h2ok, known := rt.seen[host]
	rt.mu.Unlock()
	if known && !h2ok {
		return rt.h1.RoundTrip(req)
	}
	resp, err := rt.h2.RoundTrip(req)
	if err == nil {
		if !known {
			rt.mu.Lock()
			rt.seen[host] = true
			rt.mu.Unlock()
		}
		return resp, nil
	}
	if !known {
		rt.mu.Lock()
		rt.seen[host] = false
		rt.mu.Unlock()
	}
	return rt.h1.RoundTrip(req)
}

func newFingerprintedRoundTripper(proxyDial func(network, addr string) (net.Conn, error), fp string) http.RoundTripper {
	dialH1 := utlsDialContext(proxyDial, fp, []string{"http/1.1"})
	dialH2 := utlsDialContext(proxyDial, fp, []string{"h2", "http/1.1"})

	h1 := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true},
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
	return &hybridRoundTripper{h1: h1, h2: h2, seen: make(map[string]bool)}
}

// getFingerprintRT returns the cached, fingerprinted RoundTripper for the
// currently configured type, or nil when fingerprinting is disabled. The
// instance is rebuilt only when the configured type changes.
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
	if p.fp_rt != nil && p.fp_rt_fp == fp {
		return p.fp_rt, nil
	}
	var proxyDial func(network, addr string) (net.Conn, error)
	if p.Proxy != nil && p.Proxy.Tr != nil {
		proxyDial = p.Proxy.Tr.Dial
	}
	p.fp_rt = newFingerprintedRoundTripper(proxyDial, fp)
	p.fp_rt_fp = fp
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
