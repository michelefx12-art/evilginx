package core

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kgretzky/evilginx2/log"

	"github.com/spf13/viper"
)

var BLACKLIST_MODES = []string{"all", "unauth", "noadd", "off"}

type Lure struct {
	Id              string `mapstructure:"id" json:"id" yaml:"id"`
	Hostname        string `mapstructure:"hostname" json:"hostname" yaml:"hostname"`
	Path            string `mapstructure:"path" json:"path" yaml:"path"`
	RedirectUrl     string `mapstructure:"redirect_url" json:"redirect_url" yaml:"redirect_url"`
	Phishlet        string `mapstructure:"phishlet" json:"phishlet" yaml:"phishlet"`
	Redirector      string `mapstructure:"redirector" json:"redirector" yaml:"redirector"`
	UserAgentFilter string `mapstructure:"ua_filter" json:"ua_filter" yaml:"ua_filter"`
	Info            string `mapstructure:"info" json:"info" yaml:"info"`
	OgTitle         string `mapstructure:"og_title" json:"og_title" yaml:"og_title"`
	OgDescription   string `mapstructure:"og_desc" json:"og_desc" yaml:"og_desc"`
	OgImageUrl      string `mapstructure:"og_image" json:"og_image" yaml:"og_image"`
	OgUrl           string `mapstructure:"og_url" json:"og_url" yaml:"og_url"`
	PausedUntil     int64  `mapstructure:"paused" json:"paused" yaml:"paused"`
}

type SubPhishlet struct {
	Name       string            `mapstructure:"name" json:"name" yaml:"name"`
	ParentName string            `mapstructure:"parent_name" json:"parent_name" yaml:"parent_name"`
	Params     map[string]string `mapstructure:"params" json:"params" yaml:"params"`
}

type PhishletConfig struct {
	Hostname  string `mapstructure:"hostname" json:"hostname" yaml:"hostname"`
	UnauthUrl string `mapstructure:"unauth_url" json:"unauth_url" yaml:"unauth_url"`
	Enabled   bool   `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
	Visible   bool   `mapstructure:"visible" json:"visible" yaml:"visible"`
}

type ProxyConfig struct {
	Type     string `mapstructure:"type" json:"type" yaml:"type"`
	Address  string `mapstructure:"address" json:"address" yaml:"address"`
	Port     int    `mapstructure:"port" json:"port" yaml:"port"`
	Username string `mapstructure:"username" json:"username" yaml:"username"`
	Password string `mapstructure:"password" json:"password" yaml:"password"`
	Enabled  bool   `mapstructure:"enabled" json:"enabled" yaml:"enabled"`
}

type BlacklistConfig struct {
	Mode string `mapstructure:"mode" json:"mode" yaml:"mode"`
}

type CertificatesConfig struct {
}

type GoPhishConfig struct {
	AdminUrl    string `mapstructure:"admin_url" json:"admin_url" yaml:"admin_url"`
	ApiKey      string `mapstructure:"api_key" json:"api_key" yaml:"api_key"`
	InsecureTLS bool   `mapstructure:"insecure" json:"insecure" yaml:"insecure"`
}

type GeneralConfig struct {
	Domain        string `mapstructure:"domain" json:"domain" yaml:"domain"`
	OldIpv4       string `mapstructure:"ipv4" json:"ipv4" yaml:"ipv4"`
	ExternalIpv4  string `mapstructure:"external_ipv4" json:"external_ipv4" yaml:"external_ipv4"`
	BindIpv4      string `mapstructure:"bind_ipv4" json:"bind_ipv4" yaml:"bind_ipv4"`
	UnauthUrl     string `mapstructure:"unauth_url" json:"unauth_url" yaml:"unauth_url"`
	HttpsPort     int    `mapstructure:"https_port" json:"https_port" yaml:"https_port"`
	DnsPort       int    `mapstructure:"dns_port" json:"dns_port" yaml:"dns_port"`
	Autocert      bool   `mapstructure:"autocert" json:"autocert" yaml:"autocert"`
	Fingerprint   string `mapstructure:"fingerprint" json:"fingerprint" yaml:"fingerprint"`
	RewriteUrls   bool   `mapstructure:"rewrite_urls" json:"rewrite_urls" yaml:"rewrite_urls"`
	Botguard      bool   `mapstructure:"botguard" json:"botguard" yaml:"botguard"`
	ObfuscateJS   string `mapstructure:"obfuscation_javascript" json:"obfuscation_javascript" yaml:"obfuscation_javascript"`
	ObfuscateHTML bool   `mapstructure:"obfuscation_html" json:"obfuscation_html" yaml:"obfuscation_html"`
}

// [LOCK] Config now carries an RWMutex. Every public getter takes RLock; every
// public setter takes Lock. Internal helpers used while the Lock is already
// held are suffixed _locked and never re-acquire the mutex (sync.RWMutex is
// not reentrant — a nested Lock inside a Locked section is a deadlock).
//
// Handlers in http_proxy.go read Config through the public getters and the
// snapshot helpers (GetPhishletsSnapshot / GetLuresSnapshot), so the mutex
// protects every concurrent read/write pair between a CLI mutation and an
// in-flight request.
type Config struct {
	mu              sync.RWMutex
	general         *GeneralConfig
	certificates    *CertificatesConfig
	blacklistConfig *BlacklistConfig
	gophishConfig   *GoPhishConfig
	proxyConfig     *ProxyConfig
	phishletConfig  map[string]*PhishletConfig
	phishlets       map[string]*Phishlet
	phishletNames   []string
	activeHostnames []string
	redirectorsDir  string
	lures           []*Lure
	lureIds         []string
	subphishlets    []*SubPhishlet
	cfg             *viper.Viper
}

const (
	CFG_GENERAL      = "general"
	CFG_CERTIFICATES = "certificates"
	CFG_LURES        = "lures"
	CFG_PROXY        = "proxy"
	CFG_PHISHLETS    = "phishlets"
	CFG_BLACKLIST    = "blacklist"
	CFG_SUBPHISHLETS = "subphishlets"
	CFG_GOPHISH      = "gophish"
)

const DEFAULT_UNAUTH_URL = "https://www.youtube.com/watch?v=dQw4w9WgXcQ" // Rick'roll

func NewConfig(cfg_dir string, path string) (*Config, error) {
	c := &Config{
		general:         &GeneralConfig{},
		certificates:    &CertificatesConfig{},
		gophishConfig:   &GoPhishConfig{},
		phishletConfig:  make(map[string]*PhishletConfig),
		phishlets:       make(map[string]*Phishlet),
		phishletNames:   []string{},
		lures:           []*Lure{},
		blacklistConfig: &BlacklistConfig{},
	}

	c.cfg = viper.New()
	c.cfg.SetConfigType("json")

	if path == "" {
		path = filepath.Join(cfg_dir, "config.json")
	}
	err := os.MkdirAll(filepath.Dir(path), os.FileMode(0700))
	if err != nil {
		return nil, err
	}
	var created_cfg bool = false
	c.cfg.SetConfigFile(path)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		created_cfg = true
		err = c.cfg.WriteConfigAs(path)
		if err != nil {
			return nil, err
		}
	}

	err = c.cfg.ReadInConfig()
	if err != nil {
		return nil, err
	}

	c.cfg.UnmarshalKey(CFG_GENERAL, &c.general)
	if c.cfg.Get("general.autocert") == nil {
		c.cfg.Set("general.autocert", true)
		c.general.Autocert = true
	}
	// default fingerprint to chrome when absent
	if c.general.Fingerprint == "" {
		c.cfg.Set("general.fingerprint", "chrome")
		c.general.Fingerprint = "chrome"
	}
	// [FIX] validate fingerprint on load — a hand-edited config.json with an
	// invalid value would silently fail later in getFingerprintRT. Reset to
	// the default instead of letting the invalid value propagate.
	if c.general.Fingerprint != "off" && !stringExists(c.general.Fingerprint, FINGERPRINT_TYPES) {
		log.Warning("config: invalid fingerprint %q — resetting to 'chrome'", c.general.Fingerprint)
		c.cfg.Set("general.fingerprint", "chrome")
		c.general.Fingerprint = "chrome"
	}

	// [FIX] default + validate obfuscation_javascript on load — same rationale
	// as fingerprint. obfuscateJS()'s switch has a `default: return script`
	// branch, so an invalid level means every response ships un-obfuscated
	// JS with no warning.
	if c.general.ObfuscateJS == "" {
		c.cfg.Set("general.obfuscation_javascript", "off")
		c.general.ObfuscateJS = "off"
	}
	if !stringExists(c.general.ObfuscateJS, OBFUSCATION_LEVELS) {
		log.Warning("config: invalid obfuscation_javascript %q — resetting to 'off'", c.general.ObfuscateJS)
		c.cfg.Set("general.obfuscation_javascript", "off")
		c.general.ObfuscateJS = "off"
	}

	c.cfg.UnmarshalKey(CFG_BLACKLIST, &c.blacklistConfig)

	c.cfg.UnmarshalKey(CFG_GOPHISH, &c.gophishConfig)

	if c.general.OldIpv4 != "" {
		if c.general.ExternalIpv4 == "" {
			c.SetServerExternalIP(c.general.OldIpv4)
		}
		c.SetServerIP("")
	}

	if !stringExists(c.blacklistConfig.Mode, BLACKLIST_MODES) {
		c.SetBlacklistMode("unauth")
	}

	if c.general.UnauthUrl == "" && created_cfg {
		c.SetUnauthUrl(DEFAULT_UNAUTH_URL)
	}
	if c.general.HttpsPort == 0 {
		c.SetHttpsPort(443)
	}
	if c.general.DnsPort == 0 {
		c.SetDnsPort(53)
	}
	if created_cfg {
		c.EnableAutocert(true)
	}

	c.lures = []*Lure{}
	c.cfg.UnmarshalKey(CFG_LURES, &c.lures)
	c.proxyConfig = &ProxyConfig{}
	c.cfg.UnmarshalKey(CFG_PROXY, &c.proxyConfig)
	c.cfg.UnmarshalKey(CFG_PHISHLETS, &c.phishletConfig)
	c.cfg.UnmarshalKey(CFG_CERTIFICATES, &c.certificates)

	for i := 0; i < len(c.lures); i++ {
		c.lureIds = append(c.lureIds, GenRandomToken())
	}

	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
	return c, nil
}

// =====================
// [LOCK] internal helpers — caller MUST hold mu (Lock or RLock per comment)
// =====================

// phishletConfigLocked auto-creates a PhishletConfig entry for `site` on miss.
// Caller must hold Lock (it mutates the map).
func (c *Config) phishletConfigLocked(site string) *PhishletConfig {
	if o, ok := c.phishletConfig[site]; ok {
		return o
	}
	o := &PhishletConfig{
		Hostname:  "",
		UnauthUrl: "",
		Enabled:   false,
		Visible:   true,
	}
	c.phishletConfig[site] = o
	return o
}

// getPhishletLocked reads the phishlets map without locking.
// Caller must hold RLock or Lock. Returned *Phishlet is immutable after load.
func (c *Config) getPhishletLocked(site string) (*Phishlet, error) {
	pl, ok := c.phishlets[site]
	if !ok {
		return nil, fmt.Errorf("phishlet '%s' not found", site)
	}
	return pl, nil
}

// getEnabledSitesLocked returns the enabled site names. Caller holds RLock or Lock.
func (c *Config) getEnabledSitesLocked() []string {
	var sites []string
	for k, o := range c.phishletConfig {
		if o.Enabled {
			sites = append(sites, k)
		}
	}
	return sites
}

// savePhishletsLocked persists phishletConfig via viper. Caller holds Lock.
func (c *Config) savePhishletsLocked() {
	c.cfg.Set(CFG_PHISHLETS, c.phishletConfig)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

// verifyPhishletsLocked logs hostname collisions. Caller holds RLock or Lock.
func (c *Config) verifyPhishletsLocked() {
	hosts := make(map[string]string)

	for site, pl := range c.phishlets {
		if pl.isTemplate {
			continue
		}
		for _, ph := range pl.proxyHosts {
			phish_host := combineHost(ph.phish_subdomain, ph.domain)
			orig_host := combineHost(ph.orig_subdomain, ph.domain)
			if c_site, ok := hosts[phish_host]; ok {
				log.Warning("phishlets: hostname '%s' collision between '%s' and '%s' phishlets", phish_host, site, c_site)
			} else if c_site, ok := hosts[orig_host]; ok {
				log.Warning("phishlets: hostname '%s' collision between '%s' and '%s' phishlets", orig_host, site, c_site)
			}
			hosts[phish_host] = site
			hosts[orig_host] = site
		}
	}
}

// refreshActiveHostnamesLocked rebuilds activeHostnames. Caller holds Lock.
//
// NOTE: pl.GetPhishHosts(false) is called here. If Phishlet.GetPhishHosts
// reaches back into Config (e.g. c.GetSiteDomain) while we hold Lock, that
// nested RLock will deadlock because sync.RWMutex is not reentrant. Phishlet
// is expected to be a passive data holder whose GetPhishHosts only reads its
// own fields.
func (c *Config) refreshActiveHostnamesLocked() {
	c.activeHostnames = nil
	sites := c.getEnabledSitesLocked()
	for _, site := range sites {
		pl, err := c.getPhishletLocked(site)
		if err != nil {
			continue
		}
		for _, host := range pl.GetPhishHosts(false) {
			c.activeHostnames = append(c.activeHostnames, strings.ToLower(host))
		}
	}
	for _, l := range c.lures {
		if stringExists(l.Phishlet, sites) {
			if l.Hostname != "" {
				c.activeHostnames = append(c.activeHostnames, strings.ToLower(l.Hostname))
			}
		}
	}
}

// =====================
// public API
// =====================

// PhishletConfig returns (auto-creating on miss) the PhishletConfig for `site`.
// Takes Lock because it mutates the map on miss. Read-only callers should use
// IsSiteEnabled / IsSiteHidden / GetSiteDomain / GetSiteUnauthUrl instead —
// those use a plain lookup and do not auto-create.
func (c *Config) PhishletConfig(site string) *PhishletConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.phishletConfigLocked(site)
}

func (c *Config) SavePhishlets() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.savePhishletsLocked()
}

func (c *Config) SetSiteHostname(site string, hostname string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.general.Domain == "" {
		log.Error("you need to set server top-level domain, first. type: server your-domain.com")
		return false
	}
	pl, err := c.getPhishletLocked(site)
	if err != nil {
		log.Error("%v", err)
		return false
	}
	if pl.isTemplate {
		log.Error("phishlet is a template - can't set hostname")
		return false
	}
	if hostname != "" && hostname != c.general.Domain && !strings.HasSuffix(hostname, "."+c.general.Domain) {
		log.Error("phishlet hostname must end with '%s'", c.general.Domain)
		return false
	}
	log.Info("phishlet '%s' hostname set to: %s", site, hostname)
	c.phishletConfigLocked(site).Hostname = hostname
	c.savePhishletsLocked()
	return true
}

func (c *Config) SetSiteUnauthUrl(site string, _url string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	pl, err := c.getPhishletLocked(site)
	if err != nil {
		log.Error("%v", err)
		return false
	}
	if pl.isTemplate {
		log.Error("phishlet is a template - can't set unauth_url")
		return false
	}
	if _url != "" {
		u, err := url.ParseRequestURI(_url)
		if err != nil {
			log.Error("invalid URL: %s", err)
			return false
		}
		// [FIX] reject non-http(s) schemes — javascriptRedirect interpolates
		// the value into a JS string literal, so a javascript: URL would
		// still execute and a value containing a single quote could break
		// out of the literal. Only http/https are legitimate here.
		if u.Scheme != "http" && u.Scheme != "https" {
			log.Error("invalid URL scheme '%s' (must be http or https)", u.Scheme)
			return false
		}
	}
	log.Info("phishlet '%s' unauth_url set to: %s", site, _url)
	c.phishletConfigLocked(site).UnauthUrl = _url
	c.savePhishletsLocked()
	return true
}

func (c *Config) SetBaseDomain(domain string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.Domain = domain
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("server domain set to: %s", domain)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetServerIP(ip_addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.OldIpv4 = ip_addr
	c.cfg.Set(CFG_GENERAL, c.general)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetServerExternalIP(ip_addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.ExternalIpv4 = ip_addr
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("server external IP set to: %s", ip_addr)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetServerBindIP(ip_addr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.BindIpv4 = ip_addr
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("server bind IP set to: %s", ip_addr)
	log.Warning("you may need to restart evilginx for the changes to take effect")
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetHttpsPort(port int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.HttpsPort = port
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("https port set to: %d", port)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetDnsPort(port int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.DnsPort = port
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("dns port set to: %d", port)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) EnableProxy(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proxyConfig.Enabled = enabled
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	if enabled {
		log.Info("enabled proxy")
	} else {
		log.Info("disabled proxy")
	}
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetProxyType(ptype string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ptypes := []string{"http", "https", "socks5", "socks5h"}
	if !stringExists(ptype, ptypes) {
		log.Error("invalid proxy type selected")
		return
	}
	c.proxyConfig.Type = ptype
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy type set to: %s", ptype)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetProxyAddress(address string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proxyConfig.Address = address
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy address set to: %s", address)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

// [FIX] SetProxyPort previously wrote c.cfg.Set(CFG_PROXY, c.proxyConfig.Port) —
// the bare int, not the ProxyConfig struct. That replaced the entire "proxy"
// object in config.json with a number (e.g. "proxy": 8080). On next restart,
// UnmarshalKey(CFG_PROXY, &c.proxyConfig) failed on the type mismatch and the
// whole proxy config was lost (type, address, username, password all empty).
// The bug only survived if another proxy command (e.g. `proxy enable`) ran
// afterward, because every other setter calls Set(CFG_PROXY, c.proxyConfig)
// with the full struct and rewrote it. Fix: use c.proxyConfig, not .Port.
func (c *Config) SetProxyPort(port int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proxyConfig.Port = port
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy port set to: %d", port)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetProxyUsername(username string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proxyConfig.Username = username
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	log.Info("proxy username set to: %s", username)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetProxyPassword(password string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proxyConfig.Password = password
	c.cfg.Set(CFG_PROXY, c.proxyConfig)
	// [FIX] do not log the secret value — only its length
	log.Info("proxy password set (len %d)", len(password))
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetGoPhishAdminUrl(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	u, err := url.ParseRequestURI(k)
	if err != nil {
		log.Error("invalid url: %s", err)
		return
	}

	c.gophishConfig.AdminUrl = u.String()
	c.cfg.Set(CFG_GOPHISH, c.gophishConfig)
	log.Info("gophish admin url set to: %s", u.String())
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetGoPhishApiKey(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gophishConfig.ApiKey = k
	c.cfg.Set(CFG_GOPHISH, c.gophishConfig)
	// [FIX] do not log the secret value — only its length
	log.Info("gophish api key set (len %d)", len(k))
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetGoPhishInsecureTLS(k bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gophishConfig.InsecureTLS = k
	c.cfg.Set(CFG_GOPHISH, c.gophishConfig)
	log.Info("gophish insecure set to: %v", k)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

// [FIX] plain lookup, no auto-create, under RLock. Previously called
// PhishletConfig(l.Phishlet).Enabled which auto-created an entry on miss
// (a map write from what is logically a read path).
func (c *Config) IsLureHostnameValid(hostname string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, l := range c.lures {
		if l.Hostname == hostname {
			if o, ok := c.phishletConfig[l.Phishlet]; ok && o.Enabled {
				return true
			}
		}
	}
	return false
}

func (c *Config) SetSiteEnabled(site string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pl, err := c.getPhishletLocked(site)
	if err != nil {
		log.Error("%v", err)
		return err
	}
	pc := c.phishletConfigLocked(site)
	if pc.Hostname == "" {
		return fmt.Errorf("enabling phishlet '%s' requires its hostname to be set up", site)
	}
	if pl.isTemplate {
		return fmt.Errorf("phishlet '%s' is a template - you have to 'create' child phishlet from it, with predefined parameters, before you can enable it.", site)
	}
	pc.Enabled = true
	c.refreshActiveHostnamesLocked()
	c.verifyPhishletsLocked()
	log.Info("enabled phishlet '%s'", site)
	c.savePhishletsLocked()
	return nil
}

func (c *Config) SetSiteDisabled(site string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.getPhishletLocked(site); err != nil {
		log.Error("%v", err)
		return err
	}
	c.phishletConfigLocked(site).Enabled = false
	c.refreshActiveHostnamesLocked()
	log.Info("disabled phishlet '%s'", site)
	c.savePhishletsLocked()
	return nil
}

func (c *Config) SetSiteHidden(site string, hide bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.getPhishletLocked(site); err != nil {
		log.Error("%v", err)
		return err
	}
	c.phishletConfigLocked(site).Visible = !hide
	c.refreshActiveHostnamesLocked()
	if hide {
		log.Info("phishlet '%s' is now hidden and all requests to it will be redirected", site)
	} else {
		log.Info("phishlet '%s' is now reachable and visible from the outside", site)
	}
	c.savePhishletsLocked()
	return nil
}

func (c *Config) SetRedirectorsDir(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.redirectorsDir = path
}

func (c *Config) ResetAllSites() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phishletConfig = make(map[string]*PhishletConfig)
	c.savePhishletsLocked()
}

// [FIX] plain lookup, no auto-create, under RLock.
func (c *Config) IsSiteEnabled(site string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if o, ok := c.phishletConfig[site]; ok {
		return o.Enabled
	}
	return false
}

// [FIX] plain lookup, no auto-create, under RLock.
func (c *Config) IsSiteHidden(site string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if o, ok := c.phishletConfig[site]; ok {
		return !o.Visible
	}
	return false
}

func (c *Config) GetEnabledSites() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.getEnabledSitesLocked()
}

func (c *Config) SetBlacklistMode(mode string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if stringExists(mode, BLACKLIST_MODES) {
		c.blacklistConfig.Mode = mode
		c.cfg.Set(CFG_BLACKLIST, c.blacklistConfig)
		if err := c.cfg.WriteConfig(); err != nil {
			log.Warning("config: WriteConfig failed: %v", err)
		}
		log.Info("blacklist mode set to: %s", mode)
		return
	}
	// [FIX] only log "set to" when the mode was accepted — previously this
	// logged even for rejected values.
	log.Error("invalid blacklist mode: %s (allowed: %v)", mode, BLACKLIST_MODES)
}

func (c *Config) SetUnauthUrl(_url string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.UnauthUrl = _url
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("unauthorized request redirection URL set to: %s", _url)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) EnableAutocert(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.Autocert = enabled
	if enabled {
		log.Info("autocert is now enabled")
	} else {
		log.Info("autocert is now disabled")
	}
	c.cfg.Set(CFG_GENERAL, c.general)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) refreshActiveHostnames() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.refreshActiveHostnamesLocked()
}

func (c *Config) GetActiveHostnames(site string) []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var ret []string
	sites := c.getEnabledSitesLocked()
	for _, _site := range sites {
		if site == "" || _site == site {
			pl, err := c.getPhishletLocked(_site)
			if err != nil {
				continue
			}
			for _, host := range pl.GetPhishHosts(false) {
				ret = append(ret, strings.ToLower(host))
			}
		}
	}
	for _, l := range c.lures {
		if site == "" || l.Phishlet == site {
			if l.Hostname != "" {
				hostname := strings.ToLower(l.Hostname)
				ret = append(ret, hostname)
			}
		}
	}
	return ret
}

func (c *Config) IsActiveHostname(host string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	// [FIX] empty input would have panicked on host[len(host)-1:]
	if host == "" {
		return false
	}
	host = strings.ToLower(host)
	if host[len(host)-1:] == "." {
		host = host[:len(host)-1]
	}
	for _, h := range c.activeHostnames {
		if h == host {
			return true
		}
	}
	return false
}

func (c *Config) AddPhishlet(site string, pl *Phishlet) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.phishletNames = append(c.phishletNames, site)
	c.phishlets[site] = pl
	c.verifyPhishletsLocked()
}

func (c *Config) AddSubPhishlet(site string, parent_site string, customParams map[string]string) error {
	// [LOCK] we cannot hold Lock across NewPhishlet (it receives c as an arg
	// and may call back into Config). Snapshot what we need, release, call
	// NewPhishlet, then reacquire to commit.
	c.mu.Lock()
	pl, err := c.getPhishletLocked(parent_site)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	_, err = c.getPhishletLocked(site)
	if err == nil {
		c.mu.Unlock()
		return fmt.Errorf("phishlet '%s' already exists", site)
	}
	plPath := pl.Path
	c.mu.Unlock()

	sub_pl, err := NewPhishlet(site, plPath, &customParams, c)
	if err != nil {
		return err
	}
	sub_pl.ParentName = parent_site

	c.mu.Lock()
	defer c.mu.Unlock()
	// Re-check existence — another goroutine could have added it between
	// our Unlock and Lock.
	if _, ok := c.phishlets[site]; ok {
		return fmt.Errorf("phishlet '%s' already exists", site)
	}
	c.phishletNames = append(c.phishletNames, site)
	c.phishlets[site] = sub_pl
	c.verifyPhishletsLocked()
	return nil
}

func (c *Config) DeleteSubPhishlet(site string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pl, err := c.getPhishletLocked(site)
	if err != nil {
		return err
	}
	if pl.ParentName == "" {
		return fmt.Errorf("phishlet '%s' can't be deleted - you can only delete child phishlets.", site)
	}
	c.phishletNames = removeString(site, c.phishletNames)
	delete(c.phishlets, site)
	delete(c.phishletConfig, site)
	// [FIX] refreshActiveHostnames was missing here — a deleted sub-phishlet
	// left its hostnames in activeHostnames until the next enable/disable.
	c.refreshActiveHostnamesLocked()
	c.savePhishletsLocked()
	return nil
}

func (c *Config) LoadSubPhishlets() {
	var subphishlets []*SubPhishlet
	// viper has its own internal lock for UnmarshalKey
	c.cfg.UnmarshalKey(CFG_SUBPHISHLETS, &subphishlets)
	for _, spl := range subphishlets {
		err := c.AddSubPhishlet(spl.Name, spl.ParentName, spl.Params)
		if err != nil {
			log.Error("phishlets: %s", err)
		}
	}
}

func (c *Config) SaveSubPhishlets() {
	c.mu.RLock()
	var subphishlets []*SubPhishlet
	for _, pl := range c.phishlets {
		if pl.ParentName != "" {
			spl := &SubPhishlet{
				Name:       pl.Name,
				ParentName: pl.ParentName,
				Params:     pl.customParams,
			}
			subphishlets = append(subphishlets, spl)
		}
	}
	c.mu.RUnlock()

	c.cfg.Set(CFG_SUBPHISHLETS, subphishlets)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) VerifyPhishlets() {
	c.mu.RLock()
	defer c.mu.RUnlock()
	c.verifyPhishletsLocked()
}

func (c *Config) CleanUp() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.phishletConfig {
		if _, ok := c.phishlets[k]; !ok {
			delete(c.phishletConfig, k)
		}
	}
	// [FIX] also prune phishletNames for phishlets that no longer exist —
	// previously CleanUp left stale names behind.
	var kept []string
	for _, name := range c.phishletNames {
		if _, ok := c.phishlets[name]; ok {
			kept = append(kept, name)
		}
	}
	c.phishletNames = kept
	c.savePhishletsLocked()
}

func (c *Config) AddLure(site string, l *Lure) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lures = append(c.lures, l)
	c.lureIds = append(c.lureIds, GenRandomToken())
	c.cfg.Set(CFG_LURES, c.lures)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) SetLure(index int, l *Lure) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if index < 0 || index >= len(c.lures) {
		return fmt.Errorf("index out of bounds: %d", index)
	}
	c.lures[index] = l
	c.cfg.Set(CFG_LURES, c.lures)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
	return nil
}

func (c *Config) DeleteLure(index int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if index < 0 || index >= len(c.lures) {
		return fmt.Errorf("index out of bounds: %d", index)
	}
	c.lures = append(c.lures[:index], c.lures[index+1:]...)
	c.lureIds = append(c.lureIds[:index], c.lureIds[index+1:]...)
	c.refreshActiveHostnamesLocked()
	c.cfg.Set(CFG_LURES, c.lures)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
	return nil
}

func (c *Config) DeleteLures(index []int) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	tlures := []*Lure{}
	tlureIds := []string{}
	di := []int{}
	for n, l := range c.lures {
		if !intExists(n, index) {
			tlures = append(tlures, l)
			tlureIds = append(tlureIds, c.lureIds[n])
		} else {
			di = append(di, n)
		}
	}
	if len(di) > 0 {
		c.lures = tlures
		c.lureIds = tlureIds
		c.refreshActiveHostnamesLocked()
		c.cfg.Set(CFG_LURES, c.lures)
		if err := c.cfg.WriteConfig(); err != nil {
			log.Warning("config: WriteConfig failed: %v", err)
		}
	}
	return di
}

func (c *Config) GetLure(index int) (*Lure, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if index < 0 || index >= len(c.lures) {
		return nil, fmt.Errorf("index out of bounds: %d", index)
	}
	return c.lures[index], nil
}

// [LOCK] GetLuresSnapshot returns a shallow copy of the lures slice so callers
// can iterate without racing AddLure / DeleteLure / SetLure.
func (c *Config) GetLuresSnapshot() []*Lure {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*Lure, len(c.lures))
	copy(out, c.lures)
	return out
}

func (c *Config) GetLureByPath(site string, host string, path string) (*Lure, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, l := range c.lures {
		if l.Phishlet == site {
			pl, err := c.getPhishletLocked(site)
			if err == nil {
				if host == l.Hostname || host == pl.GetLandingPhishHost() {
					if l.Path == path {
						return l, nil
					}
				}
			}
		}
	}
	return nil, fmt.Errorf("lure for path '%s' not found", path)
}

func (c *Config) GetPhishlet(site string) (*Phishlet, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.getPhishletLocked(site)
}

// GetPhishletNames returns a copy of the phishlet name slice so callers can
// iterate without racing a concurrent AddPhishlet/DeleteSubPhishlet.
func (c *Config) GetPhishletNames() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, len(c.phishletNames))
	copy(out, c.phishletNames)
	return out
}

// [LOCK] GetPhishletsSnapshot returns a shallow copy of the phishlets map.
// Handlers that need to iterate every phishlet (getPhishletByPhishHost,
// handleSession, etc.) use this instead of ranging c.phishlets directly, so
// they don't race a concurrent AddPhishlet/DeleteSubPhishlet.
func (c *Config) GetPhishletsSnapshot() map[string]*Phishlet {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]*Phishlet, len(c.phishlets))
	for k, v := range c.phishlets {
		out[k] = v
	}
	return out
}

// [FIX] return false when the hostname is empty — callers that check only
// `ok` (like getPhishletByPhishHost) would otherwise build combineHost with
// an empty domain and never match a real host, silently failing rather than
// treating the phishlet as unconfigured.
func (c *Config) GetSiteDomain(site string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if o, ok := c.phishletConfig[site]; ok && o.Hostname != "" {
		return o.Hostname, true
	}
	return "", false
}

// [FIX] same — return false when unauth_url is empty. PhishletConfig
// auto-creates empty entries via IsSiteEnabled/IsSiteHidden, so a phishlet
// with no configured unauth_url previously returned ("", true), forcing
// callers like serveDecoy to check `u != ""` explicitly.
func (c *Config) GetSiteUnauthUrl(site string) (string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if o, ok := c.phishletConfig[site]; ok && o.UnauthUrl != "" {
		return o.UnauthUrl, true
	}
	return "", false
}

// [LOCK] GetGeneralUnauthUrl returns the global unauth_url (the fallback used
// when a phishlet has no per-site unauth_url configured). Replaces the direct
// p.cfg.general.UnauthUrl field reads in http_proxy.go / tier2.go.
func (c *Config) GetGeneralUnauthUrl() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.UnauthUrl
}

func (c *Config) GetBaseDomain() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.Domain
}

func (c *Config) GetServerExternalIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.ExternalIpv4
}

func (c *Config) GetServerBindIP() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.BindIpv4
}

func (c *Config) GetHttpsPort() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.HttpsPort
}

func (c *Config) GetDnsPort() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.DnsPort
}

func (c *Config) GetRedirectorsDir() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.redirectorsDir
}

func (c *Config) GetBlacklistMode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.blacklistConfig.Mode
}

func (c *Config) IsAutocertEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.Autocert
}

func (c *Config) GetGoPhishAdminUrl() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.gophishConfig.AdminUrl
}

func (c *Config) GetGoPhishApiKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.gophishConfig.ApiKey
}

func (c *Config) GetGoPhishInsecureTLS() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.gophishConfig.InsecureTLS
}

// ---- Tier 1: TLS fingerprint impersonation ----

func (c *Config) GetFingerprint() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.general.Fingerprint == "" {
		return "chrome"
	}
	return c.general.Fingerprint
}

func (c *Config) SetFingerprint(fp string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if fp != "off" && !stringExists(fp, FINGERPRINT_TYPES) {
		log.Error("invalid fingerprint type: %s (allowed: %v)", fp, append([]string{"off"}, FINGERPRINT_TYPES...))
		return false
	}
	c.general.Fingerprint = fp
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("tls fingerprint impersonation set to: %s", fp)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
	return true
}

// ---- Tier 2: URL rewriting, botguard, obfuscation ----

func (c *Config) GetRewriteUrls() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.RewriteUrls
}

func (c *Config) SetRewriteUrls(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.RewriteUrls = v
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("url rewriting set to: %v", v)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) GetBotguard() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.Botguard
}

func (c *Config) SetBotguard(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.Botguard = v
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("botguard set to: %v", v)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}

func (c *Config) GetObfuscationJS() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.general.ObfuscateJS == "" {
		return "off"
	}
	return c.general.ObfuscateJS
}

func (c *Config) SetObfuscationJS(level string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !stringExists(level, OBFUSCATION_LEVELS) {
		log.Error("invalid javascript obfuscation level: %s (allowed: %v)", level, OBFUSCATION_LEVELS)
		return false
	}
	c.general.ObfuscateJS = level
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("javascript obfuscation set to: %s", level)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
	return true
}

func (c *Config) GetObfuscationHTML() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.general.ObfuscateHTML
}

func (c *Config) SetObfuscationHTML(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.general.ObfuscateHTML = v
	c.cfg.Set(CFG_GENERAL, c.general)
	log.Info("html obfuscation set to: %v", v)
	if err := c.cfg.WriteConfig(); err != nil {
		log.Warning("config: WriteConfig failed: %v", err)
	}
}
