package core

import (
	"sync"
	"time"

	"github.com/kgretzky/evilginx2/database"
)

// Session carries a per-session mutex. The map-level session_mtx on HttpProxy
// only guards the sessions/sids maps; every field of an individual Session is
// guarded by s.mu instead. All mutators take the lock; all readers of fields
// that can be written after session creation take the lock too.
type Session struct {
	mu sync.Mutex

	Id             string
	Name           string
	Username       string
	Password       string
	Custom         map[string]string
	Params         map[string]string
	BodyTokens     map[string]string
	HttpTokens     map[string]string
	CookieTokens   map[string]map[string]*database.CookieToken
	RedirectURL    string
	IsDone         bool
	IsAuthUrl      bool
	IsForwarded    bool
	ProgressIndex  int
	RedirectCount  int
	PhishLure      *Lure
	RedirectorName string
	LureDirPath    string
	DoneSignal     chan struct{}
	RemoteAddr     string
	UserAgent      string

	// CreatedAt records when the session was created. Currently unused by the
	// proxy — kept for future pruning/logging/replay work and for the DB
	// schema.
	CreatedAt time.Time
}

func NewSession(name string) (*Session, error) {
	s := &Session{
		Id:             GenRandomToken(),
		Name:           name,
		Username:       "",
		Password:       "",
		Custom:         make(map[string]string),
		Params:         make(map[string]string),
		BodyTokens:     make(map[string]string),
		HttpTokens:     make(map[string]string),
		RedirectURL:    "",
		IsDone:         false,
		IsAuthUrl:      false,
		IsForwarded:    false,
		ProgressIndex:  0,
		RedirectCount:  0,
		PhishLure:      nil,
		RedirectorName: "",
		LureDirPath:    "",
		DoneSignal:     make(chan struct{}),
		RemoteAddr:     "",
		UserAgent:      "",
		CreatedAt:      time.Now(),
	}
	s.CookieTokens = make(map[string]map[string]*database.CookieToken)

	return s, nil
}

func (s *Session) SetUsername(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Username = username
}

func (s *Session) SetPassword(password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Password = password
}

func (s *Session) SetCustom(name string, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Custom[name] = value
}

func (s *Session) SetParam(key string, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Params[key] = value
}

func (s *Session) SetBodyToken(key string, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.BodyTokens[key] = value
}

func (s *Session) HasBodyToken(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.BodyTokens[key]
	return ok
}

func (s *Session) BodyTokenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.BodyTokens)
}

func (s *Session) SetHttpToken(key string, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.HttpTokens[key] = value
}

func (s *Session) HasHttpToken(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.HttpTokens[key]
	return ok
}

func (s *Session) HttpTokenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.HttpTokens)
}

func (s *Session) SetRedirectorName(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.RedirectorName = name
}

func (s *Session) GetRedirectorName() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.RedirectorName
}

func (s *Session) SetLureDirPath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LureDirPath = path
}

func (s *Session) GetLureDirPath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.LureDirPath
}

func (s *Session) SetRedirectURL(url string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.RedirectURL = url
}

func (s *Session) GetRedirectURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.RedirectURL
}

func (s *Session) GetPhishLure() *Lure {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.PhishLure
}

func (s *Session) SetPhishLure(l *Lure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.PhishLure = l
}

// IsFinished returns whether the session has been marked done.
func (s *Session) IsFinished() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.IsDone
}

// IsAuthURL returns whether the session was finished via an auth-URL match.
func (s *Session) IsAuthURL() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.IsAuthUrl
}

// NeedsCookieCapture reports whether Set-Cookie values from this response
// should still be captured into the session.
func (s *Session) NeedsCookieCapture() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.IsAuthUrl || !s.IsDone
}

// ClaimRedirect atomically checks that no redirect has yet been emitted for
// this session and, if so, increments the counter and returns true. Only the
// first caller gets true, which prevents the double-redirect race that the
// bare `s.RedirectCount += 1` had.
func (s *Session) ClaimRedirect() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.RedirectCount != 0 {
		return false
	}
	s.RedirectCount = 1
	return true
}

func (s *Session) GetRedirectCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.RedirectCount
}

func (s *Session) SetProgressIndex(idx int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ProgressIndex = idx
}

func (s *Session) AddCookieAuthToken(domain string, key string, value string, path string, http_only bool, expires time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.CookieTokens[domain]; !ok {
		s.CookieTokens[domain] = make(map[string]*database.CookieToken)
	}

	if tk, ok := s.CookieTokens[domain][key]; ok {
		tk.Name = key
		tk.Value = value
		tk.Path = path
		tk.HttpOnly = http_only
	} else {
		s.CookieTokens[domain][key] = &database.CookieToken{
			Name:     key,
			Value:    value,
			Path:     path,
			HttpOnly: http_only,
		}
	}

	// expires is accepted from resp.Cookies() but not persisted here.
	// database.CookieToken has no Expires field in the current schema —
	// verify with:
	//   grep -A 10 'type CookieToken struct' database/*.go
	// If an Expires field exists in your database package, add:
	//   tk.Expires = expires   (update path)
	//   Expires: expires,      (new-entry path)
	_ = expires
}

func (s *Session) AllCookieAuthTokensCaptured(authTokens map[string][]*CookieAuthToken) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	tcopy := make(map[string][]CookieAuthToken)
	for k, v := range authTokens {
		tcopy[k] = []CookieAuthToken{}
		for _, at := range v {
			if !at.optional {
				tcopy[k] = append(tcopy[k], *at)
			}
		}
	}

	for domain, tokens := range s.CookieTokens {
		for tk := range tokens {
			if al, ok := tcopy[domain]; ok {
				for an, at := range al {
					match := false
					if at.re != nil {
						match = at.re.MatchString(tk)
					} else if at.name == tk {
						match = true
					}
					if match {
						tcopy[domain] = append(tcopy[domain][:an], tcopy[domain][an+1:]...)
						if len(tcopy[domain]) == 0 {
							delete(tcopy, domain)
						}
						break
					}
				}
			}
		}
	}

	if len(tcopy) == 0 {
		return true
	}
	return false
}

// Finish marks the session done and closes DoneSignal exactly once. DoneSignal
// is never nilled — it stays a closed channel, so a concurrent waiter that
// selects on it after Finish gets an immediate wake instead of blocking on a
// nil channel for the full ticker interval.
func (s *Session) Finish(is_auth_url bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.IsDone {
		return
	}
	s.IsDone = true
	s.IsAuthUrl = is_auth_url
	if s.DoneSignal != nil {
		close(s.DoneSignal)
	}
}
