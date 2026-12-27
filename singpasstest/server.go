package singpasstest

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// The endpoint paths, under the issuer.
const (
	pathAuth     = "/auth"
	pathToken    = "/token"
	pathPAR      = "/par"
	pathJWKS     = "/jwks"
	pathUserInfo = "/userinfo"
)

// Issuer selects which authorization server the fake imitates.
type Issuer int

const (
	// Singpass imitates Singpass (Login and Myinfo): issuer path "/fapi",
	// person data under "person_info", and no "scope" in the token response.
	Singpass Issuer = iota
	// Corppass imitates Corppass (Myinfo Business): no "/fapi" path, several
	// /userinfo blocks sent as double-encoded JSON, and "scope" echoed in the
	// token response.
	Corppass
)

// App is the kind of client being registered.
type App int

const (
	// Login is a Singpass (or Corppass) Login client: authentication only. Its
	// PAR request must carry authentication_context_type.
	Login App = iota
	// Myinfo is a Myinfo (or, on Corppass, Myinfo Business) client: it also
	// calls /userinfo, and must not send authentication_context_type.
	Myinfo
)

// Config configures a Server. The zero value is a Singpass fake on a random
// localhost port that signs every login in as the first default persona.
type Config struct {
	// Issuer selects Singpass or Corppass behaviour.
	Issuer Issuer
	// Addr is the listen address. Empty means "127.0.0.1:0" (a free port).
	Addr string
	// BaseURL is the URL clients reach the server at, when it differs from
	// Addr — e.g. listening on 0.0.0.0:5156 in a container published as
	// http://localhost:5156. The issuer and endpoints are built from it. It
	// must be https, or http on a loopback host. Empty means
	// http://<the listen address>, or https:// with TLS.
	BaseURL string
	// TLS, if set, serves HTTPS with it instead of plain HTTP, so the server
	// can be reached at a host name that isn't loopback. BaseURL must then be
	// https. Clients must trust its certificate.
	TLS *tls.Config
	// Personas are the test users. Nil means DefaultPersonas(Issuer).
	Personas []Persona
	// CorppassUserInfoSubClientID reproduces Corppass's former /userinfo
	// deviation: "sub" set to the client_id instead of the id_token's subject
	// (contrary to OIDC Core §5.3.2). Off by default, matching Corppass today.
	// The library always refuses it; use it to test that a client does.
	CorppassUserInfoSubClientID bool
	// Logger receives a line for each rejected request — with the same
	// explanation, and how to fix it, as the error_description — and for each
	// host a request reaches the server at other than its URL's. Nil
	// discards them.
	Logger *slog.Logger
	// Interactive serves a sign-in page listing the personas, with a cancel
	// button, for a browser to use. Otherwise every authorization is approved
	// straight away as the current persona (see SetPersona) — what automated
	// tests want. Either way, a request with the X-Custom-* headers (see
	// HeaderNRIC) is approved straight away as the user they choose.
	Interactive bool
}

// Client is a relying party registered with the fake, mirroring what real
// onboarding records: its client_id, redirect URIs, whitelisted scopes and the
// public halves of its two keys.
type Client struct {
	ID           string
	App          App
	RedirectURIs []string
	// AnyLoopbackRedirectURI also accepts any http redirect URI on a loopback
	// host (localhost, 127.0.0.1 or [::1]), on any port and path, as if it
	// were registered. RedirectURIs may then be empty.
	AnyLoopbackRedirectURI bool
	// Scopes the client may request. "openid" is always allowed.
	Scopes []string

	SigningKey    *ecdsa.PublicKey // verifies private_key_jwt client assertions
	SigningKID    string
	EncryptionKey *ecdsa.PublicKey // id_token and /userinfo JWEs are encrypted to it
	EncryptionKID string
}

// Server is a fake Singpass or Corppass FAPI 2.0 authorization server,
// listening on a loopback address over plain HTTP — or, with Config.TLS,
// HTTPS. Point a client at it with Issuer as the issuer and, over plain HTTP,
// singpass.Dependencies.AllowLoopbackHTTP set.
type Server struct {
	cfg      Config
	base     string // scheme://host:port
	issuer   string
	srv      *server.Server
	rs       *resource.Verifier
	clients  *registry
	personas []Persona
	httpSrv  *http.Server
	ln       net.Listener

	mu          sync.Mutex
	current     int                // index into personas for non-interactive approval
	custom      map[string]Persona // custom-login users, by subject
	testClients bool               // RegisterTestClients has run
	hostsSeen   map[string]bool    // hosts checkHost has logged
	requests    requestLog         // for the dashboard

	log *slog.Logger

	// regMu serialises adding a loopback redirect URI to a client, so two at
	// once don't lose one.
	regMu sync.Mutex
}

const (
	signatureAlg      = fapi.ES256
	keyManagementAlg  = fapi.ECDHESA256KW
	idTokenContentEnc = fapi.A256CBCHS512
	userInfoContent   = fapi.A256GCM
)

// NewServer starts a fake authorization server. Close it when done.
func NewServer(cfg Config) (*Server, error) {
	addr := cfg.Addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("singpasstest: listen: %w", err)
	}
	s := &Server{cfg: cfg, clients: newRegistry(), ln: ln, log: cfg.Logger}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	scheme := "http://"
	if cfg.TLS != nil {
		scheme = "https://"
		s.ln = tls.NewListener(ln, cfg.TLS)
	}
	s.base = scheme + ln.Addr().String()
	if cfg.BaseURL != "" {
		s.base = strings.TrimRight(cfg.BaseURL, "/")
	}
	if cfg.TLS != nil && !strings.HasPrefix(s.base, "https://") {
		ln.Close()
		return nil, fmt.Errorf("singpasstest: BaseURL %q must be https with TLS", cfg.BaseURL)
	}
	s.issuer = s.base
	if cfg.Issuer == Singpass {
		s.issuer += "/fapi"
	}
	s.personas = cfg.Personas
	if s.personas == nil {
		s.personas = DefaultPersonas(cfg.Issuer)
	}
	if len(s.personas) == 0 {
		ln.Close()
		return nil, errors.New("singpasstest: at least one persona is required")
	}
	for _, p := range s.personas {
		if err := checkSubject(p.Subject); err != nil {
			ln.Close()
			return nil, fmt.Errorf("singpasstest: persona %q: %w", p.Name, err)
		}
	}
	if err := s.build(); err != nil {
		ln.Close()
		return nil, err
	}

	s.httpSrv = &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.httpSrv.Serve(s.ln) }()
	return s, nil
}

func (s *Server) endpoint(path string) string { return s.issuer + path }

func (s *Server) build() error {
	loopback := fapi.AllowLoopbackHTTP()
	issuer, err := fapi.ParseIssuerURL(s.issuer, loopback)
	if err != nil {
		return err
	}
	ep := func(path string) (fapi.URL, error) { return fapi.ParseEndpointURL(s.endpoint(path), loopback) }
	var endpoints server.Endpoints
	for _, e := range []struct {
		dst  *fapi.URL
		path string
	}{
		{&endpoints.Authorization, pathAuth},
		{&endpoints.Token, pathToken},
		{&endpoints.PushedAuthorizationRequest, pathPAR},
		{&endpoints.JWKS, pathJWKS},
	} {
		if *e.dst, err = ep(e.path); err != nil {
			return err
		}
	}

	serverKeys, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: signatureAlg,
		keys.IDTokenSigning:     signatureAlg,
		keys.UserInfoSigning:    signatureAlg,
		keys.JARMSigning:        signatureAlg,
	})
	if err != nil {
		return fmt.Errorf("singpasstest: server keys: %w", err)
	}
	accessTokens, err := server.NewJWTAccessTokens(serverKeys, signatureAlg)
	if err != nil {
		return err
	}
	replay := memstore.NewReplayStore()
	revocation := memstore.NewRevocationStore()

	s.srv, err = server.New(server.Config{
		Issuer:    issuer,
		Endpoints: endpoints,
		Profile:   server.ProfileFAPISecurity,
		Subjects:  server.PublicSubjects(), // Singpass and Corppass send the same sub to every client
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion:                     server.AlgorithmSet{signatureAlg},
			RequestObject:                       server.AlgorithmSet{signatureAlg},
			JARM:                                server.AlgorithmSet{signatureAlg},
			IDToken:                             server.AlgorithmSet{signatureAlg},
			IDTokenEncryptionKeyManagement:      server.KeyManagementAlgorithmSet{keyManagementAlg},
			IDTokenEncryptionContentEncryption:  server.ContentEncryptionAlgorithmSet{idTokenContentEnc},
			UserInfo:                            server.AlgorithmSet{signatureAlg},
			UserInfoEncryptionKeyManagement:     server.KeyManagementAlgorithmSet{keyManagementAlg},
			UserInfoEncryptionContentEncryption: server.ContentEncryptionAlgorithmSet{userInfoContent},
		},
		Limits: server.Limits{
			PushedRequestLifetime:      90 * time.Second,
			MaxClientAssertionLifetime: 2 * time.Minute,
			MaxRequestObjectLifetime:   time.Minute,
			InteractionLifetime:        10 * time.Minute,
			AuthorizationCodeLifetime:  time.Minute,
			JARMResponseLifetime:       time.Minute,
			AccessTokenLifetime:        30 * time.Minute,
			IDTokenLifetime:            10 * time.Minute,
			MaxIDTokenClaimsBytes:      4096,
			MaxAccessTokenClaimsBytes:  6144,
			RefreshTokenLifetime:       time.Hour,
			MaxDPoPProofAge:            2 * time.Minute,
			MaxClockSkew:               30 * time.Second,
		},
		Assurance: server.AssuranceDevelopment,
	}, server.Dependencies{
		Clients:                s.clients,
		Transactions:           memstore.NewTransactionStore(),
		Grants:                 memstore.NewGrantStore(),
		Replay:                 replay,
		ClientKeys:             s.clients,
		ClientEncryptionKeys:   s.clients,
		Keys:                   serverKeys,
		AccessTokens:           accessTokens,
		Revocation:             revocation,
		ClientCertificateTrust: server.NoPKIClientAuthentication{}, // every client uses private_key_jwt; none uses tls_client_auth
		Clock:                  systemClock{},
		Random:                 rand.Reader,
	})
	if err != nil {
		return fmt.Errorf("singpasstest: server: %w", err)
	}

	// The /userinfo handler verifies access tokens with the server's own keys,
	// in-process, as FAPIgo's LocalIssuerKeys provides.
	localKeys, err := keys.NewLocalIssuerKeys(issuer, serverKeys)
	if err != nil {
		return err
	}
	resourceTokens, err := resource.NewJWTAccessTokens(localKeys, issuer, s.issuer, signatureAlg, 30*time.Minute, 8)
	if err != nil {
		return err
	}
	// /userinfo is reached at the server's own URL; the DPoP proof's htu is
	// checked against it and the request's path.
	resourceURL, err := fapi.ParseEndpointURL(s.base, loopback)
	if err != nil {
		return err
	}
	// Development assurance: in-memory stores and ephemeral keys, as the
	// authorization server itself uses.
	s.rs, err = resource.NewVerifier(
		resource.Config{
			Assurance:    resource.AssuranceDevelopment,
			Limits:       resource.Limits{MaxDPoPProofAge: 2 * time.Minute, MaxClockSkew: 30 * time.Second},
			ResourceURLs: []fapi.URL{resourceURL},
		},
		resource.Dependencies{AccessTokens: resourceTokens, Replay: replay, Revocation: revocation, Clock: systemClock{}},
	)
	if err != nil {
		return fmt.Errorf("singpasstest: resource verifier: %w", err)
	}
	return nil
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Issuer is the issuer URL to configure clients with: "http://127.0.0.1:port/fapi"
// for Singpass, without "/fapi" for Corppass.
func (s *Server) Issuer() string { return s.issuer }

// Close stops the server.
func (s *Server) Close() error { return s.httpSrv.Close() }

// Personas returns the server's test users.
func (s *Server) Personas() []Persona { return append([]Persona(nil), s.personas...) }

// SetPersona selects, by Subject, the persona that non-interactive
// authorizations are approved as.
func (s *Server) SetPersona(subject string) error {
	for i, p := range s.personas {
		if p.Subject == subject {
			s.mu.Lock()
			s.current = i
			s.mu.Unlock()
			return nil
		}
	}
	return fmt.Errorf("singpasstest: no persona with subject %q", subject)
}

// RegisterClient registers a relying party, as onboarding would.
func (s *Server) RegisterClient(c Client) error {
	if c.ID == "" || len(c.RedirectURIs) == 0 && !c.AnyLoopbackRedirectURI {
		return errors.New("singpasstest: client ID and at least one redirect URI are required")
	}
	if c.SigningKey == nil || c.EncryptionKey == nil {
		return errors.New("singpasstest: client signing and encryption keys are required")
	}
	redirects := make([]fapi.RegisteredRedirectURI, 0, len(c.RedirectURIs))
	for _, u := range c.RedirectURIs {
		redirects = append(redirects, fapi.RegisteredRedirectURI(u))
	}
	if len(redirects) == 0 {
		// FAPIgo needs one; the loopback URIs the client uses are added as
		// it uses them (see allowLoopbackRedirect).
		redirects = append(redirects, "http://localhost/")
	}
	scopes := append([]string{"openid"}, c.Scopes...)
	rc := storage.RegisteredClientConfig{
		ID:                                 fapi.ClientID(c.ID),
		RedirectURIs:                       redirects,
		ClientAuthMethod:                   storage.ClientAuthMethodPrivateKeyJWT,
		ClientAssertionAlgorithm:           signatureAlg,
		RequestObjectAlgorithm:             signatureAlg,
		SenderConstrain:                    storage.SenderConstrainDPoP,
		IDTokenEncryptionKeyManagement:     keyManagementAlg,
		IDTokenEncryptionContentEncryption: idTokenContentEnc,
		AllowedScopes:                      scopes,
	}
	if c.App == Myinfo {
		rc.UserInfoEncryptionKeyManagement = keyManagementAlg
		rc.UserInfoEncryptionContentEncryption = userInfoContent
	}
	stored, err := storage.NewRegisteredClient(rc)
	if err != nil {
		return fmt.Errorf("singpasstest: register client: %w", err)
	}
	// JWE key agreement takes the ECDH form of the encryption key.
	encKey, err := c.EncryptionKey.ECDH()
	if err != nil {
		return fmt.Errorf("singpasstest: encryption key: %w", err)
	}
	s.clients.add(registeredClient{cfg: c, stored: stored, encKey: encKey})
	return nil
}

func (s *Server) routes() http.Handler {
	prefix := strings.TrimPrefix(s.issuer, s.base)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"/.well-known/openid-configuration", s.handleMetadata)
	mux.HandleFunc("GET "+prefix+pathJWKS, s.handleJWKS)
	mux.HandleFunc("POST "+prefix+pathPAR, s.handlePAR)
	mux.HandleFunc("GET "+prefix+pathAuth, s.handleAuthorize)
	mux.HandleFunc("POST "+prefix+"/auth/decision", s.handleDecision)
	mux.HandleFunc("POST "+prefix+pathToken, s.handleToken)
	mux.HandleFunc("GET "+prefix+pathUserInfo, s.handleUserInfo)
	mux.HandleFunc("GET "+testClientKeysPath+"{file}", s.handleTestClientKeys)
	mux.HandleFunc("GET "+dashboardPath+"{$}", s.handleDashboard)
	mux.HandleFunc("GET "+requestsPath, s.handleRequests)
	return s.record(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.checkHost(r)
		mux.ServeHTTP(w, r)
	}))
}

func (s *Server) handleMetadata(w http.ResponseWriter, r *http.Request) {
	md := s.srv.Metadata(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                           s.issuer,
		"authorization_endpoint":                           s.endpoint(pathAuth),
		"pushed_authorization_request_endpoint":            s.endpoint(pathPAR),
		"token_endpoint":                                   s.endpoint(pathToken),
		"jwks_uri":                                         s.endpoint(pathJWKS),
		"userinfo_endpoint":                                s.endpoint(pathUserInfo),
		"response_types_supported":                         md.ResponseTypesSupported,
		"response_modes_supported":                         md.ResponseModesSupported,
		"grant_types_supported":                            []string{"authorization_code"},
		"subject_types_supported":                          []string{"public"},
		"code_challenge_methods_supported":                 md.CodeChallengeMethodsSupported,
		"token_endpoint_auth_methods_supported":            []string{"private_key_jwt"},
		"token_endpoint_auth_signing_alg_values_supported": []string{"ES256"},
		"dpop_signing_alg_values_supported":                []string{"ES256"},
		"id_token_signing_alg_values_supported":            []string{"ES256"},
		"id_token_encryption_alg_values_supported":         []string{"ECDH-ES+A256KW"},
		"id_token_encryption_enc_values_supported":         []string{"A256CBC-HS512"},
		"userinfo_signing_alg_values_supported":            []string{"ES256"},
		"userinfo_encryption_alg_values_supported":         []string{"ECDH-ES+A256KW"},
		"userinfo_encryption_enc_values_supported":         []string{"A256GCM"},
		"require_pushed_authorization_requests":            true,
		"authorization_response_iss_parameter_supported":   true,
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	set, err := s.srv.PublicJWKS(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, set)
}

func (s *Server) handlePAR(w http.ResponseWriter, r *http.Request) {
	form, err := server.FormRequestFromHTTP(r)
	if err != nil {
		s.reject(w, r, func(string) string { return "" }, err)
		return
	}
	param := formParam(form)
	// Singpass/Corppass: authentication_context_type is required for Login
	// clients and rejected for Myinfo ones.
	if c, ok := s.clients.get(fapi.ClientID(formValue(form, "client_id"))); ok {
		if err := s.allowLoopbackRedirect(c.cfg.ID, requestParam(param, "redirect_uri")); err != nil {
			s.rejectWith(w, r, param, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		act := formValue(form, "authentication_context_type")
		msg := formValue(form, "authentication_context_message")
		switch https := formValue(form, "redirect_uri_https_type"); {
		case https != "" && https != "app_claimed_https" && https != "standard_https":
			s.rejectWith(w, r, param, http.StatusBadRequest, "invalid_request", "redirect_uri_https_type must be app_claimed_https or standard_https")
			return
		case len(msg) > 100 || strings.ContainsAny(msg, "<>\\`") || !isPrintableASCII(msg):
			s.rejectWith(w, r, param, http.StatusBadRequest, "invalid_request", "authentication_context_message must be at most 100 printable ASCII characters, excluding < > \\ and `")
			return
		}
		switch {
		case c.cfg.App == Myinfo && (act != "" || msg != ""):
			s.rejectWith(w, r, param, http.StatusBadRequest, "invalid_request",
				"authentication_context_type and authentication_context_message can only be provided for Login apps. Please remove these fields from your request body.")
			return
		case c.cfg.App == Login && act == "":
			s.rejectWith(w, r, param, http.StatusBadRequest, "invalid_request", "authentication_context_type is required for Login apps")
			return
		}
		if !slices.Contains(strings.Fields(requestParam(param, "scope")), "openid") {
			s.rejectWith(w, r, param, http.StatusBadRequest, "invalid_scope",
				"scope must include openid: Singpass and Corppass refuse a request without it, as an OpenID Connect request must include it")
			return
		}
	}
	// Pass the DPoP proof on, so the code is bound to its key (RFC 9449 §10) and
	// a token request proving another key is refused, as Singpass does.
	result, err := s.srv.PushAuthorizationRequest(r.Context(), server.PushAuthorizationRequest{HTTP: form, DPoPProofs: r.Header.Values("DPoP")})
	if err != nil {
		s.reject(w, r, param, err)
		return
	}
	note(w, clientOf(param), "accepted the pushed authorization request")
	writeJSON(w, http.StatusCreated, map[string]any{
		"request_uri": result.RequestURI.String(),
		"expires_in":  result.ExpiresIn,
	})
}

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	note(w, q.Get("client_id"), "")
	// Read the request strictly: a repeated client_id or request_uri is
	// refused, as RFC 6749 §3.1 requires, though a lenient server would
	// quietly take the first.
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		s.reject(w, r, q.Get, err)
		return
	}
	// Check the X-Custom-* headers before the request_uri is used up.
	as, persona, err := s.headerLogin(r.Header)
	if err != nil {
		s.rejectWith(w, r, q.Get, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	action, err := s.srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		s.reject(w, r, q.Get, err)
		return
	}
	interaction, ok := action.(server.InteractionRequired)
	if !ok {
		writeAuthorizationAction(w, action)
		return
	}
	switch {
	case as.Cancel:
		s.complete(w, r, interaction.Handle, interaction.Interaction.Scope, nil)
	case as != (LoginAs{}):
		s.remember(persona)
		s.complete(w, r, interaction.Handle, interaction.Interaction.Scope, &persona)
	case s.cfg.Interactive:
		note(w, "", "showed the sign-in page")
		renderSignIn(w, s, interaction)
	default:
		s.mu.Lock()
		p := s.personas[s.current]
		s.mu.Unlock()
		s.complete(w, r, interaction.Handle, interaction.Interaction.Scope, &p)
	}
}

// remember keeps a user who isn't one of the personas, or is one changed by
// LoginAs, so /userinfo can find its data.
func (s *Server) remember(p Persona) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.custom == nil {
		s.custom = map[string]Persona{}
	}
	s.custom[p.Subject] = p
}

func (s *Server) handleDecision(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	note(w, r.PostFormValue("client_id"), "")
	handle, err := server.ParseInteractionHandle(r.PostFormValue("handle"))
	if err != nil {
		http.Error(w, "bad interaction handle", http.StatusBadRequest)
		return
	}
	scope := strings.Fields(r.PostFormValue("scope"))
	switch r.PostFormValue("decision") {
	case "cancel":
		s.complete(w, r, handle, scope, nil)
		return
	case "custom":
		nric, uen := r.PostFormValue("nric"), r.PostFormValue("uen")
		corppass := s.cfg.Issuer == Corppass
		if err := checkCustom(nric, uen, corppass); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			renderSignInPage(w, s, r.PostFormValue("client_id"), r.PostFormValue("scope"), r.PostFormValue("handle"), err.Error())
			return
		}
		p := UserPersona(nric, r.PostFormValue("name"))
		if corppass {
			p = EntityPersona(uen, r.PostFormValue("entity"), nric, r.PostFormValue("name"))
		}
		s.remember(p)
		s.complete(w, r, handle, scope, &p)
		return
	}
	for _, p := range s.personas {
		if p.Subject == r.PostFormValue("subject") {
			s.complete(w, r, handle, scope, &p)
			return
		}
	}
	http.Error(w, "unknown persona", http.StatusBadRequest)
}

// complete approves the interaction as p, or denies it (access_denied) when p
// is nil, and redirects back to the client.
func (s *Server) complete(w http.ResponseWriter, r *http.Request, handle server.InteractionHandle, scope []string, p *Persona) {
	var result server.InteractionResult
	if p == nil {
		note(w, "", "the user cancelled")
		result = server.Deny("the user cancelled the login")
	} else {
		note(w, "", "logged in as "+strings.TrimSpace(p.label()+" "+p.Name))
		subjectID, err := server.NewSubjectID(p.Subject)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		subject, err := server.NewAuthenticatedSubject(subjectID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		auth, err := server.NewAuthenticationContext(time.Now(), p.acr(), p.amr())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		claims, err := p.idTokenClaims(s.cfg.Issuer, scope)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		result = server.Authorize(subject, auth, server.GrantedAuthorization{Scope: scope, IDTokenClaims: claims})
	}
	res, err := s.srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: handle, Result: result})
	if err != nil {
		writeServerError(w, err)
		return
	}
	switch v := res.(type) {
	case server.AuthorizationRedirect:
		// 303 after the sign-in page's POST, so the browser doesn't post the
		// form on to the client (RFC 9700 §4.12; FAPI 2.0 recommends 303).
		// An automatic approval is a GET, answered with 302 as before.
		status := http.StatusFound
		if r.Method == http.MethodPost {
			status = http.StatusSeeOther
		}
		http.Redirect(w, r, v.Destination().String(), status)
	case server.AuthorizationLocalError:
		writeServerError(w, v.Error)
	default:
		http.Error(w, fmt.Sprintf("unexpected authorization result %T", res), http.StatusInternalServerError)
	}
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	form, err := server.FormRequestFromHTTP(r)
	if err != nil {
		s.reject(w, r, func(string) string { return "" }, err)
		return
	}
	param := formParam(form)
	if param("grant_type") != "authorization_code" {
		s.rejectWith(w, r, param, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code is supported")
		return
	}
	result, err := s.srv.ExchangeAuthorizationCode(r.Context(), server.AuthorizationCodeExchangeRequest{HTTP: form, DPoPProofs: r.Header.Values("DPoP")})
	if err != nil {
		s.reject(w, r, param, err)
		return
	}
	resp := map[string]any{
		"access_token": result.AccessToken.Reveal(),
		"token_type":   result.TokenType,
		"expires_in":   int64(result.ExpiresIn / time.Second),
	}
	// Corppass echoes the granted scope; Singpass omits it (RFC 6749 §5.1
	// allows that when it equals the requested scope).
	if s.cfg.Issuer == Corppass {
		resp["scope"] = result.Scope
	}
	if result.HasIDToken {
		resp["id_token"] = result.IDToken.Reveal()
	}
	note(w, clientOf(param), "issued tokens")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	// From the request itself, so a repeated Authorization header is
	// refused (RFC 9110 §5.3) rather than the first one used. The URL the
	// client called is the server's URL and the request's path, as at the
	// other endpoints, so a BaseURL with a path prefix (behind a proxy that
	// strips it) works here too.
	req := resource.VerifyRequestFromHTTP(r)
	called, err := url.Parse(s.base + r.URL.EscapedPath())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.URL = called
	authz, err := s.rs.Verify(r.Context(), req)
	if err != nil {
		// The RFC 6750 / RFC 9449 challenge: no error code for a request
		// without credentials, the DPoP error otherwise.
		resource.WriteError(w, err)
		return
	}
	c, ok := s.clients.get(fapi.ClientID(authz.ClientID))
	if !ok || c.cfg.App != Myinfo {
		writeOAuthError(w, http.StatusForbidden, "insufficient_scope", "client is not a Myinfo client")
		return
	}
	var persona *Persona
	s.mu.Lock()
	if p, ok := s.custom[authz.InternalSubject]; ok {
		persona = &p
	}
	s.mu.Unlock()
	for i := range s.personas {
		if persona == nil && s.personas[i].Subject == authz.InternalSubject {
			persona = &s.personas[i]
		}
	}
	if persona == nil {
		writeOAuthError(w, http.StatusNotFound, "invalid_token", "unknown subject")
		return
	}

	claims, err := s.userInfoClaims(*persona, authz)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	jwe, serr := s.srv.SignUserInfoResponse(r.Context(), c.stored.ID(), claims)
	if serr != nil {
		writeServerError(w, serr)
		return
	}
	note(w, authz.ClientID, "sent the Myinfo data of "+strings.TrimSpace(persona.label()+" "+persona.Name))
	authz.SetDPoPNonce(w.Header())
	w.Header().Set("Content-Type", "application/jwt")
	_, _ = io.WriteString(w, jwe)
}

// userInfoClaims builds the /userinfo payload in the issuer's shape.
func (s *Server) userInfoClaims(p Persona, authz resource.AuthorizationContext) (map[string]json.RawMessage, error) {
	out := make(map[string]json.RawMessage)
	sub := authz.ClientSubject
	if s.cfg.Issuer == Corppass && s.cfg.CorppassUserInfoSubClientID {
		sub = authz.ClientID // Corppass's former deviation
	}
	var err error
	if out["sub"], err = json.Marshal(sub); err != nil {
		return nil, err
	}
	for block, data := range p.UserInfo {
		var v any = data
		if s.cfg.Issuer == Singpass && block == "person_info" {
			if m, ok := data.(map[string]any); ok {
				v = filterByScope(m, authz.Scopes)
			}
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		if s.cfg.Issuer == Corppass {
			// Corppass sends each block as a JSON string holding the object.
			if raw, err = json.Marshal(string(raw)); err != nil {
				return nil, err
			}
		}
		out[block] = raw
	}
	return out, nil
}

// filterByScope keeps the person_info items the granted scopes cover: a scope
// "name" grants "name", and "vehicles.make" grants (part of) "vehicles".
func filterByScope(m map[string]any, scopes []string) map[string]any {
	granted := make(map[string]bool, len(scopes))
	for _, sc := range scopes {
		granted[strings.SplitN(sc, ".", 2)[0]] = true
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if granted[k] {
			out[k] = v
		}
	}
	return out
}

// Authorize performs the browser's part of a login for tests: it follows
// redirectURL (from singpass.Client.BeginLogin) to the fake's authorization
// endpoint and returns the raw query of the resulting callback, ready for
// singpass.Client.Complete. It logs in as the current persona (see
// SetPersona), so the Server must not be Interactive; AuthorizeAs chooses
// the user.
func (s *Server) Authorize(ctx context.Context, redirectURL string) (string, error) {
	return s.AuthorizeAs(ctx, redirectURL, LoginAs{})
}

// AuthorizeAs is Authorize logging in as the user as chooses, by sending it
// as the X-Custom-* headers. It works on an Interactive Server too, unless as
// is the zero LoginAs.
func (s *Server) AuthorizeAs(ctx context.Context, redirectURL string, as LoginAs) (string, error) {
	if s.cfg.Interactive && as == (LoginAs{}) {
		return "", errors.New("singpasstest: Authorize needs a non-interactive server, or a LoginAs")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, redirectURL, nil)
	if err != nil {
		return "", err
	}
	req.Header = as.Header()
	noFollow := &http.Client{
		Transport:     s.transport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := noFollow.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return "", fmt.Errorf("singpasstest: authorize: %s: %s", res.Status, body)
	}
	loc, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		return "", err
	}
	return loc.RawQuery, nil
}

func writeAuthorizationAction(w http.ResponseWriter, action server.AuthorizationAction) {
	switch v := action.(type) {
	case server.RedirectResponse:
		w.Header().Set("Location", v.Destination.String())
		w.WriteHeader(http.StatusFound)
	case server.LocalErrorResponse:
		writeServerError(w, v.Error)
	default:
		http.Error(w, fmt.Sprintf("unexpected authorization action %T", action), http.StatusInternalServerError)
	}
}

func writeServerError(w http.ResponseWriter, err error) {
	var serr *server.Error
	if errors.As(err, &serr) {
		writeOAuthError(w, serr.HTTPStatus(), string(serr.Code()), serr.PublicDescription())
		return
	}
	writeOAuthError(w, http.StatusInternalServerError, "server_error", err.Error())
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	noteError(w, "", code, description)
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func formValue(form server.FormRequest, name string) string {
	for _, p := range form.Parameters {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// allowLoopbackRedirect registers redirectURI for the client if the client
// accepts any loopback redirect URI, redirectURI is one, and it isn't
// registered yet.
func (s *Server) allowLoopbackRedirect(id, redirectURI string) error {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	c, ok := s.clients.get(fapi.ClientID(id))
	if !ok || !c.cfg.AnyLoopbackRedirectURI || c.stored.HasRedirectURI(redirectURI) || !isLoopbackHTTP(redirectURI) {
		return nil
	}
	cfg := c.cfg
	cfg.RedirectURIs = append(slices.Clone(cfg.RedirectURIs), redirectURI)
	return s.RegisterClient(cfg)
}

// isLoopbackHTTP reports whether raw is an http URL on a loopback host.
func isLoopbackHTTP(raw string) bool {
	if !strings.HasPrefix(raw, "http://") {
		return false
	}
	_, err := fapi.ParseEndpointURL(raw, fapi.AllowLoopbackHTTP())
	return err == nil
}

// requestParam returns a pushed authorization request's parameter: the
// form parameter, or else the claim in its request object, read without
// verifying it — the server verifies the request object itself.
func requestParam(param func(string) string, name string) string {
	if v := param(name); v != "" {
		return v
	}
	v, _ := jwtClaims(param("request"))[name].(string)
	return v
}

// transport returns an HTTP transport that trusts the server's own TLS
// certificate, if it has one, for AuthorizeAs.
func (s *Server) transport() http.RoundTripper {
	if s.cfg.TLS == nil {
		return http.DefaultTransport
	}
	pool := x509.NewCertPool()
	for _, c := range s.cfg.TLS.Certificates {
		for _, der := range c.Certificate {
			if cert, err := x509.ParseCertificate(der); err == nil {
				pool.AddCert(cert)
			}
		}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return t
}
