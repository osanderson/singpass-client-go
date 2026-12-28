# Upgrading

What to change when you upgrade across a release that breaks the API or
tightens behaviour, newest first. Patch releases (`x.y.Z`) never need code
changes. The [CHANGELOG](CHANGELOG.md) lists every change; this page shows how
to adapt to the ones that need edits.

## v0.20.0

FAPIgo v0.104.0 removes the earlier names of its HTTP client and fetcher,
and v0.103.0 changes the text of its client errors.

- **Build a `Dependencies.HTTPClient` of your own with
  `fapihttp.NewHTTPClient`**, which `fapihttp.NewClient` was an earlier name
  of. The build fails until you rename it; nothing else about it changes:

  ```go
  cfg := fapihttp.RecommendedTransportConfig()
  httpClient, err := fapihttp.NewHTTPClient(cfg) // was fapihttp.NewClient
  ```

  If your code also names `fapihttp.Client`, `Config`, `New` or
  `RecommendedConfig`, they are now `Fetcher`, `FetcherConfig`, `NewFetcher`
  and `RecommendedFetcherConfig`. An integration that leaves `HTTPClient`
  unset needs no change.
- **Error text names the kind of failure differently.** An error response
  from Singpass or Corppass now reads `client: server_response: …` where it
  read `client: invalid_response: …`, and a request that got no answer
  reads `client: transport: …` where it read `client: internal: …`. Change
  any log search or alert that matches the old text. `ErrorCode`,
  `ServerError`, `IsTemporary` and `ErrLoginExpired` work as before.
- **A test of your own `SessionStore`** that runs FAPIgo's contract suite
  calls `storagetest.TestSessionStoreContract`, in
  `go.idfoundry.dev/fapigo/storage/storagetest`, where it called
  `storage.TestSessionStoreContract`.
- **Code that uses FAPIgo directly** for other things has more to change:
  see FAPIgo's own `UPGRADING.md` for v0.103.0 and v0.104.0.

Logins in progress during the deploy aren't affected.

## v0.19.0

FAPIgo v0.92.0 and later need Go 1.27.5, so this library does too.

- **Build with Go 1.27.5 or later.** With the default `GOTOOLCHAIN=auto`,
  the go command downloads it. A build with `GOTOOLCHAIN=local`, including
  one in the official `golang` Docker images, needs Go 1.27.5 installed, so
  move a `golang:1.27` image pinned by digest to one with 1.27.5.
- **Your `go.mod`'s `go` line rises to 1.27.5**, and two `GODEBUG` defaults
  change with it. A goroutine's `runtime/pprof` labels now appear in
  tracebacks (`godebug tracebacklabels=0` turns that off). On macOS and
  Windows, setting `SSL_CERT_FILE` or `SSL_CERT_DIR` replaces the platform
  verifier with Go's (`godebug x509sslcertoverrideplatform=0` keeps it).
- **Under `AssuranceProduction`, `New` refuses an https `Issuer` on a
  loopback host**, such as the fake server at `https://localhost`. Run
  against the fake server with the default development assurance.

## v0.18.0

FAPIgo v0.91.0 moves to the module path `go.idfoundry.dev/fapigo` (it was
`github.com/idfoundry/fapigo`). This library now requires it there.

- **Code that imports FAPIgo itself moves to the new path too.** The types
  this package re-exports (`SessionStore`, `Decrypter`, `KeyManager` and the
  rest) are FAPIgo's, and Go treats the old and new paths as different
  modules, so a store or key backend written against
  `github.com/idfoundry/fapigo/storage` no longer fits. Rewrite the imports
  and requirements, then tidy:

  ```sh
  grep -rlE --include='*.go' --include=go.mod 'github\.com/idfoundry/fapigo' . |
    xargs perl -pi -e 's#github\.com/idfoundry/fapigo#go.idfoundry.dev/fapigo#g'
  go get go.idfoundry.dev/fapigo@v0.91.0
  go mod tidy
  gofmt -w .
  ```

  An integration that imports only this library needs no change.

## v0.17.0

FAPIgo v0.80.0 stops sending the login state as the callback's `state`.

- **The callback's `state` is no longer the state `BeginLogin` returned.**
  It's a one-way digest of it, so a callback URL, which other parties can
  read, doesn't reveal the login state kept with the browser. `Complete`
  and the `web` handlers are updated. If your own callback handler compares
  the URL's `state` with the stored state before calling `Complete`, compare
  it with `singpass.CallbackState(stored)` instead, or leave the check to
  `Complete`.
- **Logins in progress during the deploy fail once** with
  `ErrLoginExpired`, because they were stored under the old state. Users
  just log in again.
- **The fake server can no longer say which part of a token request was
  wrong.** It finds a code by its `redirect_uri`, PKCE verifier and DPoP key,
  so getting any of them wrong gives `invalid_grant` with "code is invalid,
  expired, or already used", and a hint that lists all three.

## v0.16.7

FAPIgo v0.74.0 and v0.75.0 require a redirect URI to be written exactly as
the redirect to it is sent. Nearly every URI already is. One that isn't is
now refused, and needs a configuration change but no code change.

- **`New` refuses a `RedirectURI` that isn't in its sent form.** That means
  an uppercase letter in the scheme or host (`https://App.example.com/cb`),
  a character RFC 3986 doesn't allow left unencoded (a space, `<`, a
  non-ASCII letter, in the path or the query), a `.` or `..` path segment,
  or an empty port (`https://app.example.com:/cb`). The error names
  `RedirectURI` and, where there is one, the form to use. Register that
  form in the developer portal and set `RedirectURI` to match.
- **The fake server refuses to register such a redirect URI.**
  `singpasstest`'s `RegisterClient` returns an error giving the form to
  register, and `singpass-fake-server` fails to start with it.

## v0.16.4

FAPIgo v0.70.0 adds checks that can refuse configuration or requests that
were accepted before. None of them needs a code change.

- **An `Issuer` ending in a bare `#` is refused.** It used to be parsed away
  silently, and `New` now fails with "URL must not contain a fragment". Drop
  the `#`. A `RedirectURI` containing `#` was already refused.
- **The fake server (`singpasstest`) bounds pushed requests.** `state`,
  `nonce`, `login_hint` and `acr_values` may be at most 4 KiB, and `scope` at
  most 4 KiB or the length of the client's registered scopes, whichever is
  larger. One `request_uri` can open the sign-in page at most eight times, so
  a ninth reload fails with `invalid_request_uri`.

## v0.16.0

FAPIgo v0.56.0 checks, under `AssuranceProduction`, that every outbound call
goes through `fapihttp.NewClient`'s hardened transport. That transport
refuses private, loopback and link-local addresses when it dials, so a URL
from fetched metadata can't reach your internal network, even if DNS
changes between a check and the connection.

### The default HTTP client is the hardened one

With `Dependencies.HTTPClient` left nil, the library now builds its client
with `fapihttp.NewClient` instead of `&http.Client{}`. It still uses
`HTTPTimeout`, and `AllowLoopbackHTTP` and `AllowedPrivateHosts` are still
its only exceptions in development. **Without this change, every production
client would fail to start on FAPIgo v0.56.0**, so upgrade the library and
FAPIgo together.

Two things behave differently, in every environment:

- **No proxy.** The default client ignores `HTTPS_PROXY` and `HTTP_PROXY`.
  Under `AssuranceProduction` no proxy is allowed at all, so reach
  `id.singpass.gov.sg` and `id.corppass.gov.sg` directly, routing egress at
  the network level if you must.
- **Private addresses are refused when connecting**, not only for a URL's
  literal host. A Singpass or Corppass host that resolved to a private
  address would now fail. They resolve to public addresses, so this only
  affects a fake server, which `AllowedPrivateHosts` covers.

### Production: a supplied `HTTPClient` must come from `fapihttp.NewClient`

Under `AssuranceProduction`, `New` and the product constructors refuse a
`Dependencies.HTTPClient` that `fapihttp.NewClient` didn't build, or whose
transport was changed, cloned or wrapped (an OpenTelemetry `RoundTripper`,
say), or that allows loopback addresses:

```
singpass: Dependencies.HTTPClient must come from fapihttp.NewClient under AssuranceProduction, …
```

**What to change:** leave `HTTPClient` nil, or build it with
`fapihttp.NewClient`, putting any TLS settings in its config:

```go
cfg := fapihttp.RecommendedTransportConfig()
cfg.Certificates = []tls.Certificate{clientCert} // mutual TLS
cfg.RootCAs = privateRoots                         // a private CA
httpClient, err := fapihttp.NewClient(cfg)
if err != nil {
	return err
}
httpClient.Timeout = 15 * time.Second // setting Timeout is fine
deps := singpass.Dependencies{HTTPClient: httpClient /* … */}
```

Development is unchanged: any `*http.Client` still works there.

## v0.15.0

### `TolerateUserInfoSubjectClientID` is removed

`Options.TolerateUserInfoSubjectClientID` and
`MyinfoBusinessOptions.TolerateUserInfoSubjectClientID` are gone: FAPIgo
v0.50.0 removed the toleration they turned on. Myinfo Business always requires
the `/userinfo` `sub` to equal the id_token's `sub`, as OIDC Core §5.3.2 says.
Corppass fixed its former `sub` = `client_id` deviation (confirmed on staging),
and the option was off by default since v0.5.0.

**What to change:** delete the field from your options. If a Corppass
environment still fails with `UserInfo response sub does not match the ID
token's sub`, it is still sending the old value; please report it.

### A kid naming two different keys is refused

Every key in your published JWKS needs its own `kid` (RFC 7517 §4.5), since
Singpass picks keys by `kid`. Before, a second, different key under a `kid`
already published was silently left out of the JWKS, so Singpass couldn't use
it. That happened when the signing and encryption keys shared a `kid`, or a
rotation key (`AdditionalSigningKeys`, `AdditionalEncryptionKeys`) reused one.
Now `New`, `PublicJWKS` and `OfflineClientJWKS` refuse it:

```
keys: PublicJWKS: kid "…" names two different keys; give each key its own kid
```

**What to change:** give each key its own `kid`, and register the new JWKS in
the developer portal. A `kid` repeated for the very same key is still fine.

## v0.14.0

### Protocol sessions keep one opaque record

FAPIgo v0.43.0 keeps everything a login needs between `BeginLogin` and `Complete`
(the nonce, PKCE verifier, expected issuer, redirect URI and response mode, and
from now on any `max_age`) in one opaque, versioned JSON `Record` that it owns.
A session store persists `State`, `Record` and `ExpiresAt`, and `Consume`
returns the `Record` and `ExpiresAt`. A future FAPIgo feature changes only the
record, never your store.

**`sqlstore` users:** protocol sessions move to a new table,
`<prefix>auth_sessions_v2` (`state`, `record`, `expires_at`). The old
`<prefix>auth_sessions` table isn't read any more.

1. Before deploying, create the new table: call `CreateTables` again (it only
   adds what's missing), or add it to your own migrations:

   ```sql
   CREATE TABLE singpass_auth_sessions_v2 (
       state VARCHAR(255) NOT NULL PRIMARY KEY,
       record TEXT NOT NULL,
       expires_at BIGINT NOT NULL  -- Unix nanoseconds
   );
   CREATE INDEX singpass_auth_sessions_v2_expires ON singpass_auth_sessions_v2 (expires_at);
   ```

   On MySQL, which has no `CREATE INDEX IF NOT EXISTS`, declare the index
   inline, as `CreateTables` does:

   ```sql
   CREATE TABLE singpass_auth_sessions_v2 (
       state VARCHAR(255) NOT NULL PRIMARY KEY,
       record TEXT NOT NULL,
       expires_at BIGINT NOT NULL,  -- Unix nanoseconds
       INDEX singpass_auth_sessions_v2_expires (expires_at)
   );
   ```

   If you skip this step, the first login fails with the database's "table
   doesn't exist" error naming `singpass_auth_sessions_v2`.
2. Deploy.
3. Once no instance runs the old version, drop `<prefix>auth_sessions`.

Login sessions (`<prefix>login_sessions`) are unchanged.

**Your own `Dependencies.Sessions` store:** persist `NewSession.Record` as is
(byte for byte, or as equivalent JSON) and return it as
`ConsumedSession.Record`; drop the `Nonce`, `PKCEVerifier`, `ExpectedIssuer`,
`ExpectedRedirectURI` and `ExpectedResponseMode` fields.
`storage.TestSessionStoreContract` checks the round trip. A store that returns
no record fails every callback with an error naming `NewSession.Record`.

**Either way:** a login in progress during the deploy, started on the old
version, fails at its callback, and the user starts again. Sessions last a few
minutes.

## v0.13.0

### Production: a shared DPoP key

Singpass binds each authorization code to the DPoP key the login started with,
and refuses a token request proving another key (`invalid_dpop_proof`,
verified on staging). The library used to generate the DPoP key per process,
so with more than one instance a login failed whenever its callback reached a
different instance, even with a shared `sqlstore`, and any login in flight
failed across a restart.

The product options take a `DPoPKey`, and `AssuranceProduction` now refuses
to start without one:

```
singpass: AssuranceProduction needs a DPoP key shared by every instance (DPoPKey, or NewKeyManagerWithDPoP): …
```

Generate an EC P-256 key once, keep it in your secret store with the signing
key, and pass it on every instance:

```go
dpop, err := keyfile.LoadECPrivateKey("/secrets/dpop.pem")
…
singpass.NewMyinfo(ctx, singpass.MyinfoOptions{
    Environment: singpass.Production,
    DPoPKey:     dpop, // or an HSM/KMS crypto.Signer
    …
```

It is never published or registered, so there's nothing to change in the
portal. If you build `Dependencies.Keys` yourself, use
`singpass.NewKeyManagerWithDPoP`. Staging and development are unchanged: without
`DPoPKey` a key is still generated per process.

`singpasstest` now binds each code to the PAR's DPoP key too, so a test that
finishes a login on a different client from the one that started it fails
(with `invalid_grant`) the way it would against Singpass.

## v0.12.0

Security hardening and FAPIgo v0.40.0. No API is removed, but five behaviours
tighten:

- **`Dependencies.Debug` is refused under `AssuranceProduction`**, so
  `New` (and the product constructors with `Environment: Production`) fail
  with it set. It logs the client assertion, the authorization code and the
  PKCE verifier: turn it off in production.
- **`sqlstore` stores login sessions under a hash of the session id.** Rows
  written by an earlier version aren't found any more, so everyone signed in
  when you deploy is signed out once. The schema is unchanged.
- **`web` can limit how fast one client starts logins** (`Config.LoginRateLimit`).
  It's off unless you set it; set it for any app reachable from the internet,
  with a `Key` that finds the client's address behind your proxy. A refused
  login reaches `OnError` as `web.ErrTooManyLogins`, with `Retry-After` set.
- **Myinfo item values that look like JSON stay strings.** The parser used to
  unwrap any string beginning with `{` or `[`, including a person's own
  `value`; now it only unwraps double-encoded blocks and objects.
- **`Dependencies.AllowLoopbackHTTP` only allows literal loopback hosts**
  (FAPIgo v0.40.0): `localhost`, a name under `.localhost`, `127.0.0.0/8`
  and `::1`. A local fake issuer reached through any other name that
  resolves to loopback, such as an `/etc/hosts` alias, now fails at `New`;
  use `http://localhost:PORT` or `http://127.0.0.1:PORT` instead.

`web.New` also logs a warning when a `LoginSessions` store is set without
`SessionIdentity`, and `New` logs one when a production issuer runs without
`AssuranceProduction`.

## v0.9.0

### `Complete` takes the login's state

FAPIgo now binds each callback to the browser that started the login
(RFC 9700 §4.7), so `Complete` needs the state `BeginLogin` returned — kept
with the browser, never taken from the callback.

**Using the `web` helper:** nothing to change; it passes its state cookie.
If you implemented `web.Authenticator` yourself (e.g. a test stub), add the
parameter.

**Calling the client directly:**

```go
// Before
redirectURL, state, err := client.BeginLogin(ctx)
// … store state in a cookie, compare it with the callback's yourself …
id, err := client.Complete(ctx, r.URL.RawQuery)

// After
redirectURL, state, err := client.BeginLogin(ctx)
http.SetCookie(w, &http.Cookie{Name: "sp_state", Value: state,
    HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
// … at the callback:
var state string
if c, err := r.Cookie("sp_state"); err == nil {
    state = c.Value
}
id, err := client.Complete(ctx, r.URL.RawQuery, state)
if errors.Is(err, singpass.ErrLoginExpired) { /* "please try again" */ }
```

A missing or mismatched state matches `singpass.ErrLoginExpired`, so the
comparison you may have written yourself can go.

### Production: declare key custody

Under `AssuranceProduction` (e.g. `Environment: singpass.Production`),
construction now fails unless your keys are declared durable — they survive a
restart, as they must once Singpass has your JWKS:

```go
singpass.Dependencies{
    Sessions:   store.Sessions(),
    KeyCustody: singpass.KeyCustody{Durable: true},
}
```

A `KeyManager` or `Decrypter` you build with FAPIgo directly declares it with
`keys.DeclareCustody` instead. Leave `Dependencies.Random` unset: production
requires `crypto/rand.Reader`.

### New, optional

`singpass.ErrorCode(err)`, `ServerError(err)` and `IsTemporary(err)` read the
error Singpass sent; `Dependencies.BeginLoginRetries` retries temporary
`BeginLogin` failures.

## v0.8.0

No API removals, but startup is stricter, so a misconfiguration that used to
fail at Singpass now fails in the constructor, naming the option:

- `RedirectURI` must be an absolute `https` URL without a fragment or an IP
  address; `http://localhost` is still accepted outside production.
- `Scopes` must include `"openid"`, with each scope listed once as its own
  entry (`[]string{"openid", "name"}`, not `[]string{"openid name"}`).
- Signing and encryption key IDs must be non-empty.

Fix the option the error names; nothing else changes. New and optional: key
rotation (`AdditionalSigningKeys`, `AdditionalEncryptionKeys`), the
published-JWKS check (`CheckPublishedJWKS`, `singpass-keygen -check`) and
`web.Config.SessionIdentity`.

## v0.6.0

`Identity.SubjectAttributes()` returns a typed `SubjectAttributes` instead of
a map, and so does `ActingParty.Attributes`:

```go
// Before
attrs := id.SubjectAttributes()          // map[string]any
if attrs != nil { nric, _ := attrs["identity_number"].(string) }

// After
attrs := id.SubjectAttributes()          // singpass.SubjectAttributes
if attrs.Present() { nric := attrs.IdentityNumber }
// attrs.Raw is the map, for anything not modelled
```

## v0.5.0

`NewMyinfoBusiness` checks the `/userinfo` `sub` strictly, now that Corppass
sends the right value. If an environment still sends the client ID (the error
is `UserInfo response sub does not match the ID token's sub`), set
`MyinfoBusinessOptions.TolerateUserInfoSubjectClientID: true`.

## v0.2.0

- `singpass.OfflineClientJWKS` takes the **public** keys:
  `OfflineClientJWKS(ctx, &sig.PublicKey, sigKID, &enc.PublicKey, encKID)`.
  The JWKS is identical, so nothing needs re-registering.
- A `web.LoginSessionStore` you implemented yourself takes a context and
  returns errors: `Create(ctx, id, ttl) (string, error)`,
  `Get(ctx, sid) (*Identity, bool, error)`, `Delete(ctx, sid) error`.
- A `SessionStore` you implemented yourself should return (or wrap)
  `singpass.ErrLoginExpired` from `Consume` for an unknown, used or expired
  state.
