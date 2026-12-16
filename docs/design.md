# watchword design

watchword carries the authentication of an axum + Yew application across every
layer: the sign-in methods themselves (Cloudflare Access, Google OAuth, and
simple login/email + password with invite links and a bootstrap admin), session
and token handling, storage, the HTTP routes and extractors, WebSocket session
auth, the wire types, and the Yew pages and components. An app supplies its
storage, its styling and its own routes; it should not have to implement any
part of signing in or managing users itself.

This document records:

1. the layout of the crates and the cargo features that select each layer;
2. the API of each layer;
3. the decisions behind the API's shape, and their reasons.

The crate docs (`src/lib.rs`, each module's docs and the items' own docs) are
authoritative for the details; this document explains why the API is shaped as
it is.

## 1. Layout and features

### 1.1 Crates

The repository is a workspace of three crates, versioned and released in
lockstep, each pinning the others with an exact `=` version (as musli-web pins
musli-web-macros):

- **watchword-core**: the types of section 2.1 (`UserId`, `Role`, `Access`,
  `Method`, the wire types, `AuthError`, `validate_password`,
  `normalize_email`, and the `AuthRequest`/`AuthResponse` enums of 2.2's
  dispatch). Safe for wasm32, and `no_std`: with neither `std` (on
  by default) nor `alloc` it has only the plain types (`UserId`, `Role`,
  `Access`, `Method`, `Conflict`, `AuthConfig`, `MIN_PASSWORD_LEN`), and
  `alloc` adds those holding strings. Its `musli02` feature adds musli's
  derives, its `musliweb07` feature the musli-web API types of 2.7, and its
  `axum08` feature `IntoResponse` for `AuthError`, and its `sqll015` feature
  sqll 0.15's `BindValue`, `Bind` and `FromColumn` for `UserId`, `Role`,
  `Access` and `Method` (Rust's orphan rule keeps these impls in the crate
  defining the types). Neither `axum08` nor `sqll015` is for wasm32.
- **watchword-yew023**: everything for yew 0.23 (components, context,
  `use_auth`, the HTTP client and browser helpers). It depends on yew under the
  key `yew`, because yew's macros (`html!`, `#[function_component]`,
  `#[derive(Properties)]`, `#[hook]`) expand to `::yew::` paths, and on
  watchword-core rather than watchword. yew needs the standard library, so
  everything in it is behind its `std` feature (on by default).
- **watchword**: everything else, behind features. It re-exports watchword-core
  as `watchword::types` and at its root, and watchword-yew023 as
  `watchword::yew023` behind the `yew023` feature, so a frontend needs only
  `watchword = { features = ["yew023"] }`.

A single crate with disjoint features was the first layout. It stopped working
once yew was versioned (1.2): yew's macros hardcode `::yew::` paths, so yew code
can only live in a crate whose own dependency key is `yew`. A later yew is
another crate, `watchword-yew024`, beside the first. The cost is three
manifests released in lockstep.

The server-only dependencies (bcrypt, aws-lc-rs, tokio, axum, reqwest, sqll) and
the browser-only ones (yew, gloo-net, web-sys) sit behind disjoint features, so
trug's wasm build of a frontend crate is free of server code. Apps commonly
compile their frontend crate on the host too, under `cargo clippy
--workspace`, so a host build with both feature sets enabled at once must also
compile; CI covers that with `--all-features`.

### 1.2 Versioned dependencies

yew, axum, sqll and musli are not 1.0 and change a lot between releases.
Everything tied to one version of such a crate that appears in watchword's
public API goes under a feature named after its version (`yew023` for yew
0.23), with the dependency key and module named the same way, so watchword can
support several versions side by side and an app upgrades when it chooses. A
dependency used only internally stays unversioned, since it can be upgraded
without breaking anyone. Version-specific items live only under their
versioned module and are not re-exported at the root, so the root never
changes meaning when the lead version moves. Doc examples for apps write
`# extern crate axum08 as axum;` to keep the app's idiomatic `axum::` paths.

Two things follow from the rule:

- `Auth::guard` is in `core` and takes the store's `User` and `Session`, not
  axum's `SignedIn`, so a later `axum09` can use it too.
- `cloudflare::HttpKeyFetcher::new(reqwest::Client)` is crate-private, keeping
  reqwest out of the API; apps use `HttpKeyFetcher::default()`.

jiff 0.2 is in the API through the types' `Timestamp` fields and is not
versioned: that would mean restructuring the types.

phrasebook 0.2 is in watchword-yew023's API through the `Phrases` context the
components read, so its dependency key there is `phrasebook02`. `L10N` is a
`Catalog`, which phrasebook re-exports from phrasebook-catalog 0.1, the const,
`no_std`, no-`alloc` crate a library that only ships a catalog depends on, so
watchword-core takes phrasebook-catalog alone and its dependency key, feature
and module are `phrasebookcatalog01` (phrasebook is only its dev-dependency,
for `check::catalog` in its tests). The catalog (`L10N` and
`locales/en-US.ftl`) lives in watchword-core as
`watchword_core::phrasebookcatalog01::L10N`, behind its `phrasebookcatalog01`
feature, so a native tool that needs only the messages (army's
`check-l10n`, which checks an app's `.ftl` against the ids of the catalogs it
takes) gets them without building yew, gloo-net, web-sys and
wasm-bindgen-futures. A feature on watchword-core rather than a
`watchword-l10n` crate: the catalog is a static and a `.ftl` file with no
dependency but phrasebook-catalog, core is already released in lockstep and taken by
every frontend, and a fourth crate would add a lockstep release and a docs.rs
page for one item. The feature needs neither `std` nor `alloc`, and since
phrasebook 0.2 and any later phrasebook built on phrasebook-catalog 0.1 take
the same `Catalog`, a new phrasebook does not change watchword-core.
watchword's `phrasebookcatalog01` feature re-exports the module as
`watchword::phrasebookcatalog01`; `yew023` implies it. In watchword-yew023
phrasebook is not optional (every component's text goes through it), so it
turns on `watchword-core/phrasebookcatalog01` with its `std` feature and
re-exports `L10N` at its root, where it has always been: a later phrasebook
would come with a yew of its own, hence with a new `watchword-yew0NN` crate
anyway, while watchword-core would add a `phrasebookcatalog0N` module beside
this one only for a new phrasebook-catalog.

### 1.3 Features

Only `std` is on by default. All three crates are `no_std` with the usual
`std` and `alloc` features, so a crate that takes watchword with
`default-features = false` names `std` or `alloc`; adding them later would
have broken every such crate. `std` implies `alloc`, and each forwards to the
dependencies that have the same feature. The server layers run on tokio and
axum and imply `std`; there is no `no_std` story for them. jiff is taken
without its default features, so the time zone databases it does not need for
`Timestamp` stay out of every frontend.

| Feature | Enables | Pulls in |
|---|---|---|
| *(none)* | `types` (watchword-core): `UserId`, `Role`, `Access`, `Method`, `Conflict`, `AuthConfig`, `MIN_PASSWORD_LEN` | serde, jiff (no time zones), all without default features |
| `alloc` | the rest of `types`: the wire types, `AuthError`, `validate_password`, `normalize_email` | because, and their `alloc` |
| `std` *(default)* | `alloc`, and std for the dependencies (and watchword-yew023) | their `std` |
| `musli02` | `Encode`/`Decode` on the types, so an app can embed them in its own WebSocket messages | musli-core 0.2 |
| `server` | `std` + `core` (hashing, ids, cookies, the `Auth` service, throttle, events, bootstrap, `SessionGuard`) and `store` (`Store`, `MemoryStore`) | base64, bcrypt, because, cookie, hmac, http, rand, sha2, tokio (rt, sync, time, and macros for `SessionGuard`'s `select!`), tracing (`std`, so events reach a scoped subscriber) |
| `cloudflare` | `server` + the Cloudflare Access provider | aws-lc-rs, reqwest, serde_json |
| `google` | `server` + the Google OAuth provider (`GoogleConfig`) | reqwest, serde_json, url, lru |
| `axum08` | `server` + extractors and `routes()` for axum 0.8 | axum 0.8 (`tokio`, for `ConnectInfo`; the app picks `http1`/`http2`, `google` adds `query` for its callback, and `test-util` adds `http1` for `FakeGoogle`'s `axum::serve`) |
| `sqll015` | watchword-core's `sqll015`: the sqll column traits on `UserId` (an integer with the same bits), `Role`, `Access` and `Method` (their names), for an app's own `Store` over SQLite (2.3); no storage of its own | sqll 0.15 through watchword-core (`threadsafe`; the app picks `bundled`) |
| `phrasebookcatalog01` | `watchword::phrasebookcatalog01` (watchword-core's): `L10N`, the components' messages as a phrasebook-catalog catalog, without yew or `std`, for native tools such as an l10n checker | phrasebook-catalog 0.1 (no features) |
| `yew023` | `std` + `phrasebookcatalog01` + watchword-yew023: components, context, hook, HTTP client, and `L10N` re-exported | yew 0.23, gloo-net, web-sys, wasm-bindgen-futures, phrasebook 0.2 (`yew023`) |
| `test-util` | `server` + for apps' tests: `Auth::test_user` and `Auth::test_session` (2.2), the store conformance suite as `store_suite!` (2.3); with `google` also `AuthBuilder::google_endpoints`, and with `google` and `axum08` `google::fake::FakeGoogle` (2.4) | nothing more |
| `musliweb07` *(2.7)* | `alloc` + `musli02` + `watchword::musliweb07`: the auth endpoints and broadcast as musli-web 0.7 API types; with `axum08` also `musliweb07::Connection`, the server handler; with `yew023` `AuthContext::set_socket`, through which the components follow the broadcasts and send their requests over the socket | musli-web 0.7 (`api`; `ws` with `axum08`; `web03` with `yew023`) |

The modules are `watchword::{types, core, store, cloudflare, google, axum08,
musliweb07, phrasebookcatalog01, yew023}`, and the most-used names that need no versioned feature are
re-exported at the root.

## 2. API

### 2.1 Types (always available)

```rust
pub struct UserId(pub u64);              // new/get (const), From u64 both ways, TryFrom i64 both ways (checked)
pub enum Role { Admin, Regular }         // serde lowercase
pub enum Access { Pending, Active, Revoked }
pub enum Method { Password, Google }     // the user's stored credential; see decision 4

/// What the frontend and the admin pages see of a user.
pub struct UserInfo {
    pub id: UserId,
    pub login: Option<String>,
    pub email: Option<String>,
    pub role: Role,
    pub access: Access,
    pub method: Method,
    pub has_password: bool,
    pub created_at: Timestamp,
    /// The admin acting as this user, on the answers about the request's own
    /// user (`me`, impersonate, account routes); see decision 12.
    pub impersonated_by: Option<Impersonator>,   // omitted from JSON when None
}
impl UserInfo { pub fn name(&self) -> &str; pub fn is_admin(&self) -> bool; }

/// The admin behind an impersonated session.
pub struct Impersonator { pub id: UserId, pub name: String }

/// The answer to impersonating: an impersonated session for one page
/// (decision 33), and its user, with `impersonated_by`.
pub struct PageSession { pub credential: String, pub user: UserInfo }
pub const PAGE_SESSION_HEADER: &str = "watchword-session";   // the request header that carries `credential`

/// A user in the admin list.
pub struct UserEntry { pub user: UserInfo, pub link_expires_at: Option<Timestamp> }

/// A newly created user and their registration link, shown once.
pub struct CreatedUser { pub entry: UserEntry, pub link: Link }

/// What the sign-in page offers, from `GET /api/auth/config`.
pub struct AuthConfig {
    pub password: bool,
    pub google: bool,
    pub cloudflare: bool,     // this request carries Access credentials that map to a user
    pub logins: bool,         // the app uses login names, or only emails
}

pub struct LoginRequest { pub login: String, pub password: String }
pub struct RegisterInfo { pub login: Option<String>, pub email: Option<String>, pub google: bool }
pub struct RegisterRequest { pub password: String }
pub struct Link { pub token: String, pub expires_at: Timestamp }   // shown once
Link::path() -> String                     // `/register/{token}`, the frontend's route
Link::url(public_url: Option<&str>) -> String  // a full URL under the app's public URL, else the path
pub struct NewUser { pub login: Option<String>, pub email: Option<String>, pub role: Role }
pub struct UserChange { pub login: Option<Option<String>>, pub email: Option<Option<String>>, pub role: Option<Role> }
pub struct PasswordChange { pub old_password: Option<String>, pub new_password: String }
pub struct CloudflareConfig { pub enabled: bool, pub team_domain: String, pub audience: String,
                              pub trust_email_header: bool, pub verify_jwt: bool }
                              // Default: disabled, header untrusted, verify_jwt on
pub enum AuthError { Unauthorized, Forbidden, NotFound, Gone, TooManyRequests,
                     Conflict(Conflict), Invalid(Invalid) }   // JSON body of 4xx responses
pub enum Conflict { Login, Email }
#[non_exhaustive]
pub enum Invalid { PasswordTooShort { min: usize }, PasswordIncorrect, EmailRequired,
                   LoginOrEmailRequired, LoginEmpty, LoginsDisabled, EmailManagedByGoogle,
                   GoogleAccountTaken, RoleNotChangeable, MalformedRequest,
                   Unknown }   // a newer server's reason; new reasons go after it
```

An error is sent as `{"error":"<code>"}`, with a `detail` for the two that
carry one: `{"error":"conflict","detail":"email"}` and, for an invalid
request, its reason as a stable code with its parameters, such as
`{"error":"invalid","detail":{"reason":"password_too_short","min":8}}`. No
English goes on the wire: `Display` on `AuthError` and `Invalid` gives an
English message, and a frontend may phrase the code in its own language
instead. `Invalid` is `#[non_exhaustive]`, so a reason can be added without a
breaking release. `validate_password` returns the `Invalid` reason, so the
frontend checks a password the same way the server does.

A frontend older than its server (a page loaded before a deploy) meets reasons
it does not know. Those decode as `Invalid::Unknown`, dropping their
parameters, and the components say "The request is invalid." (decision 22):
over JSON through `#[serde(other)]`, and over musli through
`#[musli(default)]` in the formats that can skip a value, `wire` (musli-web's
default) and `descriptive`. `storage` and `packed` cannot skip an unknown
value, so with those both ends need the same version anyway. A server never
sends `Unknown`. musli numbers variants by position, so a new reason goes at
the end, after `Unknown`.

### 2.2 Server core (`server`)

The primitives:

- `hash_password`, `verify_password` and `dummy_hash` hash and check passwords
  (bcrypt at the default cost).
- `new_session_id` and `new_token` make ids (16 random bytes, base64url).
- `generate_session_key`, `session_cookie` and `verify_session_cookie` make the
  key and build and check the cookie, whose value is
  `{id}.{b64url(HMAC-SHA256(key, id))}`; `page_credential` and
  `verify_page_credential` do the same for a `PageSession`'s credential,
  `{id}.{b64url(HMAC-SHA256(key, "page." id))}`, so neither is accepted as
  the other.
- `SESSION_LIFETIME` (30 days, fixed), `IMPERSONATION_LIFETIME` (8 hours, for
  impersonated sessions) and `TOKEN_LIFETIME` (7 days) set the lifetimes;
  `session_expiry`, `token_expiry` and `is_expired` apply them.

On top of them is the service, `Auth`, which is `Clone` and is a single `Arc`
inside:

```rust
let auth = Auth::builder_from_store(store).await? // key from the store's `session_key` setting
    .cookie(CookieConfig::new("app_session"))   // default name `session`, `Secure::Auto`
    .logins(true)                               // accept login names, not only emails
    .trusted_proxies(&trusted_proxies)
    .cloudflare(cloudflare_config)              // feature `cloudflare`; Option, used while the store has none
    .google(google_config)                      // feature `google`; Option; fixed, wins over the store
    .google_public_url(public_url)              // feature `google`; lets an admin set the client at runtime
    .impersonation(true)
    .prune_every(Some(Duration::from_secs(3600)))  // run `prune` now and hourly; default None
    .audit(|event: &AuditEvent| { /* send to the app's audit log */ })  // repeatable
    .authorize(|actor, op: UserOperation, target| async move { /* app's rule */ })  // non-admins managing users
    .build();

auth.cloudflare().await?;                      // -> Option<CloudflareConfig>, as stored or else as built
auth.set_cloudflare(&admin, &session, config).await?;  // -> CloudflareConfig as stored; admin; stores and applies
auth.google().await?;                          // -> Option<GoogleSettings>, no secret; None when not configurable
auth.set_google(&admin, &session, update).await?;  // -> GoogleSettings; admin; Forbidden when fixed
auth.offers_google().await?;                   // -> bool, AuthConfig::google; async, may read the store
auth.bootstrap_admin(&BootstrapAdmin::new(name).public_url(public_url)).await?;  // -> Bootstrap
auth.recovery_link(name).await?;                // -> Link, for the app's own CLI; no actor
auth.import_user(&new_user).await?;             // -> User, pending, no link; for imports; no actor
auth.find_user(name).await?;                    // -> Option<User>, by login, then email
auth.events() -> broadcast::Receiver<AuthEvent>;
auth.prune().await?;                            // delete expired sessions and long-expired links
```

`builder_from_store(store)` is `Auth::builder` with the key
`load_or_create_key(&store)` returns, for apps that keep the key in their
store; `Auth::builder` takes a key from elsewhere. `load_or_create_key` reads
the key as standard base64 or unpadded base64url, so keys stored by an app's
earlier implementation keep their sessions valid; a new key is stored as
standard base64. `BootstrapAdmin::new` takes an email if the name contains
`@`, otherwise a login, as for a `--bootstrap-admin` option;
`BootstrapAdmin::email` and `::login` say which explicitly.

```rust
/// What `bootstrap_admin` did (decision 6).
pub enum Bootstrap {
    Created(Link),                       // no users: the admin, pending, and their registration link
    Reissued(Link),                      // still pending, no active admin, link expired: a new one
    Pending { expires_at: Timestamp },   // still pending, and the earlier link is live
    Skipped,                             // anything else: nothing changed
}
Bootstrap::link() -> Option<&Link>       // the link issued this time
```

`bootstrap_admin` logs the outcome at `info`, the link as `Link::url` under
`BootstrapAdmin::public_url`. An app whose log the operator may not see prints
the link itself from `Bootstrap::link`, as the example app does; the token is
never shown again, so `Pending` carries only the expiry.

`recovery_link(name)` issues a link to the user named by `name` (a login, or
else an email; `AuthError::NotFound` otherwise), as `issue_link` does but with
no actor: a reset link for an active user, a registration link otherwise. It
is for an app's own command line, such as `track issue-link <login>`, to let in
a user no admin can act for (a locked-out last admin, say), and must never be
reachable from a request.

`import_user(&new)` creates a pending user without issuing a link, for an
app's own import or backup-restore tool: it validates and normalizes `new`
as `create_user` does (login trimmed, email normalized, the identity rules of
section 3, `Conflict` when either is taken) and sends `UserCreated`, but has
no actor, so like `recovery_link` it must never be reachable from a request.
The user gets a link later, from `issue_link` or `recovery_link`.
`find_user(name)` finds a user as password sign-in does: by trimmed login
first when logins are used, then by normalized email; `None` for a blank
name. It checks no actor.

An offline tool (an import, a restore, a recovery command) uses `Auth`
rather than the `Store` directly, so it applies the same rules and keeps the
same key: it opens the app's store, builds with `builder_from_store`, calls
these operations, and exits. Events it sends reach nobody, since no server
shares its `Auth`; a running server reads the new users from the store.

The operations behind the routes are public methods too, so an app can call
them from its own handlers or tests: `sign_in_password`, `sign_in_cloudflare`,
`sign_out`, `register_info`, `register`, `change_password`, `users`,
`create_user`, `issue_link`, `revoke_link`, `sign_out_everywhere`,
`revoke_access`, `set_role`, `update_user`, `delete_user`, `impersonate` and
`stop_impersonating`. Those that change something on a signed-in user's
behalf take the actor and the session they signed in with
(`create_user(&admin, &session, &new)`, `set_role(&admin, &session, id,
role)`, and so on; `change_password` and `impersonate` already did), so their
audit events name an admin impersonating the actor; `users` only reads, and
takes the actor alone. Each one enforces the rules of section 3: who may act on
whom, never on oneself, token usability, and ending sessions. An admin
operation needs an *active* admin as its actor: a pending admin, who has not
registered, and a revoked one are refused with `Forbidden`.

`AuthBuilder::authorize(hook)` lets the app allow a non-admin to manage
another user (decision 34). The hook is
`Fn(User, UserOperation, User) -> impl Future<Output = bool>`, given the
actor, the operation and the target as stored; it is async because an app's
rule usually reads its own database. `UserOperation` (`#[non_exhaustive]`)
is `Update(UserChange)`, `IssueLink`, `RevokeLink`, `SignOutEverywhere` and
`RevokeAccess`, the operations of `update_user`, `issue_link`,
`revoke_link`, `sign_out_everywhere` and `revoke_access`. An active admin
never asks it. Nor do a pending or revoked actor, the actor's own account,
a missing target, or a change of role; all are refused with `Forbidden`, as
without a hook, so a non-admin learns nothing of users the hook was not
asked about. `set_role`, `create_user`, `delete_user`, `users`,
`impersonate` and the provider settings stay admin-only. The check is in
the methods, so the HTTP routes (behind `SignedIn` rather than `Admin` for
these five) and the socket get it through `dispatch`. `UpdateUser` on the
own account stays refused to a non-admin, as before; that is
`UpdateAccount`'s.

Around them,
`session(id)` loads a live session and its user, `session_info(&user,
&session)` gives the `UserInfo` of the request's own user, marked when
impersonated, `cloudflare_available(&headers)` answers `AuthConfig::cloudflare`,
and `session_id`, `set_cookie`, `clear_cookie` and `client_address` read and
write the cookie and the client's address for a framework integration.

`request_session(&headers)` is the live session a request signs in with,
and its user, which every adapter uses (the extractors, `require_session`,
`Caller::headers`):

- With a `watchword-session` header, the page credential's session, which
  must be impersonated and live (as `session` says), and the request's
  cookie must carry a live session of its admin, so the credential works
  only beside that admin's cookie. Anything else is `None`; it never falls
  back to the cookie, so a page whose impersonation ended is signed out,
  never turned into the admin.
- Otherwise the cookie's session (`session_id(&headers)`, the cookie
  alone), which must not be impersonated.

So a page credential is not a bearer token, and each carrier holds one
kind of session: `impersonate` mints page credentials only for impersonated
sessions, and nothing puts one in a cookie.
`cookie_header(session_id)` is the request's `Cookie` header for a session
(`set_cookie`'s `name=value` pair without its attributes), for a test or a
client making requests as that session, so none splits a `Set-Cookie` by hand.

For an app's tests, the `test-util` feature adds two helpers that skip the
sign-in routes. `test_user(&new, password)` creates an active user with that
password, as `import_user` followed by setting the password does (the same
checks, events and audit events, with no actor), hashed at bcrypt's lowest
cost so that signing in with it is quick and short test passwords are
accepted. `test_session(&user)` creates and stores an ordinary session for the
user, to pass as the actor's session or to send with `cookie_header`; it is
created whatever the user's access, and `session` and the extractors judge it
like any other. Neither may be reachable from a request.

Operations fail with `core::Error`: either an `AuthError` to answer the request
with (`Error::auth_error`), or an internal failure (store, hashing, a blocking
task). An internal failure's message carries its cause (`storage failed:
database is locked`), so a log line with `{error}` says what failed, and its
`source` continues below that cause, so a chain printer does not repeat it. The
message is for logs only: the HTTP integration answers `internal error`, and
the socket's `RequestError` does too. An app that has carried the error into
its own type through `?` (an `anyhow::Error`, say) classifies it with
`Error::find_auth_error(&*error)`, which looks through the source chain for an
`AuthError`, bare or as `Error::Auth`; downcasting to `AuthError` alone misses
the wrapped one and turns a refusal into an internal failure.

```rust
/// Sent whenever auth state changes, for open sockets and live admin views.
pub enum AuthEvent {
    SessionEnded(String),                                         // signed out
    UserSessionsEnded { user: UserId, keep: Option<String> },     // sign out everywhere, revoke, delete, credential change
    UserChanged(UserInfo),                                        // role, email, login, access, credential
    UserCreated(UserInfo),
    UserDeleted(UserId),
}
```

`AuthEvent`s say what state changed, for sockets that follow it. For an
app's audit log, `AuthBuilder::audit` hooks receive an `AuditEvent` per
operation instead, saying who acted on whom (decision 25):

```rust
pub enum Actor {                          // #[non_exhaustive]
    User { user: UserId, impersonator: Option<UserId> },   // Actor::of(&user, &session)
    System,                               // bootstrap, recovery_link, import_user, Cloudflare activation
}
Actor::responsible() -> Option<UserId>    // the impersonator if any, else the user

pub enum AuditEvent {                     // #[non_exhaustive]; sent after the change is stored
    UserCreated { actor, user: UserInfo },                  // create_user, bootstrap_admin, import_user
    UserUpdated { actor, before: UserInfo, after: UserInfo }, // update_user, set_role; not when unchanged
    AccessRevoked { actor, before: UserInfo, after: UserInfo },
    Activated { actor, user: UserInfo },                    // Cloudflare Access activated a pending user
    UserDeleted { actor, user: UserInfo },                  // as they were
    SignedOutEverywhere { actor, user: UserId },
    LinkIssued { actor, user: UserId, expires_at: Timestamp }, // also by create_user, bootstrap, recovery
    LinkRevoked { actor, user: UserId },
    LinkRedeemed { actor, user: UserInfo },                 // registered or reset with a link
    CredentialChanged { actor, user: UserInfo },            // change_password, switch to Google
    ImpersonationStarted { admin: UserId, user: UserId },
    ImpersonationStopped { admin: UserId, user: UserId },
    CloudflareChanged { actor, before: Option<CloudflareConfig>, after: CloudflareConfig }, // feature `cloudflare`; set_cloudflare, not when unchanged
    GoogleChanged { actor, before: GoogleSettings, after: GoogleSettings, secret_changed: bool }, // feature `google`; set_google, not when unchanged; never the secret
}
AuditEvent::actor() -> Actor              // the admin, for impersonation
AuditEvent::user() -> Option<UserId>      // the user acted on; None for CloudflareChanged and GoogleChanged
```

Sign-ins, sign-outs and reads send none.

An impersonated session also ends with its admin's standing (decision 12): a
`UserChanged` of the admin that leaves them not an active admin, or their
`UserDeleted`, ends the sessions they impersonate in, with no event of its own.

The sign-in throttle limits failed password sign-ins per client address (30
per 15 minutes; IPv6 grouped by /64) and per login (10 per 15 minutes). The
client address comes from `CF-Connecting-IP` or `X-Forwarded-For` only when the
peer is a trusted proxy.

#### One dispatch for every transport

Every operation a client can request is a variant of one enum,
`watchword_core::AuthRequest` (feature `alloc`), answered by an
`AuthResponse` (one variant per type of answer, `Done` for none), and run by
one method:

```rust
let caller = Caller::new()                 // signed out, no headers, no address
    .signed_in(&user, &session)            // already read for this request (the HTTP extractors)
    .session(&session_id)                  // or: read through `Auth::session` when needed (a socket)
    .headers(&headers)                     // the session (`Auth::request_session`), when neither is given; Cloudflare Access credentials
    .address(auth.client_address(peer, &headers));   // what `Login` is throttled by; it needs one
let Dispatched { response, cookie, .. } = auth.dispatch(&caller, AuthRequest::Me).await?;
// cookie: Option<SessionCookie>, `Set(Session)` or `Clear`, for the requests that change it
```

`dispatch` makes the checks (signed in, admin now) and calls the operation,
so each operation is written once. The HTTP routes and the musli-web
`Connection` are adapters around it: a route extracts as before
(`SignedIn`/`Admin` first, then the path and the body, so the order of
refusals is unchanged), builds the `AuthRequest`, and answers with the
response (`AuthResponse: IntoResponse` in watchword-core's `axum08`) and the
cookie `dispatch` asked for; `Connection::handle` decodes the endpoint's
body into the `AuthRequest`, dispatches it with the upgrade's session id,
and writes the response, which encodes as the value it carries (watchword-core's
`musliweb07`), the endpoint's own response type. Neither the HTTP paths and
bodies nor the musli-web endpoints and their types changed: the enum is not a
wire format and has no serde or musli derives of its own.

`AuthRequest::cookie()` says which requests set (`Login`, `CloudflareSignIn`,
`Register`) or clear (`Logout`) the session cookie; `Impersonate` and
`StopImpersonating` touch no cookie (decision 33). It is one exhaustive `match` in the type, not
a list in each adapter: `dispatch` answers exactly those with a
`SessionCookie` (asserted in debug builds and tested), the HTTP adapter
applies it, and watchword's musli-web list has no endpoint for any of them,
which a test checks along with HTTP/socket parity: every endpoint of the
list decodes into an `AuthRequest` with no cookie change, and the HTTP route
for that request exists. A frontend transport uses the same method to send
those requests over HTTP. The Google routes stay outside the enum: they are
browser navigations and redirects, not requests a client sends. Decision 29.

A request carrying a page credential never touches the cookie, which is
the admin's: `dispatch` refuses `Login`, `CloudflareSignIn` and `Register`
with `Forbidden` when the `watchword-session` header is present, valid or
not, and answers `Logout` by ending only the page's session, as
`StopImpersonating` does (its audit event included), with no
`SessionCookie`. Other operations that end sessions keep the cookie out of
it as well: a password change in the page keeps the page's session and
ends the user's others, and ending the user's sessions (revoke, sign out
everywhere, a credential change) ends the page's with them; none of it
touches the admin's own session, unless the admin acts on themselves while
impersonating another admin.

### 2.3 Storage (`server`)

There is one trait, because several operations must be atomic across users,
sessions and tokens. Its methods return `impl Future + Send`, and `Auth` erases
the store internally, so neither `Auth` nor the extractors carry a type
parameter. Every method takes the time from the caller, which keeps tests
deterministic. Emails reach the store already normalized and are compared
exactly. A store only keeps records and makes the documented multi-record
changes atomic; `Auth` enforces every rule.

```rust
pub trait Store: Send + Sync + 'static {
    // Users
    fn user(&self, id: UserId) -> impl Future<Output = Result<Option<User>>> + Send;
    fn user_by_email(&self, email: &str) -> ...;          // normalized
    fn user_by_login(&self, login: &str) -> ...;
    fn user_by_google_sub(&self, sub: &str) -> ...;
    fn users(&self, now: Timestamp) -> ...Vec<(User, Option<Timestamp>)>;  // with live link expiry
    fn user_count(&self) -> ...u64;
    fn create_user(&self, new: &NewUser, now: Timestamp) -> ...Result<User, Conflict>;  // pending, no credential
    fn update_user(&self, id: UserId, change: &UserChange) -> ...Result<Option<User>, Conflict>;
    /// Deletes the user with their sessions and tokens, and the sessions in
    /// which they impersonate someone.
    fn delete_user(&self, id: UserId) -> ...bool;
    /// Sets the credential (and the method to match), marks the user active,
    /// and deletes the user's sessions except `keep`. Refuses (false) a
    /// revoked user, so a concurrent revoke is not undone.
    fn set_credential(&self, id: UserId, cred: &Credential, keep: Option<&str>) -> ...bool;
    /// Binds a Google subject only if the user has none or the same one.
    fn bind_google_sub(&self, id: UserId, sub: &str) -> ...bool;
    fn set_access(&self, id: UserId, access: Access) -> ...bool;
    /// Pending -> active only, atomically; false when the user is not pending
    /// (such as one revoked since it was read). Every activation outside a
    /// link goes through this, never a read followed by `set_access`.
    fn activate(&self, id: UserId) -> ...bool;
    /// access=revoked, password cleared, unused tokens used up, sessions deleted.
    fn revoke(&self, id: UserId, now: Timestamp) -> ...bool;

    // Sessions
    fn create_session(&self, s: &Session) -> ...;            // may prune expired ones
    fn session(&self, id: &str) -> ...Option<Session>;       // expired or not
    fn delete_session(&self, id: &str) -> ...;
    fn delete_sessions(&self, user: UserId, keep: Option<&str>) -> ...;
    fn delete_expired_sessions(&self, now: Timestamp) -> ...;

    // Tokens
    /// Inserts the token and uses up the user's other unused ones.
    fn create_token(&self, t: &Token, now: Timestamp) -> ...;
    fn token(&self, id: &str) -> ...Option<Token>;           // used or not
    fn delete_expired_tokens(&self, before: Timestamp) -> ...;  // used or not
    fn use_up_tokens(&self, user: UserId, now: Timestamp) -> ...;
    /// In one transaction: marks the token used if it is still unused (else
    /// returns false), sets the credential as `set_credential` does, deletes
    /// all of the user's sessions and creates `session`.
    fn redeem_token(&self, token: &str, cred: &Credential, session: &Session, now: Timestamp) -> ...bool;

    // Settings
    fn config_get(&self, key: &str) -> ...Option<String>;    // session_key; cloudflare (JSON)
    fn config_set(&self, key: &str, value: &str) -> ...;
}

pub struct User { pub id: UserId, pub login: Option<String>, pub email: Option<String>, pub role: Role,
                  pub access: Access, pub method: Method, pub password_hash: Option<String>,
                  pub google_sub: Option<String>, pub created_at: Timestamp }
pub struct Session { pub id: String, pub user: UserId, pub impersonator: Option<UserId> /* the admin acting as `user` */,
                     pub created_at: Timestamp, pub expires_at: Timestamp }
pub struct Token { pub id: String, pub user: UserId, pub kind: TokenKind, pub expires_at: Timestamp, pub used_at: Option<Timestamp> }
pub enum TokenKind { Registration, Reset }
pub enum Credential { Password(String /* hash */), Google { sub: String, email: String } }
```

Store failures are a `StoreError`, whose source is any boxed error.

Every write method is atomic: its checks and writes happen in one transaction
(or under one lock), so a concurrent call cannot land in between. The trait's
docs say, method by method, which checks belong inside (a conflicting login or
email, a revoked user, an unused link, a subject bound elsewhere).

Each app implements `Store` itself, over its own tables, with its own
migrations, and maps its rows into `User`, `Session` and `Token` (decision
14). The library ships no tables, schema or migrations; it ships
`MemoryStore`, used by its own tests and the example app and the reference for
what each method does, and `examples/sqll-store`, a complete store over SQLite
with sqll 0.15 for an app to start from: a `Pool` whose statement collections
are the app's own (so the app's statements share its one write connection),
migrated in the pool's write setup by `sqll::Migrations` with a complete base
schema (`fresh_schema`: a new database is built by the base alone and records
the dated migrations unrun, an existing one runs those it lacks, and a test
checks that both end with the same schema), every write in the
write guard's transaction, and an `accounts` table with an app column
(`display_name`, no default) that the store fills itself. The `sqll015`
feature gives such a store watchword-core's sqll column traits on `UserId`,
`Role`, `Access` and `Method`.

The crate's store conformance suite, the tests of `Auth`'s rules that depend
on what a store keeps, runs against `MemoryStore` and the example store. With
`test-util` it is public as `watchword::store_suite!(expr)`, which defines one
`#[test]` per test, each over a fresh store from `expr` (evaluated in the
test's async context, so it may `.await`) on a current-thread tokio runtime of
its own. An app runs it over its own `Store` instead of re-testing watchword's
sign-in and user-management behaviour; the functions it calls are hidden, and
new tests arrive in minor releases. The example is a cargo example with
`test = true`, so `cargo test --all-targets` runs the suite over it.

### 2.4 Sign-in methods

- **Password** (`server`). The user is found by login, then by normalized
  email; with `logins(false)`, by email only. An unknown user and a user without
  a password are verified against the dummy hash, in `spawn_blocking`, so every
  failure takes as long as checking a password. The throttle applies. Only
  active users get a session.
- **Cloudflare Access** (`cloudflare`). `cloudflare::Access` checks the Access
  JWT against the team's keys (with key caching and a rate-limited refetch), or
  trusts the email header when configured to. `Auth` keeps the settings
  itself, as JSON under the store's `cloudflare` setting: they are read once,
  when first needed (`Auth::cloudflare` reads them at startup if the app wants
  them logged then), and the builder's `cloudflare` settings apply while the
  store has none. A stored value missing a field takes `CloudflareConfig`'s
  default for it (`#[serde(default)]`), so it verifies the JWT; one that does
  not parse is logged as an error and the builder's apply, so a damaged value
  cannot break the sign-in page. An admin changes them at runtime
  (`set_cloudflare`, or the routes and socket endpoints below), which stores
  them with the team domain and audience trimmed and applies them at once. It
  logs changed settings with a warning when
  they are unsafe, and logs credentials that sign no one in at most once a
  minute. `presents_access` tells whether a request carries Access credentials
  at all. The verified email finds the user, and users are never created.
  Signing in mints an ordinary session through an explicit `POST`, so Access is
  consulted only when signing in. A *pending* user who signs in through Access
  becomes active, because Access has vouched for the email. A revoked user is
  refused.
- **Google OAuth** (`google`).
  - The authorization-code flow, with an in-memory pending-state LRU (10
    minutes, 10 000 entries).
  - The `tokeninfo` check, which requires `email_verified`.
  - Sign-in by `google_sub`, with a one-time email match for Google users who
    have no subject yet.
  - Registration through a link, and "switch to Google" from the account page.
  - One Google account binds only one user.

  The provider takes a `GoogleConfig { client_id, client_secret, redirect_url }`,
  built with `GoogleConfig::new(client_id, client_secret, public_url: &Url) ->
  Result<GoogleConfig, GoogleConfigError>`: it refuses an empty id or secret
  and a public URL that is not `http`/`https` or has a path, query or fragment,
  and derives `redirect_url` as `REDIRECT_PATH` under the public URL, so the
  path cannot be set wrong. The fields stay public for a callback reached some
  other way (a proxy stripping a prefix), where the provider only warns when
  the path is not `REDIRECT_PATH`.
  The client is either fixed or set at runtime (decision 32). One given to
  `AuthBuilder::google(Some(config))` is fixed: it wins over anything
  stored, `Auth::google()` reports it with `fixed: true` so a settings page
  shows it read-only, and `set_google` refuses with `Forbidden`.
  `AuthBuilder::google_public_url(url)` instead lets an admin set the client
  id and secret with `Auth::set_google(actor, session, GoogleSettingsUpdate
  { enabled, client_id, client_secret })`, kept as JSON under the store's
  `google` setting and read once, when first needed; the redirect URL still
  comes from the app's public URL. `AuthBuilder::google_at_runtime()` lets
  the admin set that too (`GoogleSettingsUpdate::public_url`, stored beside
  the client), so an app sets Google up wholly from its settings page; a
  URL given to `google_public_url` is fixed and wins, and `GoogleSettings`
  reports the one in effect as `public_url` with `public_url_fixed`.
  Enabled without a usable public URL, Google stays off with a warning. A missing or empty `client_secret` keeps
  the stored one, and nothing clears it: disabling Google stops its use.
  `GoogleSettings { enabled, client_id, has_secret, fixed }` is what is read
  back, never the secret, and `AuditEvent::GoogleChanged` carries it before
  and after, with `secret_changed` for a rotation. Settings that are enabled
  but lack an id or secret are stored and leave Google off with a warning; a
  stored value that does not parse is logged as an error and leaves it off.
  A changed client replaces the provider, and the flows pending on the old
  one with it: a sign-in in progress fails like an expired one and starts
  again (a code issued to one client cannot be exchanged by another anyway).
  Saving the same settings keeps them. Because the settings may live in the
  store, `Auth::offers_google()` is `async` and returns a `Result`.

  It is reached only through the routes (2.5); the callback redirects to the
  sign-in's `next` (below), or `/`, on success, or to `/?error=auth-failed`
  or `/?error=user-not-found` on failure, with `&next=` after it when the
  sign-in had one, so trying again still returns there.

  `GET /api/auth/google?next=…` takes the page to come back to. It is kept
  only when `watchword_core::is_same_origin_path` holds for it once decoded,
  the same rule watchword-yew023 follows a `next` by, and is remembered with
  the flow's state in memory (never in the redirect to Google). The callback
  takes the state before looking at Google's answer, so a denied or failed
  sign-in still knows its `next`. It is sent as a `Location` with only the
  bytes a URL cannot hold as they are (spaces, non-ASCII) percent-encoded,
  and never normalized, since resolving `/.//host` would give `//host`.

  Google's endpoints are `google::Endpoints` (`auth`, `token`, `tokeninfo`),
  whose `Default` is Google's own; production always uses it. They are strings
  rather than parsed URLs so that the default cannot fail; a bad one fails the
  request made to it. For an app to
  test a Google sign-in, registration through a link, or switching to Google
  without the network, `test-util` with `google` adds
  `AuthBuilder::google_endpoints(Endpoints)`, and with `axum08` also
  `google::fake::FakeGoogle`: a local server on `127.0.0.1:0` serving the
  token and tokeninfo endpoints for one `GoogleConfig`. The test plays the
  browser: `FakeGoogle::approve(auth_url, FakeAccount::new(sub, email))`
  checks the authorization URL the app redirected to and returns the callback
  URL with a fresh code and the flow's state, `deny` returns one with
  `error=access_denied`, `code(account)` mints a bare code, and
  `FakeAccount::unverified` clears `email_verified`. Like Google, the fake
  checks the client id, secret and redirect URL of each exchange, and a code
  and its access token work once. The crate's own Google route tests use it.

### 2.5 axum integration (`axum08`)

```rust
// Extractors; each needs `Auth: FromRef<S>`.
SignedIn { user: User, session: Session }   // 401 without a live session of an active (or impersonated pending) user; an impersonated one only while its admin is an active admin; `Auth::request_session`
Admin(SignedIn)                             // 403 unless the user is an active admin *now*
MaybeSignedIn(Option<SignedIn>)
LiveSession(String)                         // the session id; liveness only, cached for 10 s, for hot asset routes

// Routes, merged into the app's router.
pub fn routes<S>() -> Router<S> where Auth: FromRef<S>, S: Clone + Send + Sync + 'static;

// Gating a whole site, pages included.
pub fn is_public(path: &str) -> bool;       // `/api/auth/…` and `/register/…`
let gate = RequireSession::new(auth.clone(), "/login")
    .public(|path| path.starts_with("/assets/"));   // the app's own public paths
router.layer(axum::middleware::from_fn_with_state(gate, require_session));

// WebSocket: resolves when the socket's session has ended, for the app's select! loop.
// In `core` (feature `server`): it takes the user and session, not an axum type.
let guard = auth.guard(&signed_in.user, &signed_in.session);
tokio::select! {
    _ = guard.ended() => break,              // sign out, revoke, credential change, delete, expiry; the impersonating admin revoked, demoted or deleted
    info = guard.changed() => { /* UserInfo: role/email changed, e.g. reload the app's per-user data */ }
    ...
}
guard.user()         // UserInfo as last seen, no store read
guard.watch_user()   // tokio watch::Receiver<UserInfo> of the same, cloneable, for the app's request handler
```

`SignedIn` and `Admin` read the user from the store on every request, so a role
change or revocation applies to the next one. `LiveSession` believes a session
confirmed live for 10 seconds, for up to 1024 sessions; signing out, revoking or
deleting through `Auth` ends it there at once, so the 10 seconds only delay
noticing a session ended in another process.

Each of these, and `require_session`, loads the session once per request and
leaves the `SignedIn` in the request's extensions, where the others (and an
`Extension<SignedIn>`) find it. They read it with `Auth::request_session`
(2.2): a `watchword-session` header wins over the cookie, and one that
fails is a 401, never the cookie's session. So an app's own routes behind
`SignedIn`/`Admin` serve an impersonated page's requests as the impersonated
user with no change on the server. A WebSocket upgrade cannot carry the
header, so at `/ws` `SignedIn` is the cookie's (the admin, in an
impersonated page) until the socket's negotiation says otherwise (2.7).
`LiveSession` checks a page credential's session and the cookie's on
every request, each through its cache, and compares the cookie's user with
the page session's admin each time, so signing the admin out (which drops
the cookie's entry at once, as any `SessionEnded` does) ends their pages'
requests at once in this process, and within 10 seconds in another.

`require_session` lets through watchword's public paths, the sign-in path and
the app's own (`public`), and any request with a live session. Otherwise a
page load (`GET`/`HEAD` outside `/api/` accepting `text/html`) is redirected
(303) to `{sign_in_path}?next={path and query}`, `next` omitted for `/`, and
anything else gets 401 (a store failure 500). An `error=` in the requested
query moves to the sign-in URL's own query, so the Google callback's
`/?error=…` still reaches the sign-in page; so does the `next` of a `/`
whose query is otherwise only that `error`, the shape of a failed Google
sign-in's redirect, instead of being nested in a `next` of its own. It is a plain `from_fn`
middleware with its state rather than a `Layer` of its own, since naming a
layer type would add `tower-layer` and `tower-service` to the public API.
Decision 24.

The guard (`core::SessionGuard`) subscribes to `AuthEvent`s and sleeps until the
session expires. On broadcast lag, and every 5 minutes, it re-checks the
session in the store, so a session deleted by another process still ends the
socket. A guard on an impersonated session also follows its admin's
`UserChanged` and `UserDeleted`, so revoking, demoting or deleting the admin
ends it at once.

The guard keeps the user as last seen (`SessionGuard::user`, and
`watch_user` for a cloneable `watch::Receiver<UserInfo>`), so a socket can
gate its own requests on the role without a store lookup per request or per
broadcast. It is current as of the last event or re-check, so a change made
in another process may reach it up to 5 minutes late; a check that must not
let a stale role through reads the store instead (`Auth::session`, or
`Connection::require_admin` in 2.7). For an impersonated session it is the
impersonated user, without the `impersonated_by` marker. Decision 23.

The routes are all JSON. Their errors are `AuthError` with the matching status:
401, 403, 404, 409, 410, 429, or 400 with an `Invalid` reason. A malformed
JSON body is `Invalid::MalformedRequest`; why it was rejected is logged at
debug level, not sent. `POST /api/auth/login` throttles by the client's address, so
the app is served with `into_make_service_with_connect_info::<SocketAddr>()`.

| Route | Who | What |
|---|---|---|
| `GET /api/auth/config` | anyone | `AuthConfig` |
| `GET /api/auth/me` | signed in | `UserInfo`, with `impersonated_by` when an admin is acting as the user |
| `POST /api/auth/login` | anyone | `LoginRequest` → `UserInfo` + cookie; throttled |
| `POST /api/auth/cloudflare` | anyone, feature `cloudflare` | → `UserInfo` + cookie; activates a pending user |
| `GET /api/auth/cloudflare` | admin, feature `cloudflare` | `CloudflareConfig` as stored, or its default when there is none |
| `PUT /api/auth/cloudflare` | admin, feature `cloudflare` | `CloudflareConfig` → `CloudflareConfig` as stored; applies it |
| `GET /api/auth/google`, `/google/register/{token}`, `/google/link` | anyone / anyone / signed in | redirect to Google; the first takes `?next=`, a same-origin path to come back to; 404 unless Google is configured |
| `GET /api/auth/google/settings` | admin, feature `google` | `GoogleSettings`, without the secret; 404 when Google can be neither fixed nor set |
| `PUT /api/auth/google/settings` | admin, feature `google` | `GoogleSettingsUpdate` → `GoogleSettings`; applies it; 403 when the client is fixed |
| `GET /api/auth/google/redirect` (`watchword::google::REDIRECT_PATH`; `redirect_url` must use this path, a different one is logged as a warning) | Google | callback; cookie + redirect to the sign-in's `next` or `/`, or `/?error=user-not-found` / `/?error=auth-failed` (`&next=` kept) |
| `POST /api/auth/logout` | anyone | 204, deletes the session, clears the cookie |
| `GET /api/auth/register/{token}` | anyone | `RegisterInfo`; 404 unknown, 410 used or expired |
| `POST /api/auth/register/{token}` | anyone | `RegisterRequest` → `UserInfo` + cookie; ends the user's other sessions |
| `POST /api/auth/account/password` | signed in | `PasswordChange` → `UserInfo`; keeps this session, ends the others; switches a Google user to password |
| `PATCH /api/auth/account` | signed in | `UserChange` (own login/email; not role; not email of a Google user) → `UserInfo` |
| `GET /api/auth/users` | admin | `Vec<UserEntry>` |
| `POST /api/auth/users` | admin | `NewUser` → `CreatedUser` |
| `PATCH /api/auth/users/{id}` | admin, or as `authorize` allows | `UserChange` → `UserInfo` (not own role) |
| `DELETE /api/auth/users/{id}` | admin | 204; not self |
| `POST`/`DELETE /api/auth/users/{id}/link` | admin, or as `authorize` allows | issue (`Link`) / use up the links (204) |
| `POST /api/auth/users/{id}/sign-out` | admin, or as `authorize` allows | 204; sign out everywhere |
| `POST /api/auth/users/{id}/revoke` | admin, or as `authorize` allows | `UserInfo`; revoke access; not self |
| `POST /api/auth/users/{id}/impersonate` | admin, if enabled | `PageSession`: a session as that user that records the admin, for `IMPERSONATION_LIFETIME`, and its page credential; no cookie; not self, not revoked, not from an impersonated session |
| `POST /api/auth/impersonate/stop` | signed in, impersonated | 204, ending the page's impersonated session and nothing else; no cookie; 403 unless the session is impersonated (401 once its admin is no longer an active admin, which ends it; 403 if that happens while the request runs) |

`{id}` is the decimal `UserId`. Registration and reset links point at the
frontend route `/register/{token}`, which `<AuthProvider>` serves.

### 2.6 Yew components (`yew023`)

The components render plain semantic HTML with stable `auth-*` class names and
take a `class` prop. Each app styles them with its own CSS.

Their text goes through phrasebook (decision 21). Every string, including the
messages for errors and `Invalid` reasons (phrased from their codes, not from
`Display`), is a message in `crates/watchword-core/locales/en-US.ftl` under
the `watchword-` prefix, shipped as `pub static L10N: phrasebook::Catalog` (phrasebook-catalog's) in
watchword-core's `phrasebookcatalog01` module (see 1.2) and re-exported here.
Each function component reads `or_catalog(use_context::<Phrases>(), &L10N)`;
the struct components (`AuthProvider`, `AdminUsers`) subscribe to the same
context and keep the handle. So without a provider, or with an app phrasebook
that never added `L10N`, they render watchword's English, and an app
translates them by adding `watchword-*` ids to its own catalog, which it adds
before `L10N` so its messages win. Arguments are placed by the message
(`Delete { $name }?`), and where the components style an argument (the name in
`<strong>`, the host in `<code>`), they wrap whatever the translation puts in
its place. Tests run `phrasebook::check::catalog` on `L10N` and check that the
ids the code names and the ids the catalog defines are the same set.

The components make every request with the provider's `AuthService`
(decision 30), the same public service an app's components use:

- `Transport` is the seam: one method, `send(&self, AuthRequest) ->
  TransportFuture<'_>`, a boxed local future of `Result<AuthResponse,
  Error>`, so it works as `Rc<dyn Transport>` in wasm. The requests whose
  `AuthRequest::cookie()` is set must go over HTTP in a browser; a test
  transport instead keeps the session from `SessionCookie::Set` and drops it
  on `Clear`.
- `HttpTransport` sends each request to its route with `http::send`. The
  `http` module stays public as the low-level layer: one function per
  route (gloo-net with same-origin cookies, so the library does not depend
  on the app's gloo version), the Google URLs, which are navigations rather
  than requests, and `send`. Each adds the `watchword-session` header in an
  impersonated page (below).
- An impersonated page (decision 33) holds its `PageSession` credential in
  `sessionStorage` under `watchword-session`: it survives a reload and dies
  with the tab, and a duplicated tab (or a window the page opens) starts
  with a copy, so it is the same impersonation. In such a page:
  - `<AuthProvider>` wraps `window.fetch` before its children render, so
    every same-origin `fetch`, the app's own and any library's, carries the
    header unless it set one. An app's own requests therefore need no
    change, and none can forget the header and act as the admin through
    the cookie. `XMLHttpRequest` and `sendBeacon` are not covered.
  - It watches the page for `src` and `href` attributes of `<img>`,
    `<audio>`, `<video>`, `<source>` and `<a download>` (a
    `MutationObserver`, which runs before the next paint) and clears any
    same-origin URL under the provider's `private_media` prefixes
    (default `/api/`), with an error in the console naming it. So signed-in
    media the app did not load through `MediaUrl` shows broken, never the
    admin's view, while its static images, wherever trug puts them, load
    as usual. The request itself may already have gone out with the cookie
    (a `GET` whose answer is dropped). CSS `url()`s are not watched.
  - `socket_metadata(&mut ws::Metadata)` is the app's musli-web socket's
    metadata closure, passed as `.metadata(socket_metadata)`: it inserts
    `watchword-session` while the page has a page session, read on each
    connect and reconnect, and nothing otherwise (2.7).
- `MediaUrl` loads what the browser would otherwise fetch by itself, and
  is used unconditionally. Outside an impersonated page it is the URL
  itself, at once, so normal pages keep streaming, range requests and the
  HTTP cache. In one, it fetches the URL with the header and gives an
  object URL of the body. Object URLs are shared per page by URL and
  counted, so an image shown twice is fetched once; the last `MediaUrl` of
  a URL to drop revokes it, and dropping one still loading aborts the
  fetch. A 401 there ends the impersonation as any other does.
  - `MediaUrl::load(url, on_change: Callback<()>)` for a struct component,
    which keeps it in a field: `src() -> Option<AttrValue>` (`None` while
    loading or failed), `is_loading()`, `error() -> Option<&Error>`.
  - `use_media_url(url) -> MediaUrl`, the hook over it, which loads again
    when `url` changes: `<img src={media.src()} />`.
  - `download(url, filename: Option<&str>)` saves a file, from a click
    handler: through an `<a download>` outside an impersonated page, and
    in one by fetching it into an object URL first, named by `filename`,
    else the response's `Content-Disposition`, revoked once saved.
  The cost, in an impersonated page only: audio and video download whole
  before they play, with no streaming or seeking ahead, large files sit in
  memory, and nothing is cached across loads of the page.
- `AuthService` (clone, equal by its transport) holds an `Rc<dyn
  Transport>` and has one `async` method per operation, which builds the
  `AuthRequest` and takes the expected `AuthResponse` variant apart; any
  other answer is `Error::UnexpectedResponse`. The operations are
  watchword's, so a new one is a new method and a new `AuthRequest`
  variant, which a transport forwarding requests carries unchanged.
  `AuthService::new(transport)` builds one; `Default` is over
  `HttpTransport`. `cloudflare_settings`/`set_cloudflare_settings` and
  `google_settings`/`set_google_settings` (also as `http::` functions) are
  the admin settings calls; Google has no settings component.
  `impersonate(id)` asks for a `PageSession` and `stop_impersonating()`
  ends the page's. `impersonate_in_new_page(id, url)` is the one an admin's
  page uses: when called, in the click handler, it opens an empty same-origin
  window (so popup blockers allow it), then asks `impersonate` as the
  admin, writes the credential into that window's `sessionStorage` and
  navigates it to `url`, any URL of the app's, hash routes included. If
  the request fails it closes the window and returns the error; if the
  browser blocked the window it sends nothing and returns
  `Error::PageBlocked`, which `<AdminUsers>` shows in the row.
- `Error` (formerly `http::Error`, still re-exported there) is
  `#[non_exhaustive]`, since app transports construct it.
- `use_auth_service()` reads the `AuthService` context, which
  `<AuthProvider>` provides around everything it renders, the sign-in and
  registration pages included; outside a provider it is a service over
  HTTP, so `<SignIn>` and `<Register>` still work alone. It is a context of
  its own, apart from `AuthContext`, so a component that only shows the
  user does not render again when the service changes, and the provider no
  longer gives a new `AuthContext` when the socket is handed over.
- Without the `service` prop the provider's service is over its own
  default transport: the socket from `set_socket` while open, HTTP
  otherwise (2.7).

- `<AuthProvider>` is the gate.
  - It fetches `/api/auth/config` and `/api/auth/me`.
  - It shows a splash with Retry while loading or when the server is
    unreachable.
  - It shows `<SignIn>` when signed out, and `<Register>` on `/register/{token}`,
    except in an impersonated page, where a registration link shows that
    it must be opened in a page that is not impersonating.
    Otherwise it renders its children with an `AuthContext`.
  - In an impersonated page it signs in with the page session, and sets
    `window.opener` to null so the page and the admin's stay unrelated.
    When that session ends (a 401, or the socket refused with
    `SESSION_ENDED`, 2.7), it drops the page session and shows
    "Impersonation has ended." with Close instead of `<SignIn>`, since
    signing in there would replace the admin's cookie; Close closes the
    page, or loads `/` as the cookie's user when the browser refuses.
  - Props: `title` (the app's name), `private_media` (above),
    `signed_out_notice`, which overrides
    the "session has ended" message `watchword-session-ended`,
    `sign_in_path`, the page `RequireSession` redirects to, and `service`,
    an `AuthService` over the app's own transport, which the provider makes
    its own requests with (config, me, logout, `check_session()`) and gives
    to everything it renders. With an app's service a socket handed over
    is still followed for broadcasts and the session checks, but carries no
    requests. Changing the prop refetches the shared users list.
  - Signing in returns to the URL's `?next=` before the children render,
    so the app's router starts there. Only a same-origin path is followed:
    it must start with a single `/` and hold no `\` or control character
    once decoded (no `//host`, `/\host`, `/<tab>/host` or scheme); any other
    `next` is dropped. On `sign_in_path` a signed-in user goes to `next` or
    `/`, also when already signed in on load. The rule is
    `watchword_core::is_same_origin_path`, which the server's Google sign-in
    shares. "Sign in with Google" leaves the page with `?next=` set to the
    URL's usable `next`, or else to the page itself (none on `/`), and comes
    back there.
- `use_auth() -> AuthContext` gives `user: Rc<UserInfo>`, `config`,
  `is_admin()`, `sign_out()`, `refresh()`, `set_user(UserInfo)` and
  `check_session()`.
  - Outside a provider, `use_auth` and `AuthSubscription::new` log an error and
    give a context where nobody is signed in: a revoked regular user, nothing
    offered, no-op actions and a users list no server is asked for. Returning
    an `Option` would have changed every caller for what is a mistake in the
    app, and panicking would take the whole page down.
  - `check_session()` asks `Me` (`GET /api/auth/me`) whether the session is still
    live. A 401 there shows `<SignIn>` with the signed-out notice (in an
    impersonated page, the ended notice above), so a user whose session
    ended elsewhere finds out instead of facing a dead page.
    With a socket from `set_socket` the provider calls it itself when the
    socket closes (see 2.7); an app without one calls it when it suspects the
    session ended.
- App components follow the context rather than watchword's events
  (decision 27). The provider gives a new `AuthContext` whenever the user,
  their role or the config changes, so:
  - `use_auth()` and `use_is_admin() -> bool` (false outside a provider)
    render a function component again on each change;
  - `AuthSubscription::new(ctx, Msg::Auth)` does the same for a struct
    component: it subscribes to the context with the component's message,
    derefs to the `AuthContext`, and `set(context) -> bool` takes the new
    one in `update`;
  - `use_users() -> Users` and `AuthContext::subscribe_users(callback) ->
    (Users, Listener)` give the users list shared with `<AdminUsers>`
    (below);
  - with `musliweb07`, `AuthContext::on_update(callback) -> Listener` and
    `use_auth_update(f)` pass on each `AuthUpdate` the socket brings, after
    the provider and the shared list applied it.
  `Listener` unsubscribes on drop.
- The users list is one per provider (`Users`, behind an `Rc` in the
  context). It is fetched when the first component subscribes, kept current
  by what `<AdminUsers>` changes and by the socket's user-list updates
  (fetching again when an update cannot say enough, as 2.7 describes), and
  dropped when the last subscriber goes, so the next fetches it fresh. It is
  fetched again, or dropped, when the signed-in user's id, role or
  impersonation changes, and dropped on sign-out. `Users` is a snapshot:
  `entries()`, `get(id)`, `is_loading()`, `error()` (until a fetch
  succeeds; a list already shown is kept) and `reload()`; each change is a
  new one, equal only to itself. A 401 on the fetch checks the session.
- `<SignIn config on_sign_in notice title>` offers the enabled methods: a
  login/email + password form, "Sign in with Cloudflare" when
  `config.cloudflare` is set, and "Sign in with Google" when `config.google`
  is set. It shows `?error=` messages and strips them from the URL.
- `<Register token on_register title>` shows the login and email read-only,
  then the password and confirmation fields, then "Sign up with Google" when it
  is enabled.
- `<AccountPanel>` covers the role, login (when `logins`), email, change or set
  password, switching to Google, and sign out. The app wraps it in a page or a
  modal. In an impersonated page it offers no switching to Google (a
  navigation, which would carry only the admin's cookie and bind the
  admin), and its sign out is Stop impersonating.
- `<UserMenu on_account on_admin on_stop_impersonating>` shows the user's name,
  Account, Users (for admins only) and Sign out. While an admin impersonates
  the user it also shows a banner, "Impersonating {user} as {admin}.", with a
  Stop impersonating button that calls `AuthService::stop_impersonating`
  (`Result<(), Error>`), which ends the page's session and drops the page
  session, calls `on_stop_impersonating` (optional) and closes the page as
  Close does. The admin's session and other pages are untouched. There,
  Sign out does the same as Stop impersonating (as `Logout` does on the
  server), so it never signs the admin out.
- `<AdminUsers>` covers:
  - the user list, filtered and paged by `query: UsersQuery` (`page_size`,
    default `PAGE_SIZE`), with `on_query_change` so an app can keep the query
    in its URL;
  - status icons and the link state;
  - add user, edit login/email, role select, new or revoked link (shown once,
    with Copy), sign out everywhere, revoke access, impersonate (when
    `on_impersonate` is set) and delete. Impersonate calls
    `AuthService::impersonate_in_new_page(id, impersonate_path)` (prop,
    default `/`), shows a refusal in the row as other actions do, and calls
    `on_impersonate` with the user once the page is open; the admin's page
    stays as it is.

  It shows the provider's shared `Users`, and keeps one of its own outside a
  provider. Its other props are `me: Option<Rc<UserInfo>>` (the admin whose
  row offers no self-actions; defaults to the context's user, so it is only
  needed outside a provider), `refresh: u64` (bump it to refetch, the same as
  `Users::reload`, for an app without a socket), and
  `extra: Callback<UserInfo, Html>` for the app's own columns, such as group
  membership.

  Delete and Revoke access are confirmed first. By default the row's actions
  turn into an inline `auth-confirm` group ("Delete {name}?", No, Yes). An
  app that confirms destructive actions with a dialog of its own takes that
  over with two optional props, which leave the default as it is when
  absent:

  - `confirm: Option<Callback<ConfirmRequest>>`. Delete and Revoke access
    then emit a `ConfirmRequest` instead of showing the inline group. It
    carries `action: DangerAction` (`#[non_exhaustive]`: `Delete`,
    `RevokeAccess`), the `user: UserInfo` acted on, and watchword's own
    localized text for the dialog: `title` (the inline prompt's message,
    `watchword-confirm-delete` / `-revoke-access`), `explanation` (what is
    lost, `watchword-confirm-*-explanation`), `confirm_label`
    (`watchword-confirm-*-label`) and `cancel_label` (`watchword-cancel`),
    so an app's translations reach the dialog the same way. The app answers
    it once with `accept()` or `cancel()`. It is `Clone`, the clones share
    the one answer, and dropping the last clone unanswered cancels, so a
    dialog closed without either is harmless.

    Each request has a ticket, and the component acts only on the answer to
    the request it is waiting for, on the user id it was made for, never on
    a row position: an answer to an older request, or after the user left
    the list (deleted elsewhere), does nothing. The pending request ends when
    the admin starts another confirmation or an edit, or the user leaves the
    list. While it is pending the component is busy as it is during a
    request: every action button is disabled, which also keeps the accept
    from finding a request already in flight. The state is a plain type
    (`Confirming`) the tests drive without rendering.
  - `danger_icon: Option<Callback<DangerAction, Html>>`, rendered inside the
    destructive buttons, before their label, in a `<span class="auth-icon"
    aria-hidden="true">` (an icon is decoration; the label stays the
    accessible name): the row's Delete and Revoke access, and the inline
    group's Yes for the action it confirms. The buttons also carry stable
    classes beside `auth-danger`, `auth-delete` and `auth-revoke-access`
    (the Yes keeps `auth-confirm-yes`), so CSS can tell them apart. A slot
    rather than an icon set of watchword's: the app's own icons and markup
    fit without watchword knowing them, and a callback, like `extra`, needs
    no `Html` comparison for the props.
- `<AdminCloudflare app_name on_saved>` is the Cloudflare Access settings page
  for admins. It loads the settings watchword keeps (`GET
  /api/auth/cloudflare`, or `Cloudflare` over the socket), shows
  `<CloudflareSettings>`, and saves each change as it is made (`PUT`, or
  `SetCloudflare`), disabling the form meanwhile and putting the old settings
  back if the save fails. After a save it refreshes the context, since
  `AuthConfig::cloudflare` may have changed, and calls `on_saved` with the
  settings as stored. A 404 says the server is built without Cloudflare
  Access.
- `<CloudflareSettings value on_change app_name disabled>` is its form alone,
  for an app that places the fields in a form of its own: setup instructions,
  the fields, and a warning when the header is trusted without verifying the
  token. `app_name` overrides the message `watchword-cloudflare-the-app` ("the
  app") in the instructions.

### 2.7 musli-web integration (`musliweb07`)

*Status: built are the types (`watchword::musliweb07`), the server's
`Connection` (`new`, `update`, `lagged`, `handle` and its `ws::Handler`
impl, the accessors `signed_in`, `require_admin`, `user_id` and `session_id`, and
`updates`, the socket loop's auth arm as an `Updates`), and the components
following the broadcasts and sending their requests over the socket
(`AuthContext::set_socket`). `examples/app` is wired this way and is the
reference for an app. Decisions 13, 16–20 and 23 record why it is shaped this
way. The move to musli-web 0.6 was built against its unreleased crate, and so
was `accept`, on 0.6's connection metadata (decision 33), and the
frontend's side of it, `socket_metadata` and the refused socket in the page;
musli-web 0.7 then replaced 0.6 (decision 35).*

An app whose frontend already talks to its server over a musli-web WebSocket
can carry watchword's account and user-management operations, and its live
updates, on that same connection. The HTTP routes of 2.5 stay; this is a
second transport for the operations that can use it, not a replacement.

#### What musli-web 0.7 gives and constrains

- `musli_web::define! { ... }` turns each `pub type X;` with an `impl
  Endpoint for X` or `impl Broadcast for X` into a type with a `const ID:
  MessageId` (a `NonZeroU16`). Without `#[musli(id = N)]`, ids are assigned
  from 1 in declaration order, separately in each `define!` call, and
  endpoints and broadcasts share one id space. Two crates' implicit ids
  therefore always clash. Explicit ids must be in 1..=32767; musli-web reserves
  the rest.
- Each call also generates `Request` and `Event` enums implementing
  `api::Id`, with an `Unknown(MessageId)` arm. A list can `include <path> as
  <Name>;` another list, which becomes a `Name(path::Request)` variant (and
  the same in `Event`); a list's own ids clashing with an included list's, or
  two included lists clashing, fail the build.
- The macro expands to `::musli_web::` paths unless given the crate's path
  with an inner `#![musli(crate = <path>)]`.
- On the server, a connection has one `ws::Handler` with one `type Id`;
  `Incoming::read::<T>()` decodes the request body and `Outgoing::write`
  answers it. `ws::Handler::or` combines two handlers whose lists do not
  share an id, routing each request to the one whose list knows it.
  `Server::broadcast` takes any `api::Event`, from any `define!`. A handler
  error is sent as text if it is `Display`; one that implements
  `ws::ResponseError` itself also sends a typed payload, which the client
  decodes with `Error::server_error::<T>()`.
- On the client, `web03::Handle` is not typed by any API: one handle carries
  requests and broadcasts of any number of `define!` lists, as long as the ids
  differ. `Handle::call(body)` is a future of the decoded response; its error
  says whether the request was never sent (`is_not_connected`). It reconnects
  by itself, with backoff.
- 0.6, the breaking release, adds connection metadata: the client's
  service builder takes a closure (`metadata`), called on every connect and
  reconnect, which fills the `api::Metadata` sent with the negotiation
  (names limited to `a-z 0-9 . _ -`, so `watchword-session` is one); the
  server calls `ws::Handler::connect(&mut self, &api::Metadata) ->
  Result<(), ws::Refuse>` once per connection, after the versions are
  checked and before any request reaches `handle`, which accepts, possibly
  replacing the connection's state, or refuses with
  `Refuse::with_code(4000..=4999, reason)` (`Refuse::new(reason)` is code
  4000); `Or` calls both handlers' `connect`; and the client sees a refusal
  as such, its code and reason in `client::Refused` (`Error::as_refused`),
  and does not reconnect. Nothing else of 0.5 changes.

#### Types: `watchword::musliweb07` (feature `musliweb07`)

The definitions live in watchword-core, which is wasm-safe and is what an
app's shared `api` crate already depends on (through `watchword` with
`musli02`). watchword-core depends on musli-web under the versioned key
`musli-web07` (`default-features = false, features = ["api"]`) and gives the
macro that path with `#![musli(crate = musli_web07)]`, so no alias is needed.
The module is re-exported as `watchword::musliweb07`.

```rust
musli_web07::api::define! {
    #![musli(crate = musli_web07)]
    #[musli(id = 32000)] pub type Me;            // MeRequest -> UserInfo, with impersonated_by
    #[musli(id = 32001)] pub type UpdateAccount; // UserChange -> UserInfo; own login/email
    #[musli(id = 32002)] pub type ChangePassword;// PasswordChange -> UserInfo
    #[musli(id = 32003)] pub type Users;         // UsersRequest -> Vec<UserEntry>; admin
    #[musli(id = 32004)] pub type CreateUser;    // NewUser -> CreatedUser; admin
    #[musli(id = 32005)] pub type UpdateUser;    // UserUpdate { id, change } -> UserInfo; admin
    #[musli(id = 32006)] pub type DeleteUser;    // DeleteUserRequest { id } -> (); admin
    #[musli(id = 32007)] pub type IssueLink;     // IssueLinkRequest { id } -> Link; admin
    #[musli(id = 32008)] pub type RevokeLink;    // RevokeLinkRequest { id } -> (); admin
    #[musli(id = 32009)] pub type SignOutUser;   // SignOutUserRequest { id } -> (); admin, sign out everywhere
    #[musli(id = 32010)] pub type RevokeAccess;  // RevokeAccessRequest { id } -> UserInfo; admin
    #[musli(id = 32011)] pub type Cloudflare;    // CloudflareRequest -> CloudflareConfig; admin
    #[musli(id = 32012)] pub type SetCloudflare; // CloudflareConfig -> CloudflareConfig; admin
    #[musli(id = 32013)] pub type Google;        // GoogleRequest -> GoogleSettings; admin
    #[musli(id = 32014)] pub type SetGoogle;     // GoogleSettingsUpdate -> GoogleSettings; admin
    #[musli(id = 32015)] pub type Impersonate;   // ImpersonateRequest { id } -> PageSession; admin
    #[musli(id = 32100)] pub type AuthBroadcast; // event AuthUpdate
}

pub const SESSION_ENDED: u16 = 4001;   // close code of a refused negotiation, reason "session ended"

pub enum AuthUpdate {
    Me(UserInfo),           // the connection's own user changed (role, login, email, credential)
    UserCreated(UserInfo),  // admins only
    UserChanged(UserInfo),  // admins only
    UserDeleted(UserId),    // admins only
    Resync(UserInfo),       // admins only: updates were missed; carries Me, refetch the list
}
```

`Cloudflare` and `SetCloudflare` were added after the first eleven, taking the
next free ids; the ones before kept theirs, and `Google` and `SetGoogle`
followed them the same way. A server without the `cloudflare` feature
answers an admin's request for the Cloudflare ones with
`AuthError::NotFound`, as it has no route for them, and one without
`google` (or that can neither fix nor set a Google client) answers so for
the Google ones.

The request bodies are small structs in the module (`MeRequest`,
`UsersRequest`, `CloudflareRequest`, `UserUpdate { id, change }`, and a `{ id }` struct per
endpoint that only names its target user, such as `DeleteUserRequest`) or the
existing wire types (`UserChange`, `PasswordChange`, `NewUser`,
`CloudflareConfig`). One shared
`UserTarget { id }` cannot serve those five endpoints: `define!` implements
`api::Request` for each request type with its endpoint as `type Endpoint`, so
a type can be the request of only one endpoint. Every response is the
operation's value. A refusal fails the request with musli-web's typed error,
carrying the `AuthError`, so the frontend gets the same structured
`AuthError` it gets over HTTP (`Error::server_error::<AuthError>()`), with
its text as the error's message. An internal failure (store, hashing) fails
the request with just the message `internal error`, the analogue of HTTP 500.
Until 0.3 every response was `Result<T, AuthError>`, from before musli-web
had typed errors; the wire format changed with it, so client and server move
together.

**Ids.** watchword owns the band 32000–32255 and pins every id in it
explicitly. An app keeps its own implicit ids, which start at 1 and never
reach the band, or pins its own ids below it. A released id never changes
meaning; a new endpoint takes the next free id in the band, and a removed one
leaves its id unused. The module exports the band as `FIRST_ID` and
`LAST_ID`, and `is_watchword_id(id)` tests an id against it. Pinning keeps
watchword's ids stable whatever order its definitions are in, and the band
makes a clash a matter of an app defining over 31 999 types; a list cannot
see the lists that include it, so the band is how watchword stays out of an
app's way. It is a convention, not something musli-web enforces: an app that
pins ids of its own can land in it, which `include` reports under `cargo
check` and `Or` only once a binary is built (see below).

The app's `api` crate includes watchword's list in its own `define!`, as
`include watchword_core::musliweb07 as Auth;` (or `watchword::musliweb07`),
taking `watchword-core` (or `watchword`) with `musliweb07`. Its `Request`
then has an `Auth(musliweb07::Request)` variant and its `Event` an
`Auth(musliweb07::Event)` one, and a clash with the app's own ids fails the
build. This is the main way: the client gets watchword's endpoints through
the app's list type, so one socket handle sends both; the app's exhaustive
`match` on its `Request` does not compile until it forwards `Request::Auth`;
and musli-web checks the include in plain `const` items, so `cargo check`
reports a clash.

The alternative, for an app whose API crate should not depend on watchword's
types, keeps the lists apart and combines the handlers with
`ws::Handler::or`. `Or`'s id check is generic, so it is only evaluated when
the code constructing it is compiled into a binary; such an app asserts the
lists disjoint in a `const` item with musli-web's `IdSet`, so `cargo check`
catches a clash:

```rust
use musli_web::api::Id;

const _: () = {
    assert!(api::Request::IDS.is_disjoint(&watchword_core::musliweb07::Request::IDS));
    assert!(api::Event::IDS.is_disjoint(&watchword_core::musliweb07::Event::IDS));
};
```

#### Server: `watchword::musliweb07::Connection` (`musliweb07` + `axum08`)

musli-web's server side (`ws::Handler`, `Incoming`, `Outgoing`) needs its
`ws` feature, which builds on axum 0.8, so the handler exists when both
`musliweb07` and `axum08` are on (`musli-web07?/ws` is enabled by `axum08`).

```rust
// At upgrade, from the `SignedIn` the app's /ws route already extracts:
let conn = watchword::musliweb07::Connection::new(auth.clone(), &signed_in);

// In the app's Handler::handle, in the arm of the included list:
api::Request::Auth(request) => conn.handle(request, incoming, outgoing).await,   // -> Result<bool, RequestError>

// The alternative, for an app whose list does not include watchword's:
// `Connection` is the ws::Handler of watchword's list, combined with the
// app's (with the `IdSet` assertion above):
let server = musli_web::axum08::server(socket, AppHandler { .. }.or(conn.clone()));

// Before negotiating the socket, the loop's auth arm: the session's guard and
// the event receiver, filtered through `update` and `lagged` below.
let mut updates = conn.updates();
let Some(Ok(mut server)) = updates.unless_ended(connect).await else { return };   // stops a stalled negotiation once the session ends

// In the app's ws::Handler::connect, before any request is dispatched (the
// Connection's own handler, and so `.or(conn)`, already calls it):
async fn connect(&mut self, metadata: &api::Metadata) -> Result<(), ws::Refuse> {
    self.conn.accept(metadata).await   // Refuse is SESSION_ENDED, or a store failure (code 4000)
}

// In the app's connection loop, next to server.run():
update = updates.next() => {
    let Some(update) = update else { break };   // None once the session ended
    server.broadcast(update)?;
}

// Or, by hand, with the app's own guard and receiver:
event = events.recv() => {
    let update = match event {
        Ok(event) => conn.update(&event).await?,
        Err(RecvError::Lagged(..)) => conn.lagged().await?,
        Err(RecvError::Closed) => break,
    };

    if let Some(update) = update {
        server.broadcast(update)?;
    }
}
```

- `Connection` holds the `Auth`, and behind an `Arc` shared by its clones
  the `SignedIn` of the upgrade (for the guard `updates` starts) and what
  `accept` settled on (set once). It is `Clone` and cheap, so it sits
  inside the app's own handler.
- `accept` settles whose socket it is. The upgrade carries only the
  cookie, so in an impersonated page its `SignedIn` is the admin. Without
  a `watchword-session` entry in the connection metadata it keeps the
  upgrade's session, which must not be impersonated. With one, it checks the credential as
  `Auth::request_session` does, beside the upgrade's cookie session, which
  must be its admin's, and switches the connection and its clones to the
  page's session before any request; `updates` follows both sessions from
  then on, so either ending ends the socket. A credential that fails
  refuses with `SESSION_ENDED` (`Refuse::with_code(4001, "session
  ended")`): the socket closes, and is never left as the admin. A store
  failure refuses too, with `Refuse::new("internal error")`, and is
  logged. A refused connection speaks for no session: its checks answer
  `Unauthorized` and its updates end. `accept` returns musli-web's
  `ws::Refuse` itself rather than a type of its own, so an app's `connect`
  returns it unchanged. A second call stands only if it settles on the
  same session. Calling it is required, and forgetting it fails safe:
  until it settles, the connection speaks for no session, as a refused
  one, while `updates` yields nothing yet (it is taken before
  negotiating), and the first request logs an error naming `accept`.
- `updates()` returns an `Updates`, which owns the `Auth::guard` of the
  upgrade's session and an `Auth::events` receiver, subscribed when it is
  made, so it is taken before negotiating. `next()` yields the next update to
  broadcast: each event through `update`, a lag through `lagged`, skipping
  what the connection may not see, and `None` once the guard says the session
  ended (and from then on); a store failure is logged at error level and the
  event skipped. It is cancel safe as a `select!` branch: an event received
  by a cancelled call is kept for the next. `unless_ended(future)` runs a
  step, such as the musli-web negotiation, only while the session lasts.
  `guard()` and `connection()` give the parts. Every app's loop carried the
  same arm before; a loop that needs more (the guard's `changed`, say) keeps
  it by hand with `update` and `lagged`.
- `handle` takes a request of watchword's list. It decodes
  the body into an `AuthRequest` and runs it through `Auth::dispatch`, as
  the HTTP route does, which re-reads the session and its user through
  `Auth::session` (as `SignedIn` does on every HTTP request), answers
  `Unauthorized` when the session has ended, and calls the operation with
  the fresh user as the actor. Admin rights, never-on-oneself, the
  impersonation rules and the rest of section 3 are enforced inside those
  operations, so an app cannot route a request around them and a role change
  applies to the next request on an open socket.
- `update` maps an `AuthEvent` to the `AuthUpdate` this connection may see:
  `Me` for its own user's `UserChanged` (as `session_info`, so an impersonated
  session keeps its marker), and the user-list events only while the
  connection's user is an active admin, re-read when such an event arrives.
  Session-ending events are not forwarded: the app's `guard.ended()` closes the
  socket, as today.
- `lagged` stands in for the events the app's receiver dropped when
  `recv()` answers `RecvError::Lagged`: `Resync` with the connection's own
  user (as `session_info` gives it) while that user is an active admin, `Me`
  for anyone else, and nothing once the session has ended. A regular user
  sees nothing of the missed events but their own user, so a `Me` covers
  them; an admin's page may also show the user list, which it fetches again
  on `Resync`. The guard re-checks the session itself on lag.

The app's own requests on the socket are gated with the same checks:

```rust
conn.signed_in().await?       // -> (User, Session) as stored now; AuthError::Unauthorized once the session ended
conn.require_admin().await?   // -> User; AuthError::Forbidden unless an admin now (as the `Admin` extractor)
conn.user_id()                // UserId the upgrade carried (the impersonated user for an impersonated session)
conn.session_id()             // &str
```

Both async accessors re-read the session through `Auth::session`, as
`handle` does for watchword's endpoints, and return `core::Error`: a refusal
is `Error::Auth(AuthError)`, and anything else is the store failing, which
an app must not answer as "not an admin". `handle` uses them itself.

As built: `handle` returns `Ok(false)` for watchword's list's `Unknown`, which
`ws::Handler::or` never routes to it. The admin endpoints refuse a user who is not an admin with
`Forbidden` before calling the operation, as the HTTP `Admin` extractor does,
so `UpdateUser` on oneself is refused for a regular user over both
transports; `UpdateAccount` refuses a role change with `RoleNotChangeable` as
its route does. A body that does not decode also gives `Ok(false)`, and
musli-web answers the request with the decode error. A refusal or an
internal failure is returned as the `Err`: a `musliweb07::RequestError`, the
app handler's error type, which implements `ws::ResponseError` rather than
`Display`, so it decides what the client sees. A refusal is sent as its
typed `AuthError`, with the `AuthError`'s text as the message, and an
internal failure as just the message `internal error`, so a cause never
reaches the client. `handle` logs an internal failure, at error level with
its cause, and not a refusal. The app's own requests convert into it with `?` (from
`core::Error`, `AuthError` or `StoreError`); the app logs their internal
failures itself, and does not log again what `handle` returns, which is
already logged.

#### Frontend: the components' socket transport (`musliweb07` + `yew023`)

The `/ws` upgrade needs a session, so an app opens its socket inside
`<AuthProvider>`, after sign-in. It hands the handle to watchword once:

```rust
let auth = use_auth();                      // or ctx.link().context::<AuthContext>()
auth.set_socket(Some(service.handle().clone()));   // a musli_web::web03::Handle
```

From then on the provider's default transport (2.6) sends the operations of
the band through the socket while its state is open, and over HTTP
otherwise, so a request made while the socket reconnects still works.
`refresh()` and `check_session()` use `Me`. The components, and the app's
own through `use_auth_service()`, take the service from its context, so an
app passes no new props whether it hands its own components the handle as a
prop or through a `ContextProvider`. With a socket, `<AuthProvider>` listens
for `AuthBroadcast`: `Me` replaces the context's user, and the shared users
list (2.6), which `<AdminUsers>` shows, applies
`UserCreated`/`UserChanged`/`UserDeleted` in place, so its `refresh` prop is
no longer needed (it stays for HTTP-only apps). On `Resync` the provider
replaces the user as for `Me` and the list is fetched again. Every update is
then passed to the app's `on_update` listeners. `Error`
has a variant for a socket request error; a refusal over the socket is
`Error::Auth`, as over HTTP.

As built: watchword-yew023 has a `musliweb07` feature, which watchword's
`musliweb07` turns on with `yew023`. `set_socket` with the handle already set
does nothing, and the socket is forgotten whenever the provider leaves the
signed-in state, so the next sign-in hands over its own.

The provider also follows the socket's state to notice an ended session.
Browsers do not expose a refused upgrade's status, so a 401 on `/ws` only
shows as a socket that closes or never opens. The provider runs
`check_session()` when the socket goes from open to closed, and every 10
seconds while it stays closed, including when it was handed over closed (the
provider has just checked the session to show the app, so that first check
waits). musli-web emits a state change only on open/closed transitions, not
for each failed reconnect, so the repeated check is a timer rather than a
count of failures; musli-web itself retries with backoff up to 4 seconds. A
check while one is in flight is dropped. Apps used to do this themselves and
disagreed on when (on every close, only after being open, or polling); they
can drop their own listener, though calling `check_session()` as well only
checks twice. The provider is the only listener on the socket, and hands
the user-list updates to the shared list. A broadcast carries no link
state (issuing and revoking a link emit no `AuthEvent`), so the list
applies each update in place and fetches the list again only when it cannot
know the links: for a user created elsewhere (shown at once, without a link
until the list answers), when a user's account state or sign-in method
changes (registering and revoking access use up the links), for a user not in
the list, and when a load was in flight. `<AdminUsers>` keeps the links it
issued (shown once) itself, and drops each once the list no longer shows that
user with a live link. A password reset through a link
changes nothing a broadcast shows, so that link's expiry stays shown until the
list is next fetched.

As built, the requests: the provider's default transport maps each
`AuthRequest` of the band onto its endpoint and sends it over the socket
with musli-web's `Handle::call`, building the `AuthResponse` from the
endpoint's own response type (`AuthResponse` has no `Decode`). It falls
back to HTTP only when the error says the request was never sent
(`is_not_connected`: the socket is not open), so nothing reaches the server
twice; requests with no endpoint (those with a `cookie()`, the config, the
link info) go over HTTP. A refusal is decoded from the typed error into
`Error::Auth`. A request the socket fails otherwise after sending it, such
as when the socket closes before the answer or the server fails it with an
internal error, fails with `Error::Socket`. The public `http` functions
stay HTTP-only. `RevokeAccess` answers with the user over both
transports; `<AdminUsers>` drops it, as before.

No cookie changes hands when impersonating, so no socket speaks for a
session other than its page's: the admin's page keeps its own, and the
impersonated page opens its own. The app builds its web03 `Service` with
musli-web's metadata closure set to `socket_metadata` (2.6), which reads
the page session from `sessionStorage` on each connect, so it needs
nothing from the provider. The provider follows the socket's state through
the `on_state_change` listener it already holds on the handle from
`set_socket`: a `State::Refused` with `SESSION_ENDED` ends the
impersonation in the page as a 401 does (the page session is dropped and
"Impersonation has ended." shows with Close); in a page without a page
session it checks the session, as for a closed socket, and keeps checking
every 10 seconds while the socket stays refused, since musli-web does not
reconnect a refused socket. The app forwards nothing.

The example's wiring, as a reference: a shared `api` crate with the app's
own `define!` list (implicit ids), which includes watchword's list as
`Auth`. The server's `/ws` route extracts `SignedIn`, makes the
`Connection` from it, and its `ws::Handler` answers the app's ids and
passes `Auth(request)` to `conn.handle`. It takes `conn.updates()` first,
negotiates through `updates.unless_ended`, and its connection loop selects
over `server.run()` and `updates.next()`, broadcasting each update and
dropping the server, which closes the socket, once `next` gives `None`. The frontend builds the web03
`Service` once inside `<AuthProvider>`, with `.metadata(socket_metadata)`, hands its handle over with
`set_socket`, which then checks the session whenever the socket closes;
musli-web reconnects by itself while the session lives.

watchword-yew023 takes musli-web under `musli-web07` with `web03`; it calls
no musli-web macros, so it needs no alias.

#### What stays HTTP, and why

| Operation | Why it cannot use the socket |
|---|---|
| `GET /api/auth/config`, the first `GET /api/auth/me` | `<AuthProvider>` needs them to decide between the sign-in page and the app, before any socket exists; the upgrade requires a session |
| `check_session()` (`GET /api/auth/me`) | it runs because the socket closed or does not open, so the default transport finds it closed and uses HTTP; an app's own call while the socket is open asks `Me` over it, which reads the session again for each request |
| `POST /api/auth/login`, `/logout`, `/cloudflare` | they set or clear the `HttpOnly` session cookie, which only an HTTP response can do; there is no socket before sign-in |
| Cloudflare Access | the credentials are the Access JWT and headers on an HTTP request, checked when signing in (and by `config` for `AuthConfig::cloudflare`) |
| `GET`/`POST /api/auth/register/{token}` | the user is signed out; registering sets the cookie |
| `/api/auth/google*` | browser navigations: redirects to Google and its callback, which sets the cookie |
| `POST /api/auth/impersonate/stop` | it ends the session the socket speaks for, so the socket closes while it answers |

All other account and admin operations are in the band. The HTTP routes for
them remain, for apps without musli-web and as the fallback while a socket is
down. watchword has no per-session list or revoke operation; when one is
added it goes into both transports.

#### Adopting it before a release

An app moves onto unreleased watchword changes with a patch in its workspace
`Cargo.toml`, keeping its `version = "0.1"` requirements as they are:

```toml
[patch.crates-io]
watchword = { path = "../watchword" }
watchword-core = { path = "../watchword/crates/watchword-core" }
watchword-yew023 = { path = "../watchword/crates/watchword-yew023" }
```

All three are patched together, because they pin each other exactly. A patch
applies only while the local version satisfies the app's requirement: once
watchword's version is bumped past it (0.1 to 0.2), cargo ignores the patch with
a warning until the app's requirement is raised to match. The patch is removed
once the release is on crates.io.

## 3. Decisions

1. **Identity: logins optional, emails optional, at least one required.** Some
   apps sign in by login name and have users without an email (such as a
   first admin named `root`); others are email-only. A user has an optional
   unique `login` and an optional unique `email`, and needs at least one.
   Password sign-in tries the login, then the normalized email.
   `logins(false)` hides login fields and requires an email. Cloudflare and
   Google always match on email. Requiring an email everywhere would drop
   sign-in by login name and force an email on every user; requiring a login
   everywhere would make email-only apps invent and show logins. Both
   optional costs one column and a builder flag.
2. **Account state: `Access` is pending, active or revoked.** A user created by
   an admin is pending until they register with their link.
   - Pending users cannot sign in, except through Cloudflare Access, which
     activates them: Access has already vouched for the email, and an app
     behind Access expects its users to get in without a registration step.
   - Revoked users cannot sign in by any path.
   - A new link restores a revoked user.
3. **Sign out everywhere and revoke access are distinct actions.** "Sign out
   everywhere" ends the user's sessions and lets them sign in again, for a lost
   device. "Revoke access" blocks the user: access becomes revoked, the
   password is cleared, links are used up and sessions end. Both are offered,
   under names that say which is which.
4. **One stored credential per user, switchable.** `Method` is `Password` or
   `Google`, exclusively.
   - A password user can switch to Google, which clears the password and binds
     the subject.
   - A Google user can set a password, which switches them back.
   - Cloudflare Access is not a stored credential. It identifies any active or
     pending user by email, whatever their method.
   - Both of these changes end the user's other sessions.

   Linking Google alongside a password would be more flexible, but needs more
   account UI and rules (such as never unlinking the last method); one method
   is the smallest model that works.
5. **Two token kinds, chosen when the link is issued.** `Reset` for active
   users, `Registration` otherwise. A token is usable while unused and
   unexpired, and, for an active user, only if it is a reset link, so a
   registration link issued before the user registered stops working once they
   have. Issuing a link uses up the user's earlier links. Links are single use
   and last 7 days.
6. **First admin: a bootstrap link, no default password.**
   `Auth::bootstrap_admin` creates a pending admin from an email or login when
   there are no users, and logs (and returns) their registration link, a full
   URL when the app's public URL is known. The option stays set across
   restarts: while the named admin is still a pending admin and no active
   admin exists, a restart after their link expired issues a new one
   (`Bootstrap::Reissued`), and one while it is live changes nothing
   (`Bootstrap::Pending`). Otherwise it does nothing once users exist. A
   seeded default password would be a standing risk on every new install.

   Only an active admin can revoke a link on purpose, so a pending admin with
   no live link and no active admin around has one that expired or was used
   up, and reissuing it lets in nobody new. The same reasoning makes admin
   operations need an active admin: a pending admin acting through the
   service (as apps did to reissue the bootstrap link themselves) would be an
   admin who never proved they hold the link. For any other lockout, an app's
   CLI calls `Auth::recovery_link`, which acts as the system.
7. **Cookie.** The cookie name is configurable. `Secure` is set automatically
   from `X-Forwarded-Proto` (`Secure::Auto`), with `Secure::Always` and
   `Secure::Never` also available. The other attributes are fixed:
   `HttpOnly`, `SameSite=Strict`, `Path=/`, and a 30-day `Max-Age` without
   `Expires`. The value format is fixed and keyed by the store's
   `session_key`, so sessions survive restarts and an app whose cookies already
   use this format keeps them.
8. **Expired sessions and links** are pruned: sessions on session creation
   (the store may), and both by `auth.prune()`, which an app calls itself or
   has `AuthBuilder::prune_every` run on a timer. `prune` deletes a link,
   used or not, only once it expired longer ago than `TOKEN_LIFETIME`, so a
   recently expired link still answers `Gone` (the UI's "link expired")
   rather than `NotFound`. Reads always check the expiry, and a pruned link
   reads as no live link in `UserEntry::link_expires_at` and
   `bootstrap_admin` just as an expired one does, so pruning only keeps the
   store small.
9. **Throttling and dummy-hash timing apply to every password sign-in**, so
   neither guessing passwords nor probing for user names gets cheaper.
10. **WebSocket end-of-session: every signal.** The guard combines an expiry
    timer, `AuthEvent` matching, a re-check on broadcast lag and a 5-minute
    re-check. Events end a socket at once when the change goes through this
    process's `Auth`; the re-checks catch changes made by another process on
    the same store.
11. **Role changes** apply per request (`Admin` re-reads the user) and are pushed
    as `AuthEvent::UserChanged`. Sockets see them through `guard.changed()`.
12. **Impersonation**, behind `.impersonation(true)`, lets an admin act as a
    user to see what they see, with a marker and a way back. The session
    records the admin (`Session::impersonator`, `sessions.impersonator_id`), the
    own user's `UserInfo` carries `impersonated_by`, `UserMenu` shows a banner,
    and `POST /api/auth/impersonate/stop` ends the impersonated session. The
    session belongs to one page, not the cookie (decision 33). Pending users
    can be impersonated, revoked ones cannot. Impersonating from an
    impersonated session is refused.

    An impersonated session lives only while its admin is an active admin.
    Deleting the admin deletes the sessions they impersonate in. Revoking or
    demoting them makes `Auth::session` treat those sessions as ended, at the
    cost of one extra user lookup for impersonated sessions only, and it
    deletes each such session it finds, so promoting the admin again cannot
    revive it; a session nobody touches in between survives a
    demote-then-promote, since the store cannot find sessions by impersonator.
    Guards and the `LiveSession` cache end them at once on the admin's
    `UserChanged` or `UserDeleted`, with no new event. `stop` keeps its 403 for
    an admin who is no longer an active admin, but an ended session is refused
    with 401 before it gets there.
13. **Transport: the library's own JSON routes, and optionally the app's
    socket.** Account and admin operations are HTTP JSON routes, so the
    components are self-contained, an app writes no user endpoints, and an app
    without a WebSocket needs nothing more. An app with a musli-web socket can
    also carry them, and the live updates, on it (2.7): watchword
    defines the endpoints and the handler, so the app still writes no user
    endpoints, and the components need no app-supplied client trait because
    musli-web's handle is untyped. The HTTP routes stay, both for apps without
    musli-web and as the fallback while a socket reconnects.
14. **Storage: the `Store` trait is the API, and each app writes its own.**
    User data has a different shape in each app's database: columns without
    defaults, values known only at request time, extra tables. A shipped store
    over a fixed schema, even with overridable queries, cannot fill what
    watchword does not pass, so the store is the app's, over its own schema and
    migrations. watchword makes writing one easy instead: the trait's docs say
    what each method must do atomically, `examples/sqll-store` is a complete
    store to start from, and `store_suite!` checks the result. (Through 0.3,
    `sqll015` shipped `SqllStore` with a fixed schema and migrations.)
15. **Timestamps** in the library are `jiff::Timestamp`. A store keeps them
    with at least millisecond precision; the example stores them as INTEGER
    milliseconds since the Unix epoch.
16. **The socket layer is additive, and is built broadcasts first.** Keeping
    HTTP for everything costs the apps nothing today, since the components
    already make every request themselves. What it leaves to each app is
    pushing auth changes to open pages: each app forwards `AuthEvent`s in its
    own shape (marker broadcasts that make the page refetch over HTTP, the
    wire types embedded in the app's own event enum, or nothing), and an admin
    page without that never sees another admin's changes. A shared
    `AuthBroadcast` with a per-connection filter (`Connection::update`)
    replaces those with one thing the components consume themselves, and is
    most of the gain. Moving the requests too gives one connection, one place
    where liveness and admin rights are checked, and one error path, for a
    modest cost: the request types, one match arm in the app, and
    a second transport in the components. Removing the HTTP routes would break
    every app without musli-web, and the sign-in operations cannot move at all
    (2.7), so it is not proposed.
17. **Ids: a pinned band, in an included list.** musli-web numbers each
    `define!` list from 1, so watchword pins all of its ids explicitly in
    32000–32255, and an app includes watchword's list in its own (musli-web
    0.6's `include`), passing the `Auth` variant's requests to
    `Connection::handle`; an app whose API crate should not depend on
    watchword's types combines its handler with `Connection` through
    `ws::Handler::or` instead. Either way musli-web checks at compile time that
    no id is used twice, though `Or`'s check runs only when a binary is built,
    so such an app adds a `const` `IdSet` assertion. Until 0.3 the app
    forwarded the ids its own `Request` did not know (`Unknown(id)`), from before musli-web could compose lists; that
    checked nothing. Making apps pin their own ids instead would renumber
    their existing protocols. The band is part of the wire format: a released
    id never changes meaning.
18. **Admin checks stay in `Auth`, and the session is re-read per request.**
    A socket lives for hours while roles and sessions change. `Connection`
    loads the session and user through `Auth::session` for every request, as
    the HTTP extractors do, and the operations check admin rights and the
    other rules themselves, so the socket path cannot drift from the HTTP
    path and an app cannot skip a check by routing a request differently. The
    cost is one store read per request, the same as over HTTP.
19. **musli-web is a versioned dependency.** musli-web 0.7 is not 1.0 and
    appears in the API (`Handle`, `Incoming`, the generated types), so the
    feature, dependency key and module are `musliweb07`/`musli-web07`/
    `musliweb07` (1.2). `define!` is given the versioned path with
    `#![musli(crate = musli_web07)]`; until 0.3 an `extern crate musli_web05
    as musli_web;` alias stood in for it, which was crate-wide and would have
    kept a later version out of the same crate. `musliweb06` replaced
    `musliweb05` rather than sitting beside it, since a 0.5 socket cannot
    carry a page session and would speak for the admin in an impersonated
    page (decision 33). `musliweb07` replaced `musliweb06` in turn
    (decision 35).
20. **A lagged event stream resyncs the page with one update.** `Auth::events`
    is a bounded broadcast channel, so a slow socket loop can miss events and
    nothing replays them. Rather than replay or a per-socket queue,
    `Connection::lagged` sends one `AuthUpdate::Resync` carrying the user, as
    `Me` does, and the page fetches its user list again; a non-admin, who
    sees nothing else, gets a plain `Me`. `Resync` is a new variant at the end
    of `AuthUpdate`, so the encoding of the existing ones is unchanged and a
    client that does not know it drops the broadcast, as it drops any that
    does not decode. Carrying the user saves the page a `Me` round trip; a
    separate users-changed signal next to a `Me` would need two broadcasts
    for one lag.
21. **The components' text goes through phrasebook, with English built in.**
    Apps translate their own pages with phrasebook; a library that renders
    English inline, or takes a prop per string, leaves holes in a translated
    page, and props cannot cover error messages built deep inside a
    component. With the strings as `watchword-*` messages in a catalog of
    watchword's own, an app translates them in the same `.ftl` files as its
    other text, and one that does not translate changes nothing: the
    fallback to `L10N` needs no provider. The props that overrode text
    (`signed_out_notice`, `app_name`) stay as optional overrides of their
    messages; `SESSION_ENDED`, an English constant, is gone in 0.2.
22. **Unknown reasons decode as `Invalid::Unknown`.** A frontend is often
    older than its server for a while: a page left open across a deploy, or
    a cached build. Without a catch-all variant, a new reason makes the whole
    error body undecodable, which the components show as an unexpected HTTP
    400 with no hint that the request was refused for a reason. A unit
    catch-all costs one variant and keeps the error an `AuthError::Invalid`
    that says the request is invalid; its parameters are dropped, since an
    older frontend could not phrase them anyway. serde's `#[serde(other)]`
    and musli's `#[musli(default)]` both decode an unknown tag to a unit
    variant, so the two wire formats agree. The alternative, a variant
    carrying the raw code and parameters, would need a hand-written
    deserializer per format for a message nobody can translate.
23. **Apps gate their own socket requests with watchword's checks.** Every
    app with a socket also has requests of its own that need a signed-in
    user or an admin, and each re-implemented what `Connection` did
    privately: a copied session wrapper, a store lookup per check that
    answered "forbidden" when the store failed, or an admin flag kept by
    hand and re-queried after a lag. `Connection::signed_in` and
    `require_admin` are now public, with the same refusals as the HTTP
    extractors and the store failure kept apart from them, and the guard
    exposes the user it already follows (`user`, `watch_user`) for a check
    that may use the role as last seen. The store-reading pair is the safe
    default; the guard's copy saves a lookup where a few minutes' staleness
    across processes is acceptable. A `watch::Receiver` is handed out
    rather than a wrapper type: tokio is already in the API through
    `Auth::events`, and it is what the guard holds.
24. **A session gate for whole sites, with watchword's public paths
    built in.** An app that serves its frontend behind a session wrote its
    own middleware, hard-coding watchword's public prefixes (`/api/auth/`,
    `/register/`), so a public route watchword added later would have been
    refused there without any error. `is_public` names them in one place
    and `require_session` builds the usual gate on it: 401 for the API, a
    redirect to sign-in with `?next=` for pages. The `next` value is only
    ever followed by the frontend as a same-origin path, since the sign-in
    page is reachable by anyone with any query and an unchecked `next`
    would be an open redirect. The rule lives in watchword-core
    (`is_same_origin_path`, needing no feature) so the server's Google
    sign-in, which follows a `next` itself, checks exactly what the
    frontend does. The extensions cache of `SignedIn` is now
    documented, since apps behind the gate rely on it.
25. **Audit events are their own type, delivered by a hook.** Apps keep
    audit logs of admin actions, and `AuthEvent` said what changed but not
    who changed it or what it was before, so army reconstructed them by
    parsing request paths and diffing its users table around each request.
    Putting an actor on `AuthEvent` instead was rejected for three reasons.
    An `AuthEvent` describes an effect, and one operation sends several
    (revoking sends `UserSessionsEnded` and `UserChanged`), where an audit
    log wants one entry per operation with its before and after. Operations
    that change nothing a socket sees (issuing or revoking a link,
    impersonating) would wake every socket's guard for nothing. And the
    broadcast drops events for a receiver that falls 256 behind, which the
    guard survives by re-checking, but an audit log cannot. So `AuditEvent`
    is a separate `#[non_exhaustive]` enum, and `AuthBuilder::audit` hooks
    are called synchronously after each change is stored, so none is missed;
    a hook that writes to a database forwards the event to a task through
    an unbounded channel. The actor includes the impersonating admin, which
    is why the changing operations now take the actor's session: an admin
    impersonating another admin, or a user whose password an impersonating
    admin changes, is otherwise recorded as the wrong person. Sign-ins and
    sign-outs are left out for now; adding them is a new variant, not a
    breaking change.
26. **watchword keeps the Cloudflare Access settings.** Every app that
    offered Access stored the settings itself, served them to an admin page
    of its own and re-seeded `Auth` on each change, because `Auth` had a
    setter and nothing else. `Auth` now stores them under one key of the
    store's settings, which every store already has for `session_key`, and
    serves them over admin routes, socket endpoints and `<AdminCloudflare>`.
    The store is read lazily, on first use, rather than in `build`, so
    `build` stays synchronous and `Auth::builder` (which has no async step)
    stores them too. The builder's settings are the fallback, not a seed
    written to the store, so an app's environment-provided settings apply
    until an admin saves, and a restart with other environment settings does
    not overwrite what an admin saved. Saving takes the admin as `actor`, per
    decision 18, and their session, per decision 25, sending
    `AuditEvent::CloudflareChanged` with the settings before and after, so
    an app's audit log records who changed them; reading does not, so an
    app can read and log them at startup. That event acts on no user, so
    `AuditEvent::user` returns an `Option`.
27. **App components follow the context and share the users list.** Apps
    had no supported way to follow auth changes, so they mirrored
    watchword's events into broadcasts of their own: territory turned
    `AuthEvent::User*` into its own event kind (the only reason its API
    crate needed watchword's wire types), set the user from it although the
    provider already follows `Me`, and its groups page fetched the users a
    second time beside `<AdminUsers>`; track's struct components read the
    context once with `Callback::noop()` and never saw a role change; and
    `<AdminUsers>` required `me`, which it could read from the context.
    The provider already re-renders its children with a new context on each
    change, so the fix is to make reading it right easy: `use_is_admin`, and
    `AuthSubscription` for struct components, which must subscribe with a
    message of their own to render again (yew has no message-less way). The
    users list moves out of `<AdminUsers>` into the provider, fetched on
    first use and dropped with the last user of it, so two components on
    one page fetch it once and both follow the broadcasts; keeping it only
    while subscribed keeps a non-admin's page from fetching it, and an
    HTTP-only app's admin page fresh on each visit. `on_update` is for the
    rest: code that acts on an update itself. On the server the counterpart
    is decision 23: the app's authorization reads the session guard or
    `Connection::require_admin`, not a mirrored event. `AdminUsers.me`
    becomes `Option` (breaking for struct-literal props; `html!` users are
    unaffected through yew's `T -> Option<T>` prop conversion).
28. **`test-util` is for any app's tests, not only Google's.** It began as
    the fake Google and implied `google`, so apps without Google wrote their
    own sign-in helpers: each turned a `Set-Cookie` into a `Cookie` by
    splitting at `;`, built sessions by hand, precomputed bcrypt hashes for
    speed, and re-tested watchword's login, throttling and registration
    rules. Now `test-util` implies only `server` and carries `test_user`,
    `test_session` and the store suite, while the Google parts need `google`
    as well, so an app's tests do not pull in reqwest for a provider it does
    not use. That breaks an app that took `test-util` alone for
    `google_endpoints` or `FakeGoogle`; it adds `google`. `cookie_header` is
    under `server` rather than `test-util`, since a client making requests
    as a session needs it too. The store suite is exported as a macro over
    hidden functions rather than as named public tests, so it can grow
    without each test becoming API; it runs each test on its own runtime so
    an app needs no tokio `macros` for it.
29. **One internal request enum, run by `Auth::dispatch`, public in
    watchword-core.** The axum routes and the socket `Connection` each
    mapped their requests onto `Auth` methods, with the checks (signed in,
    admin, the role refusal of `PATCH /account`) written twice, so the two
    transports agreed only while someone kept them in step. Now each
    operation is a variant of `AuthRequest`, run once by `dispatch`, and the
    transports are adapters (2.2). The enum is public, in watchword-core
    beside the wire types, because a frontend needs it: watchword-yew023's
    injectable transport carries an `AuthRequest` and returns its
    `AuthResponse`, and a test transport can call `Auth::dispatch` directly.
    Both enums are `#[non_exhaustive]`, so a new operation is a new variant
    without breaking an app's transport, which matches with a wildcard; the
    price is that watchword's own `dispatch`, in another crate, needs a
    wildcard arm too (refusing with `NotFound`), which the exact `=` pin
    between the crates keeps unreachable. They are not a wire format: no
    serde or musli derives, so the HTTP paths and the musli-web endpoints
    stay as they are and can keep their own shapes; an
    `AuthResponse` only encodes (for musli-web) as the value it carries.
    Which requests touch the session cookie is a method on the request
    (`cookie()`), one exhaustive match in the crate that defines the enum,
    rather than lists in each adapter and client. `Caller`, `Dispatched` and
    `SessionCookie` are public with `dispatch`, since a test transport needs
    them; `Dispatched` is `#[non_exhaustive]` for the same reason as the
    enums. `Login` without the caller's address is refused (and logged)
    rather than throttled under a shared placeholder; the HTTP route keeps
    answering a missing connect-info with its 500, as before.
30. **An injectable transport under a public `AuthService`, in a context of
    its own.** watchword's components sent their requests through a
    crate-private client that preferred the app's socket, while an app's own
    components could only call the public `http` functions: an app's
    account page then behaved differently from watchword's (transport, the
    stale socket after impersonating), and nothing could be swapped in for
    tests. Now there is one public service, `AuthService`, with an `async`
    method per operation, over a small `Transport` trait that carries an
    `AuthRequest` and returns its `AuthResponse` (decision 29). The trait
    has one method and no knowledge of the operations, so watchword adds
    operations to the service without breaking implementors; it returns a
    boxed `'_` local future, so it is object safe, needs no `Send` (wasm has
    one thread) and may borrow the transport. Cookie operations are told
    apart by `AuthRequest::cookie()` rather than a second trait method, the
    same marker the server's adapters use. The provider's default transport
    is the old behaviour (socket while open and fresh, HTTP otherwise), and
    it now marks the socket stale itself after a cookie-replacing request,
    instead of each component that makes one; the provider makes its own
    requests (config, me, logout, the session check) with the service too,
    so a test transport drives the whole gate.
    The service is injected with a `service: Option<AuthService>` prop
    rather than a bare transport: props must be `PartialEq`, which an
    `Rc<dyn Transport>` is not, and `AuthService::new(transport)` is the one
    expression an app writes either way. A default transport the app could
    wrap is not public: wrapping it would also need the socket plumbing,
    and nobody has asked; `HttpTransport` is public for wrapping. The
    service is its own context because `AuthContext` is state that
    components render from: keeping the transport (and the socket) out of
    it means handing over a socket or changing the transport renders
    nothing that only shows the user, and `AuthContext` keeps only the
    session's actions (`sign_out`, `refresh`, `set_user`, `check_session`,
    `set_socket`). `use_auth_service()` falls back to HTTP outside a
    provider rather than panicking, since `<SignIn>` and `<Register>` are
    public and can be used alone. The end-to-end tests run the service over
    a transport that calls `Auth::dispatch` on a `MemoryStore` (in the root
    crate, which can depend on both sides); rendering the components
    themselves in those tests would need yew's `ssr` feature or a
    wasm-bindgen-test browser, and SSR runs no effects or futures, so the
    component tests stay with their pure functions.

31. **The app may confirm `<AdminUsers>`' destructive actions, and decorate
    their buttons.** Apps such as army confirm every destructive action with
    a modal of their own, and the inline Yes/No group does not fit them.
    `confirm` hands the decision over as a `ConfirmRequest` carrying
    watchword's localized text, so the dialog reads the same in every app
    and translates with the rest; the app only lays it out. The request is
    answered through a one-shot responder rather than a `Callback<bool>`
    prop pair, so the answer cannot reach a request it was not given for:
    each carries a ticket, and the component acts only on the current one,
    by user id. Dropping it cancels, because a dialog component that is
    unmounted (navigation, the host's own error path) must not leave a row
    stuck waiting. The component is busy while the request is pending, the
    host's dialog being modal in effect, which keeps an accept from
    arriving while another request is in flight and being lost.
    `DangerAction` is its own `#[non_exhaustive]` enum, apart from the
    internal action list, so confirming another action later is not a
    breaking change. Icons are a render slot (`danger_icon`) plus stable
    classes rather than built-in icons, since every app brings its own icon
    set; the slot is called with the action, so one callback serves Delete,
    Revoke access and the Yes that confirms either.
32. **An admin may set the Google client at runtime, unless the app fixed
    it.** Apps wanted Google sign-in configurable from their own settings
    page, as Cloudflare Access is (decision 26), without rebuilding `Auth`.
    Unlike Cloudflare, where saved settings win over the builder's, a client
    given to `AuthBuilder::google` is fixed and wins, and `set_google`
    refuses it: an app's command-line or environment settings override the
    UI, and an app that passed a client before keeps exactly that behaviour.
    Runtime settings are opted into with `AuthBuilder::google_public_url`,
    where the redirect URL is the app's to know and only the id and secret
    are stored, or with `AuthBuilder::google_at_runtime`, where the public
    URL is stored with them for an app set up from its web UI alone. The secret goes to the store and to Google and nowhere else: not
    to the browser, which sees `has_secret`, not to the audit event, which
    says `secret_changed`, and not to the logs. Replacing the client drops
    its pending flows rather than keeping them for the old one, which is
    simpler and correct, since Google ties a code to the client it was
    issued for. `offers_google` became `async`, a breaking change accepted
    before the release, because whether Google is on now depends on the
    store.
33. **Impersonation is scoped to one page.** The cookie is one per
    browser, so swapping it made every tab of the admin the user and signed
    the admin out until Stop. Now the admin's page opens a new page holding
    an impersonated session of its own, in `sessionStorage`, sent in the
    `watchword-session` header and in musli-web's connection metadata, and
    only beside the admin's cookie; the admin's page and session stay as
    they are. The cookie-swapping flow is removed, not kept behind an
    option: two flows would keep the stale-socket mark of decision 30 and
    `CookieChange::Replace`, both now gone, and double the tests.

    - *The admin's page hands the session over.*
      `impersonate_in_new_page` opens an empty window in the click, asks
      `Impersonate` itself, writes the credential into the window's
      `sessionStorage` (same-origin window access) and navigates it. Errors
      show where the admin acted, nothing goes in a URL, so there is no
      handoff to leak, expire or redeem once and nothing to craft a link
      to, and the landing URL is any of the app's, hash routes and
      fragments included. Rejected: a fragment the new page exchanges
      itself (it takes the app's fragment, needs a same-origin-opener check
      against crafted links, and shows refusals in the wrong page);
      `postMessage` (a handshake that needs the admin's page alive and
      listening until the new one loads); a one-time handoff token in the
      URL (store or memory, more code for the same result). A window opened
      with an opener starts with a copy of its opener's `sessionStorage`,
      harmless here since the admin's page holds no page session and the
      key is written over; a duplicated tab copies it too, so a duplicate
      is the same impersonation, and Stop in one ends both. A link the page
      opens in a new tab (`noopener`) starts without it, as the admin, with
      the admin's menu showing it. The handover rests on a write to the
      empty window's `sessionStorage` surviving its navigation to the same
      origin, which it does in Chrome (checked by hand with `examples/app`;
      there is no browser test).
    - *The credential works only beside its admin's cookie.*
      `request_session` and `accept` require the request's cookie to carry
      a live session of the impersonating admin. Script that reads the
      credential (XSS) cannot use it outside that browser, since the
      cookie is `HttpOnly`, and signing out in the admin's page, or the
      admin's session ending any way, ends every impersonated page in that
      browser at its next request, and its socket at once. Its MAC covers
      `page.{id}`, so a cookie value is never a page credential nor the
      reverse, and `Session::impersonator` already tells the two kinds of
      session apart, so storage needs no new field: the header takes only
      impersonated sessions and the cookie never does. A custom header,
      not `Authorization`, which a proxy's basic auth or an app's own API
      may already use, and the credential is not a bearer token.
    - *Ending: Stop, the admin's cookie, and a fixed bound.* Stop ends the
      page's session and closes the page. A closed page leaves its session
      until `IMPERSONATION_LIFETIME` (8 hours, a working day), usable only
      by a page in the admin's browser that still holds it (a reopened
      tab). Rejected: `pagehide` with a keepalive Stop and ending when the
      socket has been gone a while, since a reload looks the same as a
      close and an HTTP-only app has no socket; an idle (sliding) expiry
      and a list of the admin's live impersonations in their page, since
      both need new `Store` methods in every app's store, while the binding
      already makes a forgotten page harmless and Sign out ends them all.
    - *A page credential wins, and never falls back.* With the header, the
      cookie only vouches for the admin; a failure is a 401 (over the
      socket, a refusal), and the page says "Impersonation has ended."
      with Close, never `<SignIn>`, which would replace the admin's cookie.
    - *Forgetting the header fails safe.* A request with only the cookie
      looks the same from the admin's page and the impersonated one, so
      the server cannot refuse it (neither Fetch Metadata nor `Origin`
      names the page). So the impersonated page adds the header to every
      same-origin `fetch` itself, and clears the media sources under
      `private_media` (default `/api/`) the app did not load through
      `MediaUrl`, which fetches them with the header into object URLs (the
      user's choice over a credential in a URL). A Content Security Policy
      was rejected for that: it only allows, so it would break every static
      image, trug's hashed root assets included, until the app listed
      them, which it cannot do by prefix. Requiring a header on every unsafe
      cookie request was rejected: it breaks every app's every `POST`
      outside impersonation too. Downloads not made through `download`,
      forms and navigations still go as the cookie's user.
    - *Nothing in the page touches the cookie.* The server refuses the
      sign-in requests that carry a page credential and answers `Logout`
      by ending the page's session alone, so the admin's cookie stays
      whatever the frontend does; the components hide what would navigate
      with the cookie (switching to Google, a registration link). Ending
      the user's sessions ends the page's, never the admin's.
      `LiveSession` checks the binding on every request, so its cache
      never outlives the admin's cookie session.
    - *The socket states the session in its negotiation.* A browser cannot
      set headers on an upgrade, and no credential goes in a URL, so
      musli-web 0.6 carries connection metadata, rebuilt on each
      reconnect, and a server hook (`Handler::connect`, which calls
      `accept`) switches the `Connection` from the
      upgrade's cookie session to the page's, or refuses. `musliweb06`
      replaces `musliweb05` (decision 19). `Impersonate` joins the band,
      since it no longer sets a cookie; Stop stays HTTP, as it ends the
      session its socket speaks for. A `Connection` whose `accept` never
      ran speaks for no session, so an app that forgets the hook refuses
      its sockets rather than leaving a page's socket as its admin.

    What changes, by crate. watchword-core: `PageSession`,
    `PAGE_SESSION_HEADER`, `AuthResponse::PageSession`, no
    `CookieChange::Replace`; `musliweb06` (was `musliweb05`) with
    `Impersonate` and `SESSION_ENDED`. watchword: `page_credential`,
    `verify_page_credential`, `IMPERSONATION_LIFETIME`,
    `Auth::request_session`, `impersonate` answering a `PageSession`,
    `stop_impersonating` answering nothing, `Connection::accept`.
    watchword-yew023: `AuthService::impersonate -> PageSession`,
    `impersonate_in_new_page`, `Error::PageBlocked`,
    `stop_impersonating -> ()`,
    `socket_metadata`, `MediaUrl`, `use_media_url`, `download`, and the
    props `private_media` (`<AuthProvider>`) and `impersonate_path`
    (`<AdminUsers>`). An app: moves to musli-web 0.6 and `musliweb06`,
    passes `socket_metadata` to its socket's `ServiceBuilder::metadata` and calls `conn.accept` in its
    `Handler::connect` (or uses the `Connection` as a handler, which does); loads its `<img>`, `<audio>` and downloads of
    signed-in routes through `MediaUrl`/`download`, and sets
    `private_media` if its signed-in media are not all under `/api/`;
    drops any socket reconnect from
    `on_impersonate`/`on_stop_impersonating`. Its fetches and its routes
    behind `SignedIn`/`Admin` are unchanged.
34. **The app may let non-admins manage other users, through one hook.**
    An app with its own permissions (characterize's "Edit users": act on
    non-admins holding no more than oneself, never on a role) could only
    call the admin-only operations with a copy of the actor made an admin,
    which holds only while watchword checks nothing but `actor.role`.
    `AuthBuilder::authorize` is asked in place of the admin check for the
    operations on another user, in the methods themselves, so the HTTP
    routes and the socket follow it with no interception in the app, and
    the audit events name the real actor. Admins never ask it, and without
    a hook nothing changes. It is async, since the rule usually reads the
    app's database, and takes owned values, so the app's future borrows
    nothing. `Update` carries the change, so an app can refuse an email
    change, say.
    - *Kept admin-only:* role changes, so no rule of the app can make an
      admin; creating, deleting and listing users, which have no single
      target or cannot be undone; impersonation, whose session ends with
      its admin's standing (decision 12), which would need another rule
      for a non-admin impersonator; and the provider settings.
    - *Refused without asking:* a missing target is `Forbidden`, not
      `NotFound`, for a non-admin, so ids reveal nothing; the own account
      and a pending or revoked actor are refused as before.
    - *Rejected:* `*_as(actor, Delegated, …)` variants taking a token only
      the app can mint (the user's choice): twice the methods, and each
      route would have to pick one. A sync `-> bool` hook: an app would
      have to cache its permissions in memory.
35. **musli-web 0.7 replaces 0.6, not beside it.** `musliweb07`/`musli-web07`
    take the place of `musliweb06`/`musli-web06` in every crate, as 0.6 took
    0.5's (decision 19), so an app moves to 0.7 and the new feature name in
    one step and no crate carries two versions of the socket types. 0.7's
    changes reach watchword in one place: the client's connection `State`
    gains a variant, `Unreachable`, for the optional connectivity probe of
    its service builder. `SocketState::from_state` already folded every
    state but `Open` and a refusal into `Closed`, so an unreachable socket
    is a closed one to the components, with no code change. Its wire format,
    the `define!` macro and the server's `ws` API are unchanged.
