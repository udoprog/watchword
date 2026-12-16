//! Signing in with Google OAuth (the `google` feature).
//!
//! This is the OAuth authorization-code flow. Configure it with a
//! [`GoogleConfig::new`], built from the app's public URL, passed to
//! [`AuthBuilder::google`](crate::AuthBuilder::google), or let an admin set
//! the client at runtime with
//! [`AuthBuilder::google_public_url`](crate::AuthBuilder::google_public_url)
//! and [`Auth::set_google`](crate::Auth::set_google); the `axum08` feature
//! serves its routes:
//!
//! - `GET /api/auth/google` starts signing in, and `?next=` names the page
//!   to come back to once signed in: a path on this origin, by
//!   [`is_same_origin_path`](crate::is_same_origin_path), or it is ignored.
//! - `GET /api/auth/google/register/{token}` starts registering, or resetting
//!   the credential, with a link.
//! - `GET /api/auth/google/link` starts switching the signed-in user to Google.
//! - `GET /api/auth/google/redirect` is where Google returns to, so the
//!   [`redirect_url`](GoogleConfig::redirect_url) registered with Google must
//!   have that path.
//!
//! Each started flow is remembered in memory, by its `state` parameter, for 10
//! minutes; at most 10 000 are kept, dropping the oldest. Google's answer is
//! checked with its `tokeninfo` endpoint, which must report the email as
//! verified. The account then signs in as the user it is bound to by its
//! subject, or, for a Google user who registered before subjects were
//! recorded, once by email. A Google account binds only one user.
//!
//! The callback redirects with the session cookie to the sign-in's `next`, or
//! to `/`, on success. On failure it redirects to `/?error=user-not-found`
//! (signing in with an account no user has) or `/?error=auth-failed`
//! (anything else), with the sign-in's `next` after it (`&next=`), so trying
//! again still comes back there; the reason is logged.

use std::boxed::Box;
use std::fmt;
use std::format;
use std::num::NonZeroUsize;
use std::string::String;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use because::Context;
use lru::LruCache;
use serde::Deserialize;

pub use url::Url;

use crate::types::UserId;

#[cfg(all(feature = "axum08", any(test, feature = "test-util")))]
#[cfg_attr(
    watchword_docsrs,
    doc(cfg(all(feature = "axum08", feature = "test-util")))
)]
// A stand-in for Google in tests, so panicking is how it fails a test.
#[allow(clippy::expect_used, clippy::panic_in_result_fn)]
pub mod fake;

pub(crate) mod runtime;

/// The path the callback is served at by the `axum08` routes, which the
/// [`redirect_url`](GoogleConfig::redirect_url) must have.
pub const REDIRECT_PATH: &str = "/api/auth/google/redirect";

/// How long a started flow may take to return from Google.
const PENDING_TTL: Duration = Duration::from_secs(10 * 60);

/// The most flows kept pending at once. Starting one needs no authentication,
/// so past this the oldest is dropped.
const MAX_PENDING: NonZeroUsize = NonZeroUsize::MIN.saturating_add(9_999);

/// The timeout of each request to Google.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The OAuth client registered with Google.
///
/// Build it with [`GoogleConfig::new`] from the app's public URL, which
/// derives the [`redirect_url`](Self::redirect_url) the `axum08` routes serve
/// the callback at. The fields stay public for an app whose callback is
/// reached some other way, such as behind a proxy that strips a path prefix.
#[derive(Clone, PartialEq, Eq)]
pub struct GoogleConfig {
    /// The OAuth client id.
    pub client_id: String,
    /// The OAuth client secret.
    pub client_secret: String,
    /// The public URL Google redirects back to, as registered with Google,
    /// such as `https://example.com/api/auth/google/redirect`. Its path must
    /// be [`REDIRECT_PATH`].
    pub redirect_url: Url,
}

impl GoogleConfig {
    /// The client `client_id` with `client_secret`, which Google redirects
    /// back to at [`REDIRECT_PATH`] under `public_url`, the URL the app is
    /// reached at, such as `https://example.com`.
    ///
    /// The client id and secret must not be empty, and the public URL must be
    /// an `http` or `https` URL with no path (beyond `/`), query or
    /// fragment, since the callback is served at the root.
    ///
    /// ```
    /// use watchword::google::{GoogleConfig, Url};
    ///
    /// let public_url = Url::parse("https://example.com").unwrap();
    /// let config = GoogleConfig::new("client", "secret", &public_url).unwrap();
    ///
    /// assert_eq!(
    ///     config.redirect_url.as_str(),
    ///     "https://example.com/api/auth/google/redirect"
    /// );
    /// ```
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        public_url: &Url,
    ) -> Result<Self, GoogleConfigError> {
        let client_id = client_id.into();
        let client_secret = client_secret.into();

        if client_id.is_empty() {
            return Err(ConfigMessage::EmptyClientId.into());
        }

        if client_secret.is_empty() {
            return Err(ConfigMessage::EmptyClientSecret.into());
        }

        if !matches!(public_url.scheme(), "http" | "https") {
            return Err(ConfigMessage::UnsupportedScheme(public_url.scheme().into()).into());
        }

        if public_url.path() != "/"
            || public_url.query().is_some()
            || public_url.fragment().is_some()
        {
            return Err(ConfigMessage::NotRoot.into());
        }

        let mut redirect_url = public_url.clone();
        redirect_url.set_path(REDIRECT_PATH);

        Ok(Self {
            client_id,
            client_secret,
            redirect_url,
        })
    }
}

/// Why [`GoogleConfig::new`] refused its settings.
#[derive(Clone, PartialEq, Eq, because::Error)]
pub struct GoogleConfigError {
    message: ConfigMessage,
}

#[derive(Clone, PartialEq, Eq, because::Message)]
enum ConfigMessage {
    #[message("the Google client id is empty")]
    EmptyClientId,
    #[message("the Google client secret is empty")]
    EmptyClientSecret,
    #[message("the public URL's scheme {0:?} is neither http nor https")]
    UnsupportedScheme(String),
    #[message("the public URL must have no path, query or fragment")]
    NotRoot,
}

impl fmt::Debug for GoogleConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("redirect_url", &self.redirect_url.as_str())
            .finish()
    }
}

/// Google's OAuth endpoints. [`Endpoints::default`] is Google's own, which
/// is all an app uses in production; with the `test-util` feature,
/// [`AuthBuilder::google_endpoints`](crate::AuthBuilder::google_endpoints)
/// points the client elsewhere, such as at a [`fake::FakeGoogle`] (which
/// also needs `axum08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    /// Where the browser is sent to sign in, without a query.
    pub auth: String,
    /// Where the authorization code is exchanged for an access token.
    pub token: String,
    /// Where the access token is checked for the account it grants, without a
    /// query.
    pub tokeninfo: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            auth: String::from("https://accounts.google.com/o/oauth2/v2/auth"),
            token: String::from("https://www.googleapis.com/oauth2/v4/token"),
            tokeninfo: String::from("https://www.googleapis.com/oauth2/v3/tokeninfo"),
        }
    }
}

/// What a started flow does once Google returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Flow {
    /// Sign in, coming back to `next`: a path on this origin, encoded to be
    /// sent as a `Location`.
    SignIn { next: Option<String> },
    /// Register, or reset the credential, with the link `token`.
    Register { token: String },
    /// Switch the signed-in user to Google, for an admin impersonating them
    /// if any.
    Link {
        user: UserId,
        impersonator: Option<UserId>,
    },
}

/// Flows started but not yet returned from Google, keyed by their `state`
/// parameter.
///
/// Entries expire after a TTL and their number is bounded, since anyone can
/// start a flow.
pub(crate) struct PendingStates {
    ttl: Duration,
    // Entries are only ever inserted or removed, never touched, so the least
    // recently used entry is always the oldest.
    entries: LruCache<String, (Instant, Flow)>,
}

impl PendingStates {
    pub(crate) fn new(ttl: Duration, capacity: NonZeroUsize) -> Self {
        Self {
            ttl,
            entries: LruCache::new(capacity),
        }
    }

    fn is_expired(&self, created: Instant, now: Instant) -> bool {
        now.saturating_duration_since(created) >= self.ttl
    }

    /// Records a newly started flow, dropping expired flows and, when full,
    /// the oldest one.
    pub(crate) fn insert(&mut self, state: String, flow: Flow, now: Instant) {
        while let Some((_, &(created, _))) = self.entries.peek_lru() {
            if !self.is_expired(created, now) {
                break;
            }

            self.entries.pop_lru();
        }

        self.entries.push(state, (now, flow));
    }

    /// Removes and returns the flow for `state`, unless it is unknown or has
    /// expired.
    pub(crate) fn take(&mut self, state: &str, now: Instant) -> Option<Flow> {
        let (created, flow) = self.entries.pop(state)?;

        if self.is_expired(created, now) {
            return None;
        }

        Some(flow)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The query Google redirects back with.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Callback {
    pub(crate) code: Option<String>,
    pub(crate) state: Option<String>,
    pub(crate) error: Option<String>,
}

/// A Google account that Google vouched for.
#[derive(Debug)]
pub(crate) struct Account {
    /// The account's stable subject.
    pub(crate) sub: String,
    /// The account's verified email.
    pub(crate) email: String,
}

/// Why Google's answer could not be verified.
#[derive(because::Error)]
pub(crate) struct VerifyError {
    message: VerifyMessage,
    source: Option<Box<VerifySource>>,
}

#[derive(because::Message)]
enum VerifyMessage {
    #[message("the {0} request failed")]
    Request(&'static str),
    #[message("the {0} response is malformed")]
    Malformed(&'static str),
    #[message("Google has not verified the email {0}")]
    Unverified(String),
    #[message("Google reported no subject for {0}")]
    NoSubject(String),
}

#[derive(Debug, because::Source)]
enum VerifySource {
    Reqwest(reqwest::Error),
    Json(serde_json::Error),
}

/// The configured Google client and its pending flows.
pub(crate) struct Provider {
    config: GoogleConfig,
    endpoints: Endpoints,
    /// Built on first use, since building can fail.
    http: OnceLock<reqwest::Client>,
    pending: Mutex<PendingStates>,
}

impl Provider {
    pub(crate) fn new(config: GoogleConfig, endpoints: Endpoints) -> Self {
        if config.redirect_url.path() != REDIRECT_PATH {
            tracing::warn!(
                redirect_url = config.redirect_url.as_str(),
                "Google sign-in: the redirect URL's path is not {REDIRECT_PATH}, where the callback is served"
            );
        }

        tracing::info!(client_id = config.client_id, "Google sign-in enabled");

        Self {
            config,
            endpoints,
            http: OnceLock::new(),
            pending: Mutex::new(PendingStates::new(PENDING_TTL, MAX_PENDING)),
        }
    }

    pub(crate) fn config(&self) -> &GoogleConfig {
        &self.config
    }

    /// Starts `flow`, returning the URL that sends the browser to Google.
    pub(crate) fn start(&self, flow: Flow) -> String {
        let state = crate::core::new_token();
        let url = self.auth_url(&state);
        self.pending().insert(state, flow, Instant::now());
        url
    }

    /// The flow started with `state`, once.
    pub(crate) fn take(&self, state: &str) -> Option<Flow> {
        self.pending().take(state, Instant::now())
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, PendingStates> {
        // The states stay consistent whatever panicked while holding them.
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn auth_url(&self, state: &str) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", self.config.redirect_url.as_str())
            .append_pair("scope", "https://www.googleapis.com/auth/userinfo.email")
            .append_pair("state", state)
            .finish();

        format!("{}?{query}", self.endpoints.auth)
    }

    fn http(&self) -> Result<&reqwest::Client, VerifyError> {
        if let Some(client) = self.http.get() {
            return Ok(client);
        }

        let client = reqwest::Client::builder()
            .build()
            .context(VerifyMessage::Request("client setup"))?;

        Ok(self.http.get_or_init(|| client))
    }

    /// Exchanges the authorization `code` and verifies the account it grants
    /// with `tokeninfo`, which must report a subject and a verified email.
    /// The email is returned lowercased.
    pub(crate) async fn verify(&self, code: &str) -> Result<Account, VerifyError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
        }

        #[derive(Deserialize)]
        struct TokenInfo {
            #[serde(default)]
            sub: String,
            email: String,
            email_verified: String,
        }

        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("code", code)
            .append_pair("client_id", &self.config.client_id)
            .append_pair("client_secret", &self.config.client_secret)
            .append_pair("redirect_uri", self.config.redirect_url.as_str())
            .append_pair("grant_type", "authorization_code")
            .finish();

        let request = self
            .http()?
            .post(&self.endpoints.token)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body);

        let token: TokenResponse = self.fetch("token exchange", request).await?;

        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("access_token", &token.access_token)
            .finish();
        let url = format!("{}?{query}", self.endpoints.tokeninfo);

        let info: TokenInfo = self.fetch("tokeninfo", self.http()?.get(url)).await?;

        if info.email_verified != "true" {
            return Err(VerifyMessage::Unverified(info.email).into());
        }

        if info.sub.is_empty() {
            return Err(VerifyMessage::NoSubject(info.email).into());
        }

        Ok(Account {
            sub: info.sub,
            email: info.email.to_lowercase(),
        })
    }

    async fn fetch<T>(
        &self,
        what: &'static str,
        request: reqwest::RequestBuilder,
    ) -> Result<T, VerifyError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let bytes = request
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .context(VerifyMessage::Request(what))?
            .bytes()
            .await
            .context(VerifyMessage::Request(what))?;

        serde_json::from_slice(&bytes).context(VerifyMessage::Malformed(what))
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::ToOwned;
    use std::vec::Vec;

    use super::*;

    fn states(capacity: usize) -> PendingStates {
        PendingStates::new(PENDING_TTL, NonZeroUsize::new(capacity).unwrap())
    }

    #[test]
    fn take_returns_pending_state_once() {
        let mut states = states(4);
        let now = Instant::now();

        states.insert("a".into(), Flow::SignIn { next: None }, now);

        assert_eq!(
            states.take("a", now + Duration::from_secs(1)),
            Some(Flow::SignIn { next: None })
        );
        assert!(states.take("a", now + Duration::from_secs(1)).is_none());
        assert!(states.take("unknown", now).is_none());
    }

    #[test]
    fn take_rejects_expired_state() {
        let mut states = states(4);
        let now = Instant::now();

        states.insert("a".into(), Flow::SignIn { next: None }, now);

        assert!(states.take("a", now + PENDING_TTL).is_none());
        assert_eq!(states.len(), 0);
    }

    #[test]
    fn insert_evicts_expired_states() {
        let mut states = states(16);
        let now = Instant::now();

        states.insert("old1".into(), Flow::SignIn { next: None }, now);
        states.insert(
            "old2".into(),
            Flow::SignIn { next: None },
            now + Duration::from_secs(60),
        );
        states.insert(
            "fresh".into(),
            Flow::SignIn { next: None },
            now + Duration::from_secs(120),
        );

        // Past the TTL of the first two, but not of "fresh".
        let later = now + PENDING_TTL + Duration::from_secs(60);
        states.insert("new".into(), Flow::SignIn { next: None }, later);

        assert_eq!(states.len(), 2);
        assert!(states.take("old1", later).is_none());
        assert!(states.take("old2", later).is_none());
        assert!(states.take("fresh", later).is_some());
        assert!(states.take("new", later).is_some());
    }

    #[test]
    fn insert_bounds_size_by_dropping_oldest() {
        let mut states = states(3);
        let now = Instant::now();

        for i in 0..10u64 {
            states.insert(
                format!("s{i}"),
                Flow::SignIn { next: None },
                now + Duration::from_secs(i),
            );
        }

        assert_eq!(states.len(), 3);

        let at = now + Duration::from_secs(10);

        for i in 0..7 {
            assert!(states.take(&format!("s{i}"), at).is_none());
        }

        for i in 7..10 {
            assert!(states.take(&format!("s{i}"), at).is_some());
        }
    }

    #[test]
    fn auth_url_carries_the_client_and_state() {
        let provider = Provider::new(
            GoogleConfig {
                client_id: "client".to_owned(),
                client_secret: "secret".to_owned(),
                redirect_url: Url::parse("https://example.com/api/auth/google/redirect").unwrap(),
            },
            Endpoints::default(),
        );

        let url = Url::parse(&provider.start(Flow::SignIn { next: None })).unwrap();
        assert_eq!(url.host_str(), Some("accounts.google.com"));

        let query = url.query_pairs().into_owned().collect::<Vec<_>>();
        let get = |key: &str| {
            query
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };

        assert_eq!(get("response_type"), Some("code"));
        assert_eq!(get("client_id"), Some("client"));
        assert_eq!(
            get("redirect_uri"),
            Some("https://example.com/api/auth/google/redirect")
        );
        assert!(!query.iter().any(|(_, v)| v == "secret"));

        let state = get("state").unwrap();
        assert_eq!(provider.take(state), Some(Flow::SignIn { next: None }));
        assert_eq!(provider.take(state), None);
    }

    #[test]
    fn new_derives_the_redirect_url() {
        for public in [
            "https://example.com",
            "https://example.com/",
            "http://localhost:8080",
        ] {
            let config =
                GoogleConfig::new("client", "secret", &Url::parse(public).unwrap()).unwrap();
            assert_eq!(config.client_id, "client");
            assert_eq!(config.client_secret, "secret");
            assert_eq!(config.redirect_url.path(), REDIRECT_PATH);
            assert_eq!(
                config.redirect_url.origin(),
                Url::parse(public).unwrap().origin()
            );
        }
    }

    #[test]
    fn new_rejects_bad_settings() {
        let url = |s| Url::parse(s).unwrap();
        let ok = url("https://example.com");

        assert_eq!(
            GoogleConfig::new("", "secret", &ok),
            Err(ConfigMessage::EmptyClientId.into())
        );
        assert_eq!(
            GoogleConfig::new("client", "", &ok),
            Err(ConfigMessage::EmptyClientSecret.into())
        );
        assert_eq!(
            GoogleConfig::new("client", "secret", &url("ftp://example.com")),
            Err(ConfigMessage::UnsupportedScheme("ftp".to_owned()).into())
        );

        for public in [
            "https://example.com/app",
            "https://example.com/?a=b",
            "https://example.com/#top",
        ] {
            assert_eq!(
                GoogleConfig::new("client", "secret", &url(public)),
                Err(ConfigMessage::NotRoot.into()),
                "{public}"
            );
        }
    }

    #[test]
    fn debug_hides_the_secret() {
        let config = GoogleConfig {
            client_id: "client".to_owned(),
            client_secret: "secret".to_owned(),
            redirect_url: Url::parse("https://example.com/api/auth/google/redirect").unwrap(),
        };

        assert!(!format!("{config:?}").contains("\"secret\""));
    }
}
