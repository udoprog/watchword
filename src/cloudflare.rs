//! Identifying users behind Cloudflare Access.
//!
//! Access forwards the authenticated user's email in a header and a signed
//! JWT (RS256) in a header and the `CF_Authorization` cookie. The JWT is
//! verified against the team's signing keys published at
//! `https://<team_domain>/cdn-cgi/access/certs`.
//!
//! [`Access`] identifies a request's user by email. The [`Auth`](crate::Auth)
//! service builds on it: it takes the settings as a
//! [`CloudflareConfig`](crate::CloudflareConfig) (see
//! [`AuthBuilder::cloudflare`](crate::AuthBuilder::cloudflare) and
//! [`Auth::set_cloudflare`](crate::Auth::set_cloudflare)), matches the
//! email to an existing user, and signs them in with
//! [`Auth::sign_in_cloudflare`](crate::Auth::sign_in_cloudflare).

use std::borrow::ToOwned;
use std::boxed::Box;
use std::collections::HashMap;
use std::error::Error as StdError;
use std::string::String;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use std::vec::Vec;

use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use because::Context;
use cookie::Cookie;
use http::HeaderMap;
use http::header::COOKIE;
use jiff::Timestamp;
use serde::Deserialize;

use crate::types::normalize_email;

mod provider;
pub(crate) use self::provider::Provider;

/// The header in which Access sends the authenticated user's email.
pub const EMAIL_HEADER: &str = "cf-access-authenticated-user-email";
/// The header in which Access sends its signed JWT.
pub const JWT_HEADER: &str = "cf-access-jwt-assertion";
/// The cookie in which Access keeps its signed JWT.
pub const JWT_COOKIE: &str = "CF_Authorization";

/// Tolerated clock skew when checking `exp` and `nbf`.
const LEEWAY_SECONDS: i64 = 60;

/// Unknown key ids trigger a refetch at most this often, failed or not, so
/// forged tokens cannot make every request fetch the keys.
const MIN_REFETCH_INTERVAL: Duration = Duration::from_secs(60);

/// How long fetching the signing keys may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// How [`Access`] identifies a request's user.
#[derive(Debug, Clone)]
pub struct Config {
    /// The team's host, such as `example.cloudflareaccess.com`.
    pub team_domain: String,
    /// The Access application's audience (AUD) tag.
    pub audience: String,
    /// Accept the email header that Access sets.
    pub trust_email_header: bool,
    /// Require and verify the Access JWT.
    pub verify_jwt: bool,
}

/// Why [`Access`] did not identify a request's user.
#[derive(because::Error)]
pub struct AccessError {
    message: AccessMessage,
    source: Option<AccessSource>,
}

#[derive(because::Message)]
enum AccessMessage {
    #[message("neither the email header nor the JWT is enabled")]
    Disabled,
    #[message("missing {header} header", header = EMAIL_HEADER)]
    MissingEmail,
    #[message("missing Access JWT")]
    MissingJwt,
    #[message("malformed Access JWT")]
    Malformed,
    #[message("unsupported JWT algorithm")]
    UnsupportedAlgorithm,
    #[message("unknown JWT signing key")]
    UnknownKey,
    #[message("invalid JWT signature")]
    BadSignature,
    #[message("JWT audience does not match")]
    WrongAudience,
    #[message("JWT issuer does not match")]
    WrongIssuer,
    #[message("JWT has expired")]
    Expired,
    #[message("JWT is not yet valid")]
    NotYetValid,
    #[message("JWT has no email")]
    MissingJwtEmail,
    #[message("email header does not match the JWT")]
    EmailMismatch,
    #[message("failed to fetch Access signing keys")]
    Fetch,
    #[message("fetching Access signing keys failed recently; retrying within a minute")]
    FetchFailedRecently,
}

#[derive(Debug, because::Source)]
enum AccessSource {
    Fetch(Box<dyn StdError + Send + Sync>),
}

/// An RSA signing key, with `n` and `e` as big-endian bytes.
#[derive(Debug, Clone)]
pub struct Jwk {
    /// The key id, as named by a JWT's `kid`.
    pub kid: String,
    /// The modulus.
    pub n: Vec<u8>,
    /// The public exponent.
    pub e: Vec<u8>,
}

/// Fetches a team's current signing keys.
pub trait KeyFetcher: Send + Sync {
    /// Fetches the signing keys of the team at `team_domain`.
    fn fetch(
        &self,
        team_domain: &str,
    ) -> impl Future<Output = Result<Vec<Jwk>, Box<dyn StdError + Send + Sync>>> + Send;
}

/// Fetches signing keys from Cloudflare over HTTPS.
#[derive(Debug, Clone, Default)]
pub struct HttpKeyFetcher {
    /// Built on the first fetch, since building can fail.
    client: Arc<OnceLock<reqwest::Client>>,
}

impl HttpKeyFetcher {
    /// Fetches with the client shared through `client`. Crate-private so
    /// reqwest stays out of the public API; apps use
    /// [`HttpKeyFetcher::default`].
    pub(crate) fn new(client: Arc<OnceLock<reqwest::Client>>) -> Self {
        Self { client }
    }
}

impl KeyFetcher for HttpKeyFetcher {
    async fn fetch(&self, team_domain: &str) -> Result<Vec<Jwk>, Box<dyn StdError + Send + Sync>> {
        let url = format!("https://{team_domain}/cdn-cgi/access/certs");
        let client = match self.client.get() {
            Some(client) => client,
            None => {
                let client = reqwest::Client::builder().build()?;
                self.client.get_or_init(|| client)
            }
        };

        let body = client
            .get(url)
            .timeout(FETCH_TIMEOUT)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        Ok(parse_jwks(&body)?)
    }
}

/// Why a key set could not be parsed.
#[derive(because::Error)]
pub struct JwksError {
    message: JwksMessage,
    source: Option<Box<JwksSource>>,
}

#[derive(because::Message)]
enum JwksMessage {
    #[message("malformed key set")]
    KeySet,
    #[message("malformed key component")]
    KeyComponent,
}

#[derive(Debug, because::Source)]
enum JwksSource {
    Json(serde_json::Error),
    Base64(base64::DecodeError),
}

/// Parses a JSON Web Key Set, keeping its RSA keys.
pub fn parse_jwks(body: &[u8]) -> Result<Vec<Jwk>, JwksError> {
    #[derive(Deserialize)]
    struct Set {
        keys: Vec<Key>,
    }

    #[derive(Deserialize)]
    struct Key {
        kty: String,
        kid: Option<String>,
        n: Option<String>,
        e: Option<String>,
    }

    let set: Set = serde_json::from_slice(body).context(JwksMessage::KeySet)?;
    let mut keys = Vec::new();

    for key in set.keys {
        let (Some(kid), Some(n), Some(e)) = (key.kid, key.n, key.e) else {
            continue;
        };

        if key.kty != "RSA" {
            continue;
        }

        keys.push(Jwk {
            kid,
            n: URL_SAFE_NO_PAD
                .decode(n)
                .context(JwksMessage::KeyComponent)?,
            e: URL_SAFE_NO_PAD
                .decode(e)
                .context(JwksMessage::KeyComponent)?,
        });
    }

    Ok(keys)
}

#[derive(Default)]
struct KeyCache {
    keys: HashMap<String, PublicKeyComponents<Vec<u8>>>,
    /// When the keys were last fetched or a fetch was last attempted.
    attempted_at: Option<Instant>,
    failed: bool,
}

/// Identifies the user of a request that came through Cloudflare Access.
pub struct Access<F = HttpKeyFetcher> {
    config: Config,
    fetcher: F,
    cache: Mutex<KeyCache>,
    /// Held while fetching, so concurrent requests share one fetch.
    fetching: tokio::sync::Mutex<()>,
}

impl Access<HttpKeyFetcher> {
    /// Identifies users as `config` says, fetching keys from Cloudflare.
    pub fn new(config: Config) -> Self {
        Self::with_fetcher(config, HttpKeyFetcher::default())
    }
}

impl<F> Access<F>
where
    F: KeyFetcher,
{
    /// Identifies users as `config` says, fetching keys with `fetcher`.
    pub fn with_fetcher(config: Config, fetcher: F) -> Self {
        Self {
            config,
            fetcher,
            cache: Mutex::new(KeyCache::default()),
            fetching: tokio::sync::Mutex::new(()),
        }
    }

    /// Returns the normalized email of the request's user.
    ///
    /// With both sources enabled, the header's email must match the JWT's.
    pub async fn email(&self, headers: &HeaderMap) -> Result<String, AccessError> {
        self.email_at(headers, Timestamp::now()).await
    }

    async fn email_at(&self, headers: &HeaderMap, now: Timestamp) -> Result<String, AccessError> {
        let header_email = if self.config.trust_email_header {
            let email = headers
                .get(EMAIL_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(normalize_email)
                .filter(|e| !e.is_empty())
                .context(AccessMessage::MissingEmail)?;
            Some(email)
        } else {
            None
        };

        if !self.config.verify_jwt {
            return header_email.context(AccessMessage::Disabled);
        }

        let token = jwt_from_headers(headers).context(AccessMessage::MissingJwt)?;
        let jwt_email = self.verify_jwt(&token, now).await?;

        if let Some(header_email) = header_email
            && header_email != jwt_email
        {
            return Err(AccessMessage::EmailMismatch.into());
        }

        Ok(jwt_email)
    }

    /// Verifies an Access JWT and returns its normalized email.
    async fn verify_jwt(&self, token: &str, now: Timestamp) -> Result<String, AccessError> {
        #[derive(Deserialize)]
        struct Header {
            alg: String,
            kid: String,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Audience {
            One(String),
            Many(Vec<String>),
        }

        #[derive(Deserialize)]
        struct Claims {
            aud: Audience,
            iss: String,
            exp: i64,
            nbf: Option<i64>,
            email: Option<String>,
        }

        let Some((signed, signature)) = token.rsplit_once('.') else {
            return Err(AccessMessage::Malformed.into());
        };

        let Some((header, claims)) = signed.split_once('.') else {
            return Err(AccessMessage::Malformed.into());
        };

        if claims.contains('.') {
            return Err(AccessMessage::Malformed.into());
        }

        let header: Header = decode_part(header)?;

        if header.alg != "RS256" {
            return Err(AccessMessage::UnsupportedAlgorithm.into());
        }

        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| AccessMessage::Malformed)?;
        let key = self.key(&header.kid).await?;

        key.verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
            .map_err(|_| AccessMessage::BadSignature)?;

        let claims: Claims = decode_part(claims)?;

        let audience_matches = match &claims.aud {
            Audience::One(aud) => *aud == self.config.audience,
            Audience::Many(auds) => auds.contains(&self.config.audience),
        };

        if !audience_matches {
            return Err(AccessMessage::WrongAudience.into());
        }

        if claims.iss != format!("https://{}", self.config.team_domain) {
            return Err(AccessMessage::WrongIssuer.into());
        }

        let now = now.as_second();

        if claims.exp.saturating_add(LEEWAY_SECONDS) <= now {
            return Err(AccessMessage::Expired.into());
        }

        if claims
            .nbf
            .is_some_and(|nbf| nbf.saturating_sub(LEEWAY_SECONDS) > now)
        {
            return Err(AccessMessage::NotYetValid.into());
        }

        let email = claims
            .email
            .as_deref()
            .map(normalize_email)
            .filter(|e| !e.is_empty())
            .context(AccessMessage::MissingJwtEmail)?;

        Ok(email)
    }

    fn cache(&self) -> MutexGuard<'_, KeyCache> {
        // Each write to the cache is whole, so a poisoned one is still good.
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Looks up a signing key, refetching the key set when `kid` is unknown.
    async fn key(&self, kid: &str) -> Result<PublicKeyComponents<Vec<u8>>, AccessError> {
        if let Some(key) = self.cache().keys.get(kid) {
            return Ok(key.clone());
        }

        let _fetching = self.fetching.lock().await;

        // Another request may have fetched while this one waited.
        if let Some(key) = self.cached_key(kid)? {
            return Ok(key);
        }

        self.cache().attempted_at = Some(Instant::now());
        let result = self.fetcher.fetch(&self.config.team_domain).await;

        let mut cache = self.cache();
        cache.failed = result.is_err();
        let keys = result.context(AccessMessage::Fetch)?;

        cache.keys = keys
            .into_iter()
            .map(|k| {
                (
                    k.kid,
                    PublicKeyComponents {
                        n: strip_leading_zeros(k.n),
                        e: strip_leading_zeros(k.e),
                    },
                )
            })
            .collect();

        cache
            .keys
            .get(kid)
            .cloned()
            .context(AccessMessage::UnknownKey)
    }

    /// A cached key, `None` when the keys may be refetched, or an error when
    /// they were fetched too recently to try again.
    fn cached_key(&self, kid: &str) -> Result<Option<PublicKeyComponents<Vec<u8>>>, AccessError> {
        let cache = self.cache();

        if let Some(key) = cache.keys.get(kid) {
            return Ok(Some(key.clone()));
        }

        if cache
            .attempted_at
            .is_some_and(|at| at.elapsed() < MIN_REFETCH_INTERVAL)
        {
            let message = if cache.failed {
                AccessMessage::FetchFailedRecently
            } else {
                AccessMessage::UnknownKey
            };

            return Err(message.into());
        }

        Ok(None)
    }
}

/// Key components must be minimal big-endian integers.
fn strip_leading_zeros(bytes: Vec<u8>) -> Vec<u8> {
    bytes.into_iter().skip_while(|&b| b == 0).collect()
}

fn decode_part<T>(part: &str) -> Result<T, AccessError>
where
    T: for<'de> Deserialize<'de>,
{
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| AccessMessage::Malformed)?;
    Ok(serde_json::from_slice(&bytes).map_err(|_| AccessMessage::Malformed)?)
}

/// Whether the request carries anything Cloudflare Access adds: its email
/// header, its JWT header or its cookie. Whether it is valid is another
/// matter; see [`Access::email`].
pub fn presents_access(headers: &HeaderMap) -> bool {
    headers.contains_key(EMAIL_HEADER)
        || headers.contains_key(JWT_HEADER)
        || headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(Cookie::split_parse)
            .filter_map(Result::ok)
            .any(|c| c.name() == JWT_COOKIE)
}

fn jwt_from_headers(headers: &HeaderMap) -> Option<String> {
    if let Some(token) = headers.get(JWT_HEADER).and_then(|v| v.to_str().ok()) {
        return Some(token.to_owned());
    }

    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(Result::ok)
        .find(|c| c.name() == JWT_COOKIE)
        .map(|c| c.value().to_owned())
}

#[cfg(test)]
mod tests;
