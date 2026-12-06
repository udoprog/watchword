//! Route-level tests over `MemoryStore`, driving the router with
//! `tower::ServiceExt::oneshot`.

use std::borrow::ToOwned;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::string::String;
use std::string::ToString;
use std::time::Duration;

use axum08::Router;
use axum08::body::Body;
use axum08::extract::connect_info::MockConnectInfo;
use axum08::http::{HeaderMap, Method, Request, StatusCode, header};
use axum08::routing::get;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{LiveSession, SignedIn, routes};
use crate::store::{Session, User};
use crate::types::{
    Access, CreatedUser, LoginRequest, Method as UserMethod, RegisterRequest, Role, UserChange,
    UserInfo,
};
use crate::{Auth, BootstrapAdmin, MemoryStore, generate_session_key};

const PASSWORD: &str = "password1";

fn auth() -> Auth {
    Auth::builder(MemoryStore::new(), generate_session_key()).build()
}

fn router(auth: &Auth) -> Router {
    routes()
        .route(
            "/tile",
            get(|LiveSession(id): LiveSession| async move { id }),
        )
        .with_state(auth.clone())
        .layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))))
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    /// The `Cookie` header a browser sends back for the response's
    /// `Set-Cookie`.
    fn cookie(&self) -> String {
        let set = self.headers[header::SET_COOKIE].to_str().unwrap();
        cookie::Cookie::parse(set).unwrap().stripped().to_string()
    }

    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> Answer {
    page_call(app, method, uri, cookie, None, body).await
}

/// As [`call`], with an optional page credential.
async fn page_call(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    page: Option<&str>,
    body: Option<Value>,
) -> Answer {
    let mut request = Request::builder().method(method).uri(uri);

    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    if let Some(page) = page {
        request = request.header(crate::PAGE_SESSION_HEADER, page);
    }

    let request = match body {
        Some(body) => request
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => request.body(Body::empty()),
    }
    .unwrap();

    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum08::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();

    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };

    Answer {
        status,
        headers,
        body,
    }
}

/// Registers through a `/register/{token}` URL, returning the cookie.
async fn register(app: &Router, token: &str) -> String {
    let path = format!("/api/auth/register/{token}");
    let answer = call(
        app,
        Method::POST,
        &path,
        None,
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    answer.cookie()
}

/// Bootstraps and registers the admin `root`, returning their cookie.
async fn admin(auth: &Auth, app: &Router) -> String {
    let link = auth
        .bootstrap_admin(&BootstrapAdmin::login("root"))
        .await
        .unwrap()
        .link()
        .cloned()
        .unwrap();
    register(app, &link.token).await
}

/// Creates and registers the regular user `login`, returning their id and
/// cookie.
async fn regular(app: &Router, admin: &str, login: &str) -> (u64, String) {
    let created = call(
        app,
        Method::POST,
        "/api/auth/users",
        Some(admin),
        Some(json!({ "login": login, "email": null, "role": "regular" })),
    )
    .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    let created: CreatedUser = serde_json::from_value(created.body).unwrap();
    let cookie = register(app, &created.link.token).await;
    (created.entry.user.id.0, cookie)
}

#[tokio::test]
async fn config_me_and_registration() {
    let auth = auth();
    let app = router(&auth);

    let config = call(&app, Method::GET, "/api/auth/config", None, None).await;
    assert_eq!(config.status, StatusCode::OK);
    assert_eq!(
        config.body,
        json!({ "password": true, "google": false, "cloudflare": false, "logins": true })
    );

    let me = call(&app, Method::GET, "/api/auth/me", None, None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me.body, json!({ "error": "unauthorized" }));

    let unknown = call(&app, Method::GET, "/api/auth/register/nope", None, None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.error(), "not_found");

    let link = auth
        .bootstrap_admin(&BootstrapAdmin::login("root"))
        .await
        .unwrap()
        .link()
        .cloned()
        .unwrap();
    let token = &link.token;
    let path = format!("/api/auth/register/{token}");

    let info = call(&app, Method::GET, &path, None, None).await;
    assert_eq!(info.status, StatusCode::OK);
    assert_eq!(
        info.body,
        json!({ "login": "root", "email": null, "google": false })
    );

    let short = call(
        &app,
        Method::POST,
        &path,
        None,
        Some(json!({ "password": "short" })),
    )
    .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST);
    assert_eq!(short.error(), "invalid");
    assert_eq!(
        short.body["detail"],
        json!({ "reason": "password_too_short", "min": 8 })
    );

    let registered = call(
        &app,
        Method::POST,
        &path,
        None,
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(registered.status, StatusCode::OK);
    let cookie = registered.cookie();
    assert!(cookie.starts_with("session="), "{cookie}");
    let user: UserInfo = serde_json::from_value(registered.body).unwrap();
    assert_eq!(user.login.as_deref(), Some("root"));
    assert_eq!(user.role, Role::Admin);

    let me = call(&app, Method::GET, "/api/auth/me", Some(&cookie), None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(serde_json::from_value::<UserInfo>(me.body).unwrap(), user);

    let used = call(&app, Method::GET, &path, None, None).await;
    assert_eq!(used.status, StatusCode::GONE);
    let used = call(
        &app,
        Method::POST,
        &path,
        None,
        Some(json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(used.status, StatusCode::GONE);
    assert_eq!(used.error(), "gone");
}

#[tokio::test]
async fn login_and_logout() {
    let auth = auth();
    let app = router(&auth);
    let first = admin(&auth, &app).await;

    let wrong = call(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(json!({ "login": "root", "password": "wrong-password" })),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(!wrong.headers.contains_key(header::SET_COOKIE));

    let malformed = call(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(json!({ "login": 1 })),
    )
    .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.error(), "invalid");
    // Why it was malformed is logged, not sent.
    assert_eq!(
        malformed.body["detail"],
        json!({ "reason": "malformed_request" })
    );

    let login = json!({ "login": "root", "password": PASSWORD });
    let signed_in = call(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(login.clone()),
    )
    .await;
    assert_eq!(signed_in.status, StatusCode::OK);
    assert_eq!(signed_in.body["login"], "root");
    let second = signed_in.cookie();
    assert_ne!(first, second);

    let logout = call(&app, Method::POST, "/api/auth/logout", Some(&second), None).await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    let clear = logout.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        clear.starts_with("session=;") && clear.contains("Max-Age=0"),
        "{clear}"
    );

    let me = call(&app, Method::GET, "/api/auth/me", Some(&second), None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    let me = call(&app, Method::GET, "/api/auth/me", Some(&first), None).await;
    assert_eq!(me.status, StatusCode::OK);

    // Signing out without a session still clears the cookie.
    let logout = call(&app, Method::POST, "/api/auth/logout", None, None).await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);

    // Without connect info the client's address is unknown.
    let bare = routes().with_state(auth.clone());
    let refused = call(&bare, Method::POST, "/api/auth/login", None, Some(login)).await;
    assert_eq!(refused.status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn admin_routes() {
    let auth = auth();
    let app = router(&auth);
    let root = admin(&auth, &app).await;
    let (bob, bob_cookie) = regular(&app, &root, "bob").await;
    let bob_path = format!("/api/auth/users/{bob}");

    // Not an admin.
    let refused = call(
        &app,
        Method::GET,
        "/api/auth/users",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.error(), "forbidden");
    let refused = call(&app, Method::GET, "/api/auth/users", None, None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    let users = call(&app, Method::GET, "/api/auth/users", Some(&root), None).await;
    assert_eq!(users.status, StatusCode::OK);
    assert_eq!(users.body.as_array().unwrap().len(), 2);

    // A taken login.
    let taken = call(
        &app,
        Method::POST,
        "/api/auth/users",
        Some(&root),
        Some(json!({ "login": "bob", "email": null, "role": "regular" })),
    )
    .await;
    assert_eq!(taken.status, StatusCode::CONFLICT);
    assert_eq!(
        taken.body,
        json!({ "error": "conflict", "detail": "login" })
    );

    // Admin rights apply as soon as they are granted.
    let promote = call(
        &app,
        Method::PATCH,
        &bob_path,
        Some(&root),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(promote.status, StatusCode::OK);
    assert_eq!(promote.body["role"], "admin");
    let users = call(
        &app,
        Method::GET,
        "/api/auth/users",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(users.status, StatusCode::OK);
    let demote = call(
        &app,
        Method::PATCH,
        &bob_path,
        Some(&root),
        Some(json!({ "role": "regular" })),
    )
    .await;
    assert_eq!(demote.status, StatusCode::OK);
    let users = call(
        &app,
        Method::GET,
        "/api/auth/users",
        Some(&bob_cookie),
        None,
    )
    .await;
    assert_eq!(users.status, StatusCode::FORBIDDEN);

    // Not on oneself.
    let me = call(&app, Method::GET, "/api/auth/me", Some(&root), None).await;
    let root_path = format!("/api/auth/users/{}", me.body["id"]);
    let own_role = call(
        &app,
        Method::PATCH,
        &root_path,
        Some(&root),
        Some(json!({ "role": "regular" })),
    )
    .await;
    assert_eq!(own_role.status, StatusCode::FORBIDDEN);
    let own_delete = call(&app, Method::DELETE, &root_path, Some(&root), None).await;
    assert_eq!(own_delete.status, StatusCode::FORBIDDEN);
    let own_revoke = call(
        &app,
        Method::POST,
        &format!("{root_path}/revoke"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(own_revoke.status, StatusCode::FORBIDDEN);

    // Ids that are not users.
    let bad = call(
        &app,
        Method::DELETE,
        "/api/auth/users/bob",
        Some(&root),
        None,
    )
    .await;
    assert_eq!(bad.status, StatusCode::NOT_FOUND);
    let missing = call(
        &app,
        Method::POST,
        "/api/auth/users/9999/link",
        Some(&root),
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // Links.
    let link = call(
        &app,
        Method::POST,
        &format!("{bob_path}/link"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(link.status, StatusCode::OK);
    let token = link.body["token"].as_str().unwrap().to_owned();
    let info = call(
        &app,
        Method::GET,
        &format!("/api/auth/register/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(info.status, StatusCode::OK);
    let revoked = call(
        &app,
        Method::DELETE,
        &format!("{bob_path}/link"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    let info = call(
        &app,
        Method::GET,
        &format!("/api/auth/register/{token}"),
        None,
        None,
    )
    .await;
    assert_eq!(info.status, StatusCode::GONE);

    // Sign out everywhere; bob can sign in again.
    let out = call(
        &app,
        Method::POST,
        &format!("{bob_path}/sign-out"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    let me = call(&app, Method::GET, "/api/auth/me", Some(&bob_cookie), None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    let again = call(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(json!({ "login": "bob", "password": PASSWORD })),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK);
    let bob_cookie = again.cookie();

    // Revoke access; bob cannot.
    let revoke = call(
        &app,
        Method::POST,
        &format!("{bob_path}/revoke"),
        Some(&root),
        None,
    )
    .await;
    assert_eq!(revoke.status, StatusCode::OK);
    assert_eq!(revoke.body["access"], "revoked");
    let me = call(&app, Method::GET, "/api/auth/me", Some(&bob_cookie), None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);

    let deleted = call(&app, Method::DELETE, &bob_path, Some(&root), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let users = call(&app, Method::GET, "/api/auth/users", Some(&root), None).await;
    assert_eq!(users.body.as_array().unwrap().len(), 1);
}

/// The `/users/{id}` routes a non-admin may use, where the `authorize` hook
/// allows it.
#[tokio::test]
async fn authorized_routes() {
    let auth = Auth::builder(MemoryStore::new(), generate_session_key())
        .authorize(|actor, _, target| async move {
            actor.login.as_deref() == Some("helpdesk") && !target.is_admin()
        })
        .build();
    let app = router(&auth);
    let root = admin(&auth, &app).await;
    let (_, desk) = regular(&app, &root, "helpdesk").await;
    let (erin, erin_cookie) = regular(&app, &root, "erin").await;
    let erin_path = format!("/api/auth/users/{erin}");

    let renamed = call(
        &app,
        Method::PATCH,
        &erin_path,
        Some(&desk),
        Some(json!({ "login": "erin2" })),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["login"], "erin2");

    let promoted = call(
        &app,
        Method::PATCH,
        &erin_path,
        Some(&desk),
        Some(json!({ "role": "admin" })),
    )
    .await;
    assert_eq!(promoted.status, StatusCode::FORBIDDEN);

    for (method, path, status) in [
        (Method::POST, format!("{erin_path}/link"), StatusCode::OK),
        (
            Method::DELETE,
            format!("{erin_path}/link"),
            StatusCode::NO_CONTENT,
        ),
        (
            Method::POST,
            format!("{erin_path}/sign-out"),
            StatusCode::NO_CONTENT,
        ),
        (Method::POST, format!("{erin_path}/revoke"), StatusCode::OK),
        (Method::DELETE, erin_path.clone(), StatusCode::FORBIDDEN),
        (
            Method::GET,
            "/api/auth/users".to_owned(),
            StatusCode::FORBIDDEN,
        ),
        (
            Method::POST,
            "/api/auth/users/1/link".to_owned(),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let answer = call(&app, method.clone(), &path, Some(&desk), None).await;
        assert_eq!(answer.status, status, "{method} {path}: {}", answer.body);
    }

    // Erin's sessions ended, and the hook would not allow her anyway.
    let refused = call(
        &app,
        Method::POST,
        "/api/auth/users/1/sign-out",
        Some(&erin_cookie),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn account_routes() {
    let auth = auth();
    let app = router(&auth);
    let root = admin(&auth, &app).await;
    let login = json!({ "login": "root", "password": PASSWORD });
    let other = call(&app, Method::POST, "/api/auth/login", None, Some(login))
        .await
        .cookie();

    let renamed = call(
        &app,
        Method::PATCH,
        "/api/auth/account",
        Some(&root),
        Some(json!({ "login": "boss", "email": "Boss@Example.com" })),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["login"], "boss");
    assert_eq!(renamed.body["email"], "boss@example.com");

    let role = call(
        &app,
        Method::PATCH,
        "/api/auth/account",
        Some(&root),
        Some(json!({ "role": "regular" })),
    )
    .await;
    assert_eq!(role.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        role.body["detail"],
        json!({ "reason": "role_not_changeable" })
    );

    let wrong = call(
        &app,
        Method::POST,
        "/api/auth/account/password",
        Some(&root),
        Some(json!({ "old_password": "wrong-password", "new_password": "password2" })),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.error(), "invalid");
    assert_eq!(
        wrong.body["detail"],
        json!({ "reason": "password_incorrect" })
    );

    let changed = call(
        &app,
        Method::POST,
        "/api/auth/account/password",
        Some(&root),
        Some(json!({ "old_password": PASSWORD, "new_password": "password2" })),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK);
    assert_eq!(changed.body["login"], "boss");

    // This session stays, the other one ends.
    let me = call(&app, Method::GET, "/api/auth/me", Some(&root), None).await;
    assert_eq!(me.status, StatusCode::OK);
    let me = call(&app, Method::GET, "/api/auth/me", Some(&other), None).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn impersonation() {
    let auth = auth();
    let app = router(&auth);
    let root = admin(&auth, &app).await;

    // A pending user may be impersonated.
    let created = call(
        &app,
        Method::POST,
        "/api/auth/users",
        Some(&root),
        Some(json!({ "login": "pat", "email": null, "role": "regular" })),
    )
    .await;
    let created: CreatedUser = serde_json::from_value(created.body).unwrap();
    let path = format!("/api/auth/users/{}/impersonate", created.entry.user.id);

    let refused = call(&app, Method::POST, &path, Some(&root), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // With impersonation on.
    let auth = Auth::builder(MemoryStore::new(), generate_session_key())
        .impersonation(true)
        .build();
    let app = router(&auth);
    let root = admin(&auth, &app).await;
    let created = call(
        &app,
        Method::POST,
        "/api/auth/users",
        Some(&root),
        Some(json!({ "login": "pat", "email": null, "role": "regular" })),
    )
    .await;
    let created: CreatedUser = serde_json::from_value(created.body).unwrap();
    let path = format!("/api/auth/users/{}/impersonate", created.entry.user.id);

    // Impersonating answers a page session and leaves the cookie alone.
    let as_pat = call(&app, Method::POST, &path, Some(&root), None).await;
    assert_eq!(as_pat.status, StatusCode::OK, "{}", as_pat.body);
    assert!(!as_pat.headers.contains_key(header::SET_COOKIE));
    assert_eq!(as_pat.body["user"]["login"], "pat");
    let page = as_pat.body["credential"].as_str().unwrap().to_owned();
    let page = Some(page.as_str());
    let as_page =
        |method, uri: &'static str, body| page_call(&app, method, uri, Some(&root), page, body);

    let me = as_page(Method::GET, "/api/auth/me", None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["access"], "pending");

    // Both answers name the admin acting as pat; the admin's own do not.
    let root_me = call(&app, Method::GET, "/api/auth/me", Some(&root), None).await;
    assert_eq!(root_me.body["login"], "root");
    assert!(root_me.body.get("impersonated_by").is_none());
    let by = json!({ "id": root_me.body["id"], "name": "root" });
    assert_eq!(as_pat.body["user"]["impersonated_by"], by);
    assert_eq!(me.body["impersonated_by"], by);

    // So do the account routes, which answer with the own user.
    let rename = Some(json!({ "login": "patty" }));
    let renamed = as_page(Method::PATCH, "/api/auth/account", rename).await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.body["login"], "patty");
    assert_eq!(renamed.body["impersonated_by"], by);

    // Only an impersonated session can stop.
    let stop = "/api/auth/impersonate/stop";
    let refused = call(&app, Method::POST, stop, Some(&root), None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let refused = call(&app, Method::POST, stop, None, None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    // Nor impersonate again from it (pat is not an admin anyway).
    let refused = page_call(&app, Method::POST, &path, Some(&root), page, None).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // Nor sign in from it, which would replace the admin's cookie.
    let login = Some(json!({ "login": "root", "password": PASSWORD }));
    let refused = as_page(Method::POST, "/api/auth/login", login).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(!refused.headers.contains_key(header::SET_COOKIE));

    // Stopping ends pat's session and nothing else, with no cookie.
    let back = as_page(Method::POST, stop, None).await;
    assert_eq!(back.status, StatusCode::NO_CONTENT);
    assert!(!back.headers.contains_key(header::SET_COOKIE));
    let gone = as_page(Method::GET, "/api/auth/me", None).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    let me = call(&app, Method::GET, "/api/auth/me", Some(&root), None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["login"], "root");

    // Signing out in a page does the same.
    let as_pat = call(&app, Method::POST, &path, Some(&root), None).await;
    let page = as_pat.body["credential"].as_str().unwrap();
    let me = page_call(
        &app,
        Method::GET,
        "/api/auth/me",
        Some(&root),
        Some(page),
        None,
    )
    .await;
    assert_eq!(me.body["login"], "patty");
    let out = page_call(
        &app,
        Method::POST,
        "/api/auth/logout",
        Some(&root),
        Some(page),
        None,
    )
    .await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert!(!out.headers.contains_key(header::SET_COOKIE));
    let gone = page_call(
        &app,
        Method::GET,
        "/api/auth/me",
        Some(&root),
        Some(page),
        None,
    )
    .await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    let me = call(&app, Method::GET, "/api/auth/me", Some(&root), None).await;
    assert_eq!(me.body["login"], "root");
}

/// The session a request with `cookie` is signed in with, as the
/// [`SignedIn`] extractor would load it.
async fn loaded(auth: &Auth, cookie: &str) -> Option<SignedIn> {
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    let id = auth.session_id(&headers)?;
    let (user, session) = auth.session(&id).await.unwrap()?;
    Some(SignedIn { user, session })
}

/// The session a page's request with `cookie` and `credential` is signed
/// in with.
async fn loaded_page(auth: &Auth, cookie: &str, credential: &str) -> Option<SignedIn> {
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());
    headers.insert(crate::PAGE_SESSION_HEADER, credential.parse().unwrap());
    let (user, session) = auth.request_session(&headers).await.unwrap()?;
    Some(SignedIn { user, session })
}

/// An impersonated session ends when its admin is demoted or revoked: the
/// extractors refuse it, its guard ends and the live cache forgets it.
#[tokio::test]
async fn impersonation_ends_with_its_admin() {
    let auth = Auth::builder(MemoryStore::new(), generate_session_key())
        .impersonation(true)
        .build();
    let app = router(&auth);
    let root_cookie = admin(&auth, &app).await;
    let root = loaded(&auth, &root_cookie).await.unwrap().user;
    let (pat, pat_cookie) = regular(&app, &root_cookie, "pat").await;

    // A second admin, boss, who impersonates pat.
    let created = auth
        .create_user(
            &root,
            &Session::unstored(&root),
            &crate::NewUser {
                login: Some("boss".to_owned()),
                email: None,
                role: Role::Admin,
            },
        )
        .await
        .unwrap();
    let boss = register(&app, &created.1.token).await;
    let boss_id = created.0.user.id;
    let path = format!("/api/auth/users/{pat}/impersonate");
    let me = "/api/auth/me";

    let as_pat = call(&app, Method::POST, &path, Some(&boss), None).await;
    assert_eq!(as_pat.status, StatusCode::OK);
    let as_pat = as_pat.body["credential"].as_str().unwrap().to_owned();
    let signed_in = loaded_page(&auth, &boss, &as_pat).await.unwrap();
    let guard = auth.guard(&signed_in.user, &signed_in.session);
    let tile = page_call(&app, Method::GET, "/tile", Some(&boss), Some(&as_pat), None).await;
    assert_eq!(tile.status, StatusCode::OK);

    // A change that leaves boss an admin keeps it.
    let rename = UserChange {
        login: Some(Some("chief".to_owned())),
        ..UserChange::default()
    };
    auth.update_user(&root, &Session::unstored(&root), boss_id, &rename)
        .await
        .unwrap();
    assert!(tokio::time::timeout(BRIEFLY, guard.ended()).await.is_err());
    let answer = page_call(&app, Method::GET, me, Some(&boss), Some(&as_pat), None).await;
    assert_eq!(answer.status, StatusCode::OK);

    // Demoting boss ends it, but not boss's own session.
    auth.set_role(&root, &Session::unstored(&root), boss_id, Role::Regular)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();
    let tile = page_call(&app, Method::GET, "/tile", Some(&boss), Some(&as_pat), None).await;
    assert_eq!(tile.status, StatusCode::UNAUTHORIZED);
    let answer = page_call(&app, Method::GET, me, Some(&boss), Some(&as_pat), None).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let answer = call(&app, Method::GET, me, Some(&boss), None).await;
    assert_eq!(answer.status, StatusCode::OK);

    // Promoting boss again does not bring it back.
    auth.set_role(&root, &Session::unstored(&root), boss_id, Role::Admin)
        .await
        .unwrap();
    let answer = page_call(&app, Method::GET, me, Some(&boss), Some(&as_pat), None).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    // Revoking boss ends a new one too; stopping it is then refused as
    // signed out.
    let as_pat = call(&app, Method::POST, &path, Some(&boss), None).await;
    assert_eq!(as_pat.status, StatusCode::OK);
    let as_pat = as_pat.body["credential"].as_str().unwrap().to_owned();
    let signed_in = loaded_page(&auth, &boss, &as_pat).await.unwrap();
    let guard = auth.guard(&signed_in.user, &signed_in.session);
    let tile = page_call(&app, Method::GET, "/tile", Some(&boss), Some(&as_pat), None).await;
    assert_eq!(tile.status, StatusCode::OK);

    auth.revoke_access(&root, &Session::unstored(&root), boss_id)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();
    let tile = page_call(&app, Method::GET, "/tile", Some(&boss), Some(&as_pat), None).await;
    assert_eq!(tile.status, StatusCode::UNAUTHORIZED);
    let answer = page_call(&app, Method::GET, me, Some(&boss), Some(&as_pat), None).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    let stop = "/api/auth/impersonate/stop";
    let answer = page_call(&app, Method::POST, stop, Some(&boss), Some(&as_pat), None).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    // pat's own sessions are untouched.
    assert!(loaded(&auth, &pat_cookie).await.is_some());
}

#[tokio::test]
async fn live_session() {
    let auth = auth();
    let app = router(&auth);

    let refused = call(&app, Method::GET, "/tile", None, None).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    let root = admin(&auth, &app).await;
    let tile = call(&app, Method::GET, "/tile", Some(&root), None).await;
    assert_eq!(tile.status, StatusCode::OK);
    assert_eq!(auth.live_cache().len(), 1);
    let tile = call(&app, Method::GET, "/tile", Some(&root), None).await;
    assert_eq!(tile.status, StatusCode::OK);

    // Signing out ends the cached session at once.
    call(&app, Method::POST, "/api/auth/logout", Some(&root), None).await;
    assert_eq!(auth.live_cache().len(), 0);
    let tile = call(&app, Method::GET, "/tile", Some(&root), None).await;
    assert_eq!(tile.status, StatusCode::UNAUTHORIZED);
}

/// The admin `root`, registered through the service, as an extractor would
/// load them.
async fn signed_in(auth: &Auth) -> SignedIn {
    let link = auth
        .bootstrap_admin(&BootstrapAdmin::login("root"))
        .await
        .unwrap()
        .link()
        .cloned()
        .unwrap();
    let token = &link.token;
    let request = RegisterRequest {
        password: PASSWORD.to_owned(),
    };
    let (user, session) = auth.register(token, &request).await.unwrap();
    SignedIn { user, session }
}

const WAIT: Duration = Duration::from_secs(5);
const BRIEFLY: Duration = Duration::from_millis(100);

#[tokio::test]
async fn guard_ends_on_sign_out() {
    let auth = auth();
    let root = signed_in(&auth).await;
    let guard = auth.guard(&root.user, &root.session);

    // Ending another session of the user keeps this one.
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let login = LoginRequest {
        login: "root".to_owned(),
        password: PASSWORD.to_owned(),
    };
    let (_, other) = auth.sign_in_password(address, &login).await.unwrap();
    auth.sign_out(&other.id).await.unwrap();
    assert!(tokio::time::timeout(BRIEFLY, guard.ended()).await.is_err());

    auth.sign_out(&root.session.id).await.unwrap();
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();
    // And it stays ended.
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();
}

#[tokio::test]
async fn guard_follows_user_changes() {
    let auth = auth();
    let root = signed_in(&auth).await;
    let (pat, _) = auth
        .create_user(
            &root.user,
            &root.session,
            &crate::NewUser {
                login: Some("pat".to_owned()),
                email: None,
                role: Role::Regular,
            },
        )
        .await
        .unwrap();

    let guard = auth.guard(&root.user, &root.session);

    // Another user's change is not this socket's.
    let rename = UserChange {
        login: Some(Some("patty".to_owned())),
        ..UserChange::default()
    };
    auth.update_user(&root.user, &root.session, pat.user.id, &rename)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(BRIEFLY, guard.changed())
            .await
            .is_err()
    );

    let rename = UserChange {
        login: Some(Some("boss".to_owned())),
        ..UserChange::default()
    };
    auth.update_user(&root.user, &root.session, root.user.id, &rename)
        .await
        .unwrap();
    let info = tokio::time::timeout(WAIT, guard.changed()).await.unwrap();
    assert_eq!(info.login.as_deref(), Some("boss"));

    // A credential change elsewhere keeps the session it was made from:
    // here, another one.
    let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let login = LoginRequest {
        login: "boss".to_owned(),
        password: PASSWORD.to_owned(),
    };
    let (user, other) = auth.sign_in_password(address, &login).await.unwrap();
    let change = crate::PasswordChange {
        old_password: Some(PASSWORD.to_owned()),
        new_password: "password2".to_owned(),
    };
    auth.change_password(&user, &other, &change).await.unwrap();
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();
}

/// The guard keeps the user as last seen, for a socket's own checks, and
/// reading it does not consume what `changed` reports.
#[tokio::test]
async fn guard_keeps_the_user_as_last_seen() {
    let auth = auth();
    let root = signed_in(&auth).await;
    let (ada, token) = auth
        .create_user(
            &root.user,
            &root.session,
            &crate::NewUser {
                login: Some("ada".to_owned()),
                email: None,
                role: Role::Admin,
            },
        )
        .await
        .unwrap();
    let request = RegisterRequest {
        password: PASSWORD.to_owned(),
    };
    let (user, session) = auth.register(&token.token, &request).await.unwrap();
    assert_eq!(user.id, ada.user.id);

    let guard = auth.guard(&user, &session);
    let watched = guard.watch_user();
    assert_eq!(guard.user(), user.info());
    assert!(watched.borrow().is_admin());

    let demoted = auth
        .set_role(&root.user, &root.session, ada.user.id, Role::Regular)
        .await
        .unwrap();

    let mut follower = watched.clone();
    tokio::time::timeout(WAIT, follower.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(!watched.borrow().is_admin());
    assert_eq!(guard.user(), demoted.info());

    // `changed` still reports the change.
    let info = tokio::time::timeout(WAIT, guard.changed()).await.unwrap();
    assert_eq!(info, demoted.info());

    // The last value outlives the guard.
    drop(guard);
    assert_eq!(*watched.borrow(), demoted.info());
}

#[tokio::test]
async fn guard_ends_on_delete_and_expiry() {
    let auth = auth();
    let root = signed_in(&auth).await;

    // Expiry, from the session the request loaded.
    let mut soon = root.clone();
    soon.session.expires_at = Timestamp::now() + SignedDuration::from_millis(200);
    let guard = auth.guard(&soon.user, &soon.session);
    assert!(tokio::time::timeout(BRIEFLY, guard.ended()).await.is_err());
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();

    // A session that ended before the guard started.
    let (pat, _) = auth
        .create_user(
            &root.user,
            &root.session,
            &crate::NewUser {
                login: Some("pat".to_owned()),
                email: None,
                role: Role::Admin,
            },
        )
        .await
        .unwrap();
    // The admin as a request would load them once registered; a pending
    // admin may not act.
    let pat = User {
        id: pat.user.id,
        login: pat.user.login,
        email: None,
        role: Role::Admin,
        access: Access::Active,
        method: UserMethod::Password,
        password_hash: None,
        google_sub: None,
        created_at: pat.user.created_at,
    };
    let guard = auth.guard(&root.user, &root.session);
    assert!(tokio::time::timeout(BRIEFLY, guard.ended()).await.is_err());
    auth.delete_user(&pat, &Session::unstored(&pat), root.user.id)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, guard.ended()).await.unwrap();

    let gone = auth.guard(&root.user, &root.session);
    tokio::time::timeout(WAIT, gone.ended()).await.unwrap();
}

/// `POST /api/auth/cloudflare` and the `cloudflare` flag of
/// `GET /api/auth/config`, with Access believing the email header.
#[cfg(feature = "cloudflare")]
mod cloudflare {
    use axum08::http::HeaderValue;

    use super::*;
    use crate::cloudflare::EMAIL_HEADER;
    use crate::types::CloudflareConfig;

    fn header_only() -> CloudflareConfig {
        CloudflareConfig {
            enabled: true,
            team_domain: "example.cloudflareaccess.com".to_owned(),
            audience: "aud".to_owned(),
            trust_email_header: true,
            verify_jwt: false,
        }
    }

    /// Calls `uri` with Access vouching for `email`, if any.
    async fn access(app: &Router, method: Method, uri: &str, email: Option<&str>) -> Answer {
        let mut request = Request::builder().method(method).uri(uri);

        if let Some(email) = email {
            request = request.header(EMAIL_HEADER, HeaderValue::from_str(email).unwrap());
        }

        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum08::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };

        Answer {
            status,
            headers,
            body,
        }
    }

    async fn available(app: &Router, email: Option<&str>) -> bool {
        let config = access(app, Method::GET, "/api/auth/config", email).await;
        assert_eq!(config.status, StatusCode::OK, "{}", config.body);
        config.body["cloudflare"].as_bool().unwrap()
    }

    /// Creates the pending regular user with `email`, returning their id.
    async fn pending(app: &Router, admin: &str, email: &str) -> u64 {
        let created = call(
            app,
            Method::POST,
            "/api/auth/users",
            Some(admin),
            Some(json!({ "login": null, "email": email, "role": "regular" })),
        )
        .await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
        let created: CreatedUser = serde_json::from_value(created.body).unwrap();
        assert_eq!(created.entry.user.access, Access::Pending);
        created.entry.user.id.0
    }

    #[tokio::test]
    async fn sign_in_activates_pending_user() {
        let auth = Auth::builder(MemoryStore::new(), generate_session_key())
            .cloudflare(Some(header_only()))
            .build();
        let app = router(&auth);
        let admin = admin(&auth, &app).await;
        let id = pending(&app, &admin, "alice@example.com").await;

        assert!(!available(&app, None).await);
        assert!(!available(&app, Some("nobody@example.com")).await);
        assert!(available(&app, Some("alice@example.com")).await);

        for email in [None, Some("nobody@example.com")] {
            let refused = access(&app, Method::POST, "/api/auth/cloudflare", email).await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
            assert_eq!(refused.error(), "unauthorized");
            assert!(!refused.headers.contains_key(header::SET_COOKIE));
        }

        let signed_in = access(
            &app,
            Method::POST,
            "/api/auth/cloudflare",
            Some("alice@example.com"),
        )
        .await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
        let cookie = signed_in.cookie();
        assert!(cookie.starts_with("session="), "{cookie}");
        let user: UserInfo = serde_json::from_value(signed_in.body).unwrap();
        assert_eq!(user.id.0, id);
        assert_eq!(user.access, Access::Active);
        assert_eq!(user.email.as_deref(), Some("alice@example.com"));

        let me = call(&app, Method::GET, "/api/auth/me", Some(&cookie), None).await;
        assert_eq!(me.status, StatusCode::OK);
        assert_eq!(serde_json::from_value::<UserInfo>(me.body).unwrap(), user);
    }

    #[tokio::test]
    async fn revoked_user_is_refused() {
        let auth = Auth::builder(MemoryStore::new(), generate_session_key())
            .cloudflare(Some(header_only()))
            .build();
        let app = router(&auth);
        let admin = admin(&auth, &app).await;
        let id = pending(&app, &admin, "bob@example.com").await;

        let signed_in = access(
            &app,
            Method::POST,
            "/api/auth/cloudflare",
            Some("bob@example.com"),
        )
        .await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
        let cookie = signed_in.cookie();

        let revoked = call(
            &app,
            Method::POST,
            &format!("/api/auth/users/{id}/revoke"),
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);

        assert!(!available(&app, Some("bob@example.com")).await);
        let refused = access(
            &app,
            Method::POST,
            "/api/auth/cloudflare",
            Some("bob@example.com"),
        )
        .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.error(), "unauthorized");
        assert!(!refused.headers.contains_key(header::SET_COOKIE));

        let me = call(&app, Method::GET, "/api/auth/me", Some(&cookie), None).await;
        assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn follows_runtime_settings() {
        let auth = Auth::builder(MemoryStore::new(), generate_session_key()).build();
        let app = router(&auth);
        let admin = admin(&auth, &app).await;
        pending(&app, &admin, "carol@example.com").await;
        let carol = Some("carol@example.com");

        assert!(!available(&app, carol).await);
        let refused = access(&app, Method::POST, "/api/auth/cloudflare", carol).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

        let put = |config: CloudflareConfig| {
            let app = app.clone();
            let admin = admin.clone();

            async move {
                let body = serde_json::to_value(config).unwrap();
                let answer = call(
                    &app,
                    Method::PUT,
                    "/api/auth/cloudflare",
                    Some(&admin),
                    Some(body),
                )
                .await;
                assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
                serde_json::from_value::<CloudflareConfig>(answer.body).unwrap()
            }
        };

        assert_eq!(put(header_only()).await, header_only());
        assert!(available(&app, carol).await);
        let signed_in = access(&app, Method::POST, "/api/auth/cloudflare", carol).await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);

        put(CloudflareConfig {
            enabled: false,
            ..header_only()
        })
        .await;
        assert!(!available(&app, carol).await);
        let refused = access(&app, Method::POST, "/api/auth/cloudflare", carol).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    }

    /// The settings routes are for admins: a regular user and a signed-out
    /// request are refused, and an admin reads the default before anything
    /// is stored, then what was saved, trimmed. A body without `verify_jwt`
    /// verifies the token.
    #[tokio::test]
    async fn settings_routes() {
        let auth = auth();
        let app = router(&auth);
        let admin = admin(&auth, &app).await;
        let (_, regular) = regular(&app, &admin, "dave").await;
        let body = json!({
            "enabled": true,
            "team_domain": " example.cloudflareaccess.com ",
            "audience": "aud",
        });

        for (cookie, status) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(regular.as_str()), StatusCode::FORBIDDEN),
        ] {
            let get = call(&app, Method::GET, "/api/auth/cloudflare", cookie, None).await;
            assert_eq!(get.status, status, "{}", get.body);
            let put = call(
                &app,
                Method::PUT,
                "/api/auth/cloudflare",
                cookie,
                Some(body.clone()),
            )
            .await;
            assert_eq!(put.status, status, "{}", put.body);
        }

        assert_eq!(auth.cloudflare().await.unwrap(), None);

        let get = call(
            &app,
            Method::GET,
            "/api/auth/cloudflare",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(get.status, StatusCode::OK, "{}", get.body);
        let stored: CloudflareConfig = serde_json::from_value(get.body).unwrap();
        assert_eq!(stored, CloudflareConfig::default());

        let put = call(
            &app,
            Method::PUT,
            "/api/auth/cloudflare",
            Some(&admin),
            Some(body),
        )
        .await;
        assert_eq!(put.status, StatusCode::OK, "{}", put.body);
        let saved: CloudflareConfig = serde_json::from_value(put.body).unwrap();
        let expected = CloudflareConfig {
            enabled: true,
            team_domain: "example.cloudflareaccess.com".to_owned(),
            audience: "aud".to_owned(),
            trust_email_header: false,
            verify_jwt: true,
        };
        assert_eq!(saved, expected);
        assert_eq!(auth.cloudflare().await.unwrap(), Some(expected.clone()));

        let get = call(
            &app,
            Method::GET,
            "/api/auth/cloudflare",
            Some(&admin),
            None,
        )
        .await;
        assert_eq!(get.status, StatusCode::OK, "{}", get.body);
        assert_eq!(
            serde_json::from_value::<CloudflareConfig>(get.body).unwrap(),
            expected
        );

        let malformed = call(
            &app,
            Method::PUT,
            "/api/auth/cloudflare",
            Some(&admin),
            Some(json!({ "enabled": "yes" })),
        )
        .await;
        assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    }
}
mod gate;
#[cfg(feature = "google")]
mod google;

/// Sends `GET uri` with an optional cookie and page credential, returning
/// the status and, on success, the body.
async fn page_get(app: &Router, uri: &str, cookie: Option<&str>, page: Option<&str>) -> Answer {
    let mut request = Request::builder().uri(uri);

    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }

    if let Some(page) = page {
        request = request.header(crate::PAGE_SESSION_HEADER, page);
    }

    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum08::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));

    Answer {
        status,
        headers,
        body,
    }
}

/// A page credential wins over the admin's cookie in every extractor, works
/// only beside it, and never falls back to it.
#[tokio::test]
async fn page_credential_beside_the_admins_cookie() {
    let key = generate_session_key();
    let auth = Auth::builder(MemoryStore::new(), key)
        .impersonation(true)
        .build();
    let app = router(&auth);

    let new = |login: &str, role| crate::types::NewUser {
        login: Some(login.to_owned()),
        email: None,
        role,
    };
    let root = auth
        .test_user(&new("root", Role::Admin), PASSWORD)
        .await
        .unwrap();
    let boss = auth
        .test_user(&new("boss", Role::Admin), PASSWORD)
        .await
        .unwrap();
    let pat = auth
        .test_user(&new("pat", Role::Regular), PASSWORD)
        .await
        .unwrap();
    let root_session = auth.test_session(&root).await.unwrap();
    let boss_session = auth.test_session(&boss).await.unwrap();
    let (_, page) = auth
        .impersonate_session(&root, &root_session, pat.id)
        .await
        .unwrap();

    let header = |id: &str| auth.cookie_header(id).to_str().unwrap().to_owned();
    let root_cookie = header(&root_session.id);
    let boss_cookie = header(&boss_session.id);
    let credential = crate::page_credential(&key, &page.id);
    let me = "/api/auth/me";

    // Without the header, the cookie's user.
    let answer = page_get(&app, me, Some(&root_cookie), None).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["login"], "root");

    // With it, the page's: in `SignedIn`, `LiveSession`, and `Admin` refusing.
    let answer = page_get(&app, me, Some(&root_cookie), Some(&credential)).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["login"], "pat");
    assert_eq!(answer.body["impersonated_by"]["name"], "root");
    let tile = page_get(&app, "/tile", Some(&root_cookie), Some(&credential)).await;
    assert_eq!(tile.status, StatusCode::OK);
    assert_eq!(tile.body, Value::String(page.id.clone()));
    let users = page_get(
        &app,
        "/api/auth/users",
        Some(&root_cookie),
        Some(&credential),
    )
    .await;
    assert_eq!(users.status, StatusCode::FORBIDDEN);
    let users = page_get(&app, "/api/auth/users", Some(&root_cookie), None).await;
    assert_eq!(users.status, StatusCode::OK);

    // So does `Caller::headers`.
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, root_cookie.parse().unwrap());
    headers.insert(crate::PAGE_SESSION_HEADER, credential.parse().unwrap());
    let caller = crate::core::Caller::new().headers(&headers);
    let answer = auth
        .dispatch(&caller, crate::types::AuthRequest::Me)
        .await
        .unwrap();
    assert!(
        matches!(&answer.response, crate::types::AuthResponse::User(info) if info.id == pat.id),
        "{:?}",
        answer.response
    );

    // A bad credential, or one beside no cookie or another admin's, is a
    // 401, never the cookie's user.
    let as_cookie = root_cookie.split_once('=').unwrap().1;
    let refused: [(Option<&str>, &str); 4] = [
        (Some(&root_cookie), "nope"),
        (Some(&root_cookie), as_cookie),
        (None, &credential),
        (Some(&boss_cookie), &credential),
    ];

    for (cookie, credential) in refused {
        for uri in [me, "/tile"] {
            let answer = page_get(&app, uri, cookie, Some(credential)).await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{uri} {cookie:?}");
        }
    }

    // A cookie carrying the impersonated session is refused, by
    // `Auth::request_session` and `LiveSession` alike.
    let page_cookie = header(&page.id);

    for uri in [me, "/tile"] {
        let answer = page_get(&app, uri, Some(&page_cookie), None).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{uri}");
    }

    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, page_cookie.parse().unwrap());
    assert!(auth.request_session(&headers).await.unwrap().is_none());

    // The admin signing out ends the page at once, `LiveSession`'s cache
    // included, though the page's session is still live.
    auth.sign_out(&root_session.id).await.unwrap();
    assert!(auth.session(&page.id).await.unwrap().is_some());

    for uri in [me, "/tile"] {
        let answer = page_get(&app, uri, Some(&root_cookie), Some(&credential)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{uri}");
    }

    // An ended page session is a 401 beside a live cookie of its admin.
    let root_session = auth.test_session(&root).await.unwrap();
    let root_cookie = header(&root_session.id);
    let (_, page) = auth
        .impersonate_session(&root, &root_session, pat.id)
        .await
        .unwrap();
    let credential = crate::page_credential(&key, &page.id);
    let tile = page_get(&app, "/tile", Some(&root_cookie), Some(&credential)).await;
    assert_eq!(tile.status, StatusCode::OK);
    auth.sign_out(&page.id).await.unwrap();

    for uri in [me, "/tile"] {
        let answer = page_get(&app, uri, Some(&root_cookie), Some(&credential)).await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{uri}");
    }
}
