//! The watchword example frontend: `AuthProvider` in front of a small app
//! with the user menu, the account panel, admin user management and the
//! Cloudflare Access settings, plus a musli-web socket that lives as long as
//! the session.
//!
//! The socket is the wiring of `docs/design.md` section 2.7, opened in
//! [`App`]: handed to watchword with `set_socket`, it carries the
//! components' account and admin requests and the server's `AuthBroadcast`,
//! beside the app's own API (the `api` crate).

#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::panic_in_result_fn,
        clippy::string_slice,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]

use std::cell::RefCell;
use std::rc::Rc;

use auth::yew023::{
    AccountPanel, AdminCloudflare, AdminUsers, AuthProvider, UserMenu, UsersQuery, socket_metadata,
    use_auth, use_media_url,
};
use musli_web::web03::prelude::ws;
use yew::prelude::*;

const TITLE: &str = "watchword example";

fn main() {
    yew::Renderer::<Root>::new().render();
}

#[function_component]
fn Root() -> Html {
    html! {
        <AuthProvider title={TITLE}>
            <App />
        </AuthProvider>
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Home,
    Account,
    Users,
    Settings,
}

#[function_component]
fn App() -> Html {
    let auth = use_auth();
    let page = use_state(|| Page::Home);
    let query = use_state(UsersQuery::default);
    // The app's musli-web socket, `/api/example/ws`, open while signed in
    // since `App` only renders then.
    //
    // - `socket_metadata` states the page's session when an admin opened
    //   this page to impersonate someone, read on every connect, so the
    //   server's `Connection::accept` has the socket speak for that session
    //   rather than the admin's cookie.
    // - `set_socket` gives watchword the handle once. From then on the
    //   account panel, the admin page and `refresh()` send their requests
    //   over it while it is open, and over HTTP while it reconnects.
    //   `AuthProvider` follows the server's `AuthBroadcast` for the user and
    //   for the users list it shares with `AdminUsers` (and `use_users`), so
    //   the list needs no `refresh` prop. `AdminUsers` takes the admin from
    //   the context too.
    // - When the socket closes, or stays closed, `AuthProvider` checks the
    //   session over HTTP: a 401 shows the sign-in page with "Your session
    //   has ended", which unmounts the app and so drops the socket.
    //   Otherwise musli-web reconnects by itself, with backoff. A socket the
    //   server refuses because an impersonated page's session ended ends
    //   that page at once, with "Impersonation has ended."
    let service = use_memo((), |()| {
        ws::connect(ws::Connect::location("/api/example/ws"))
            .metadata(socket_metadata)
            .close_before_unload()
            .build()
    });

    {
        let auth = auth.clone();
        let handle = service.handle().clone();
        use_effect_with((), move |()| auth.set_socket(Some(handle)));
    }

    let go = |to: Page| {
        let page = page.clone();
        Callback::from(move |()| page.set(to))
    };

    let nav = |to: Page, label: &'static str| {
        let onclick = go(to).reform(|_: MouseEvent| ());
        let current = (*page == to).then_some("page");
        html! { <button type="button" class="nav-item" aria-current={current} {onclick}>{label}</button> }
    };

    // An admin's own admin pages fall back to Home once they stop being one.
    let shown = match *page {
        Page::Users | Page::Settings if !auth.is_admin() => Page::Home,
        page => page,
    };

    let content = match shown {
        Page::Home => html! { <Home socket={service.handle().clone()} /> },
        Page::Account => html! {
            <section class="panel">
                <AccountPanel />
            </section>
        },
        Page::Users => {
            // Impersonating opens a page of its own, so this page stays.
            let on_impersonate = Callback::from(|_| ());
            let on_query_change = {
                let query = query.clone();
                Callback::from(move |q| query.set(q))
            };

            html! {
                <section class="panel wide">
                    <AdminUsers
                        query={(*query).clone()}
                        {on_query_change}
                        {on_impersonate}
                    />
                </section>
            }
        }
        Page::Settings => html! { <Settings /> },
    };

    html! {
        <>
            <header class="top">
                <span class="brand">{TITLE}</span>
                <nav class="nav">
                    {nav(Page::Home, "Home")}
                    if auth.is_admin() {
                        {nav(Page::Settings, "Settings")}
                    }
                </nav>
                <UserMenu
                    on_account={go(Page::Account)}
                    on_admin={go(Page::Users)}
                />
            </header>
            <main class="content">{content}</main>
        </>
    }
}

#[derive(Properties, PartialEq)]
struct HomeProps {
    socket: ws::Handle,
}

#[function_component]
fn Home(props: &HomeProps) -> Html {
    let auth = use_auth();
    let user = &auth.user;

    html! {
        <section class="panel">
            <h1>{format!("Hello, {}", user.name())}</h1>
            <p>
                {format!("You are signed in as {}, ", user.name())}
                {if auth.is_admin() { "an admin." } else { "a regular user." }}
            </p>
            <p>
                {"Use the menu under your name for your account"}
                if auth.is_admin() { {", the users (add one to get a registration link)"} }
                {" and to sign out."}
                if auth.is_admin() { {" Settings holds the Cloudflare Access configuration."} }
            </p>
            <ServerStatus socket={props.socket.clone()} />
            <Badges />
            <p class="hint">
                {"The app holds a WebSocket open for the session. It carries the account and user-management requests and their live updates (open Users in two windows to see one follow the other), and the app's own requests, such as the status above. Signing out elsewhere, being revoked or deleted closes it, and the app then shows the sign-in page with \"Your session has ended\". In a page an admin opened to impersonate someone, the socket speaks for that page's session, not the admin's: Stop impersonating, or the admin signing out, closes it and the page shows \"Impersonation has ended.\""}
            </p>
        </section>
    }
}

/// The signed-in image `/api/example/badge.svg`, which names its user, shown
/// twice: through `use_media_url`, as signed-in media should be, and as a
/// plain `<img>`, which in an impersonated page `AuthProvider` clears since
/// the browser would load it with the admin's cookie.
#[function_component]
fn Badges() -> Html {
    const BADGE: &str = "/api/example/badge.svg";
    let badge = use_media_url(BADGE);

    html! {
        <div class="badges">
            <figure>
                <img src={badge.src()} alt="The signed-in user's badge" />
                <figcaption>{"Through use_media_url"}</figcaption>
            </figure>
            <figure>
                <img src={BADGE} alt="The unprotected badge" />
                <figcaption>{"A plain <img>, unprotected: cleared in an impersonated page"}</figcaption>
            </figure>
        </div>
    }
}

/// The Cloudflare Access settings, which watchword loads, stores and applies
/// itself over `/api/auth/cloudflare`, or over the socket while it is open.
#[function_component]
fn Settings() -> Html {
    html! {
        <section class="panel wide">
            <AdminCloudflare app_name={TITLE} />
        </section>
    }
}

#[derive(Properties, PartialEq)]
struct ServerStatusProps {
    socket: ws::Handle,
}

/// The server's status, from the app's own `Status` endpoint, asked for
/// each time the socket opens.
#[function_component]
fn ServerStatus(props: &ServerStatusProps) -> Html {
    let status = use_state(|| None::<Result<api::StatusResponse, String>>);

    {
        let status = status.clone();

        use_effect_with(props.socket.clone(), move |socket| {
            let request = Rc::new(RefCell::new(ws::Request::default()));

            let ask = {
                let socket = socket.clone();
                let request = request.clone();

                move || {
                    let status = status.clone();

                    let sent = socket
                        .request()
                        .body(api::StatusRequest)
                        .on_packet(move |packet: Result<ws::Packet<api::Status>, ws::Error>| {
                            let response = packet.and_then(|packet| packet.decode());
                            status.set(Some(response.map_err(|e| e.to_string())));
                        })
                        .send();

                    if let Ok(mut request) = request.try_borrow_mut() {
                        *request = sent;
                    }
                }
            };

            let (state, listener) = socket.on_state_change({
                let ask = ask.clone();

                move |state: ws::State| {
                    if state.is_open() {
                        ask();
                    }
                }
            });

            if state.is_open() {
                ask();
            }

            move || drop((listener, request))
        });
    }

    let text = match &*status {
        None => "Server: waiting for the socket.".to_owned(),
        Some(Ok(status)) => format!(
            "Server: up {} s, {} socket(s) open.",
            status.uptime, status.sockets
        ),
        Some(Err(error)) => format!("Server: {error}"),
    };

    html! { <p class="hint">{text}</p> }
}
