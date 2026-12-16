use core::ops::Deref;
use std::boxed::Box;
use std::cell::OnceCell;
use std::format;
use std::rc::Rc;
use std::string::String;

#[cfg(feature = "musliweb07")]
use musli_web07::web03::prelude::ws;
use yew::context::ContextHandle;
use yew::prelude::*;

#[cfg(feature = "musliweb07")]
use watchword_core::musliweb07::AuthUpdate;
use watchword_core::{Access, AuthConfig, AuthRequest, Method, Role, UserId, UserInfo};

use super::Error;
use super::browser::console_error;
#[cfg(feature = "musliweb07")]
use super::cell::RefCellExt as _;
use super::listener::Listener;
#[cfg(feature = "musliweb07")]
use super::listener::Subscribers;
use super::service::AuthService;
use super::transport::{Transport, TransportFuture};
use super::users::{Users, UsersStore};

/// The signed-in user and what the app can do about the session, given by
/// [`AuthProvider`](super::AuthProvider) to its children. Get it with
/// [`use_auth`], or with [`AuthSubscription`] in a struct component.
///
/// This is the session's state. The requests themselves, the account and
/// admin operations, are made with the [`AuthService`](super::AuthService),
/// a context of its own from [`use_auth_service`](super::use_auth_service).
///
/// The provider gives a new context whenever the user or the config
/// changes, such as when an admin changes the user's role elsewhere and the
/// server broadcasts it (feature `musliweb07`), so a component that reads
/// the context through [`use_auth`], [`use_is_admin`] or [`AuthSubscription`]
/// renders again with it. An app does not need to forward watchword's
/// events into its own broadcasts for that: see also
/// [`on_update`](AuthContext::on_update) for the updates themselves and
/// [`use_users`](super::use_users) for the users list.
#[derive(Clone, PartialEq)]
pub struct AuthContext {
    /// The signed-in user.
    pub user: Rc<UserInfo>,
    /// What the server offers, from `GET /api/auth/config`.
    pub config: AuthConfig,
    pub(super) sign_out: Callback<()>,
    pub(super) refresh: Callback<()>,
    pub(super) set_user: Callback<UserInfo>,
    pub(super) check_session: Callback<()>,
    #[cfg(feature = "musliweb07")]
    pub(super) set_socket: Callback<Option<ws::Handle>>,
    /// The users list shared inside the provider.
    pub(super) users: UsersStore,
    /// The app's listeners for the socket's updates.
    #[cfg(feature = "musliweb07")]
    pub(super) updates: Subscribers<AuthUpdate>,
}

/// The transport of a context without a provider, which reaches no server.
struct Disconnected;

impl Transport for Disconnected {
    fn send(&self, _: AuthRequest) -> TransportFuture<'_> {
        Box::pin(async { Err(Error::Network(String::from(OUTSIDE_PROVIDER))) })
    }
}

const OUTSIDE_PROVIDER: &str = "used outside <AuthProvider>";

impl AuthContext {
    /// What stands in for the provider's context where there is none, which
    /// is a mistake in the app, so it is logged: nobody is signed in, nothing
    /// is offered and nothing reaches the server.
    fn disconnected() -> Self {
        console_error(&format!(
            "watchword: the auth context was {OUTSIDE_PROVIDER}, so nobody is signed in"
        ));

        Self {
            user: Rc::new(UserInfo {
                id: UserId(0),
                login: None,
                email: None,
                role: Role::Regular,
                access: Access::Revoked,
                method: Method::Password,
                has_password: false,
                created_at: Default::default(),
                impersonated_by: None,
            }),
            config: AuthConfig {
                password: false,
                google: false,
                cloudflare: false,
                logins: false,
            },
            sign_out: Callback::noop(),
            refresh: Callback::noop(),
            set_user: Callback::noop(),
            check_session: Callback::noop(),
            #[cfg(feature = "musliweb07")]
            set_socket: Callback::noop(),
            users: UsersStore::new(AuthService::new(Disconnected), Callback::noop()),
            #[cfg(feature = "musliweb07")]
            updates: Subscribers::default(),
        }
    }

    /// Whether the signed-in user is an admin.
    pub fn is_admin(&self) -> bool {
        self.user.is_admin()
    }

    /// Signs out and shows the sign-in page. The session is forgotten here
    /// even if the server cannot be reached; it then expires on the server.
    /// In a page an admin opened to impersonate the user, it ends only that
    /// page's session and closes the page instead, as Stop impersonating
    /// does.
    pub fn sign_out(&self) {
        self.sign_out.emit(());
    }

    /// Fetches the user and the config again, such as after the app learns
    /// that the user changed. With a socket from
    /// [`set_socket`](AuthContext::set_socket) (feature `musliweb07`), the
    /// user is asked for over it while it is open. A 401 shows the sign-in
    /// page with the provider's `signed_out_notice`; other failures keep what
    /// is shown.
    pub fn refresh(&self) {
        self.refresh.emit(());
    }

    /// Replaces the signed-in user, such as with the [`UserInfo`] an account
    /// route answered with. A copy of the same user without
    /// [`impersonated_by`](UserInfo::impersonated_by), such as from an admin
    /// route, keeps the current one.
    pub fn set_user(&self, user: UserInfo) {
        self.set_user.emit(user);
    }

    /// Asks the server whether the session is still live, such as when the
    /// app learns that it may have ended. With a socket from
    /// [`set_socket`](AuthContext::set_socket) (feature `musliweb07`), this
    /// runs by itself when the socket closes. A 401 shows the sign-in page with the provider's
    /// `signed_out_notice`; other failures, such as the server being down,
    /// keep the user signed in. A check while one is in flight is dropped.
    pub fn check_session(&self) {
        self.check_session.emit(());
    }

    /// Hands watchword the app's musli-web socket, or takes it back with
    /// `None`. Open the socket inside [`AuthProvider`](super::AuthProvider),
    /// since its upgrade needs the session, and pass its handle here once it
    /// exists; passing the same handle again does nothing.
    ///
    /// With a socket, the components follow the server's
    /// [`AuthBroadcast`](watchword_core::musliweb07::AuthBroadcast): an
    /// [`AuthUpdate::Me`](watchword_core::musliweb07::AuthUpdate::Me)
    /// replaces [`user`](AuthContext::user), and
    /// [`AdminUsers`](super::AdminUsers) applies the user-list updates in
    /// place.
    ///
    /// The provider's [`AuthService`](super::AuthService) also sends its
    /// requests over the socket while it is open, and over HTTP while it is
    /// not, such as while it reconnects, unless the app gave the provider a
    /// [`service`](super::AuthProviderProps::service) of its own. A request
    /// the socket fails after sending it is not sent again, and fails with
    /// [`Error::Socket`](super::Error::Socket). Signing in and out,
    /// registering, impersonating, the config and the link info always use
    /// HTTP. Build the socket with [`socket_metadata`](super::socket_metadata)
    /// so that in a page an admin opened to impersonate someone it speaks for
    /// that page's session.
    ///
    /// The provider also [checks the session](AuthContext::check_session)
    /// when the socket closes after being open, and every 10 seconds while
    /// it stays closed, including when it is handed over closed. Browsers do
    /// not say why a WebSocket upgrade failed, so an upgrade refused because
    /// the session ended only shows as a socket that closes or does not
    /// open; a 401 from the check then shows the sign-in page. A socket the
    /// server refuses at negotiation with `SESSION_ENDED` ends an
    /// impersonated page at once, as a 401 does, and elsewhere is checked as
    /// a closed one. The app needs no state listener of its own for this, and should take the socket
    /// back with `None` if it drops it while signed in, since a dropped
    /// socket stays closed.
    ///
    /// The socket is forgotten when the session ends, so a later sign-in
    /// hands over the new one.
    ///
    /// ```ignore
    /// let auth = use_auth();
    /// auth.set_socket(Some(service.handle().clone()));
    /// ```
    #[cfg(feature = "musliweb07")]
    #[cfg_attr(watchword_docsrs, doc(cfg(feature = "musliweb07")))]
    pub fn set_socket(&self, socket: Option<ws::Handle>) {
        self.set_socket.emit(socket);
    }

    /// The users list shared inside the provider, as it is now, and a
    /// listener that calls `callback` with it each time it changes, for a
    /// struct component. The list is fetched when the first component asks
    /// for it; see [`Users`]. Function components use
    /// [`use_users`](super::use_users).
    ///
    /// ```ignore
    /// struct Groups {
    ///     auth: AuthSubscription,
    ///     users: Users,
    ///     _users: Listener,
    /// }
    ///
    /// enum Msg {
    ///     Auth(AuthContext),
    ///     Users(Users),
    /// }
    ///
    /// impl Component for Groups {
    ///     type Message = Msg;
    ///     type Properties = ();
    ///
    ///     fn create(ctx: &Context<Self>) -> Self {
    ///         let auth = AuthSubscription::new(ctx, Msg::Auth);
    ///         let (users, _users) = auth.subscribe_users(ctx.link().callback(Msg::Users));
    ///         Self { auth, users, _users }
    ///     }
    ///
    ///     fn update(&mut self, _: &Context<Self>, msg: Msg) -> bool {
    ///         match msg {
    ///             Msg::Auth(auth) => self.auth.set(auth),
    ///             Msg::Users(users) => {
    ///                 self.users = users;
    ///                 true
    ///             }
    ///         }
    ///     }
    ///
    ///     // ..
    /// }
    /// ```
    pub fn subscribe_users(&self, callback: Callback<Users>) -> (Users, Listener) {
        self.users.subscribe(callback)
    }

    /// Calls `callback` with each [`AuthUpdate`] the server broadcasts on the
    /// socket handed over with [`set_socket`](AuthContext::set_socket), after
    /// watchword's own components have applied it, until the listener is
    /// dropped. Function components use [`use_auth_update`].
    ///
    /// Most app components need neither this nor a broadcast of their own:
    /// the context follows [`AuthUpdate::Me`] (so [`use_auth`] and
    /// [`AuthSubscription`] render again with the new user), and
    /// [`use_users`](super::use_users) follows the user-list updates. This
    /// is for an app that acts on a change itself, such as reloading its own
    /// data when the user's role changes; the context only shows the new
    /// user once the provider renders again, so read the user from the
    /// update.
    ///
    /// An update for the session before impersonating or stopping it, which
    /// the provider ignores, is not passed on.
    #[cfg(feature = "musliweb07")]
    #[cfg_attr(watchword_docsrs, doc(cfg(feature = "musliweb07")))]
    pub fn on_update(&self, callback: Callback<AuthUpdate>) -> Listener {
        self.updates.subscribe(callback)
    }
}

/// The [`AuthContext`] of the enclosing [`AuthProvider`](super::AuthProvider),
/// whose children are only rendered once a user is signed in.
///
/// Outside an `AuthProvider` an error is logged to the console, and the context
/// given is one where nobody is signed in: its user is a revoked
/// [`Role::Regular`] with no login or email, and it reaches no server.
#[hook]
pub fn use_auth() -> AuthContext {
    let context = use_context::<AuthContext>();
    // Made once, so that the context stays equal between renders.
    let fallback = use_memo((), |()| OnceCell::new());

    context.unwrap_or_else(|| fallback.get_or_init(AuthContext::disconnected).clone())
}

/// Whether the signed-in user is an admin, following changes to their role.
/// `false` outside an [`AuthProvider`](super::AuthProvider), where nobody is
/// signed in.
#[hook]
pub fn use_is_admin() -> bool {
    use_context::<AuthContext>().is_some_and(|auth| auth.is_admin())
}

/// Calls `f` with each [`AuthUpdate`] the server broadcasts, as
/// [`AuthContext::on_update`] does, for as long as the component lives. The
/// latest `f` given is the one called.
///
/// ```ignore
/// let reload = reload.clone();
///
/// use_auth_update(move |update| {
///     if let AuthUpdate::Me(user) = update {
///         reload.emit(user.role);
///     }
/// });
/// ```
///
/// Outside an [`AuthProvider`](super::AuthProvider) there are no updates, and
/// [`use_auth`] logs an error.
#[cfg(feature = "musliweb07")]
#[cfg_attr(watchword_docsrs, doc(cfg(feature = "musliweb07")))]
#[hook]
pub fn use_auth_update<F>(f: F)
where
    F: Fn(AuthUpdate) + 'static,
{
    let auth = use_auth();
    let latest = use_mut_ref(|| None::<Rc<dyn Fn(AuthUpdate)>>);
    latest.write(|latest| *latest = Some(Rc::new(f)));

    let _listener = use_memo(auth.updates.clone(), move |updates| {
        updates.subscribe(Callback::from(move |update| {
            // Not borrowed while `f` runs, which may render this again.
            let f = latest.read(Clone::clone).flatten();

            if let Some(f) = f {
                f(update);
            }
        }))
    });
}

/// The [`AuthContext`] for a struct component, kept current: it subscribes
/// to the context with a message of the component's, so the component
/// renders again when the user, their role or the config changes, where
/// reading the context once with `Callback::noop()` would not.
///
/// ```ignore
/// struct Page {
///     auth: AuthSubscription,
/// }
///
/// enum Msg {
///     Auth(AuthContext),
/// }
///
/// impl Component for Page {
///     type Message = Msg;
///     type Properties = ();
///
///     fn create(ctx: &Context<Self>) -> Self {
///         Self {
///             auth: AuthSubscription::new(ctx, Msg::Auth),
///         }
///     }
///
///     fn update(&mut self, _: &Context<Self>, msg: Msg) -> bool {
///         match msg {
///             Msg::Auth(auth) => self.auth.set(auth),
///         }
///     }
///
///     fn view(&self, _: &Context<Self>) -> Html {
///         html! {
///             if self.auth.is_admin() {
///                 <a href="/admin">{"Admin"}</a>
///             }
///         }
///     }
/// }
/// ```
pub struct AuthSubscription {
    context: AuthContext,
    /// `None` outside a provider, where there is nothing to follow.
    _handle: Option<ContextHandle<AuthContext>>,
}

impl AuthSubscription {
    /// Subscribes `ctx`'s component to the context, sending it the message
    /// `on_change` makes from each new one; pass that to
    /// [`set`](AuthSubscription::set).
    ///
    /// Outside an [`AuthProvider`](super::AuthProvider) it holds the context
    /// [`use_auth`] gives there, which never changes.
    pub fn new<C, M, F>(ctx: &Context<C>, on_change: F) -> Self
    where
        C: Component,
        M: Into<C::Message>,
        F: Fn(AuthContext) -> M + 'static,
    {
        let subscribed = ctx
            .link()
            .context::<AuthContext>(ctx.link().callback(on_change));

        let (context, handle) = match subscribed {
            Some((context, handle)) => (context, Some(handle)),
            None => (AuthContext::disconnected(), None),
        };

        Self {
            context,
            _handle: handle,
        }
    }

    /// Replaces the context with a new one from the provider, returning
    /// whether it changed, which is whether to render again.
    pub fn set(&mut self, context: AuthContext) -> bool {
        if self.context == context {
            return false;
        }

        self.context = context;
        true
    }
}

impl Deref for AuthSubscription {
    type Target = AuthContext;

    fn deref(&self) -> &AuthContext {
        &self.context
    }
}
