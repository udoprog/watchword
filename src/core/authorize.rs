//! The app's say over which non-admins may manage which users, given with
//! [`AuthBuilder::authorize`](super::AuthBuilder::authorize).

use std::boxed::Box;
use std::future::Future;
use std::pin::Pin;

use crate::store::User;
use crate::types::UserChange;

/// An operation on another user that [`AuthBuilder::authorize`] may allow a
/// non-admin to perform.
///
/// Role changes, creating and deleting users, listing them, impersonation
/// and the sign-in provider settings stay admin-only, so they are not here.
///
/// [`AuthBuilder::authorize`]: super::AuthBuilder::authorize
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserOperation {
    /// [`Auth::update_user`](super::Auth::update_user), with the change
    /// asked for. It never changes the role.
    Update(UserChange),
    /// [`Auth::issue_link`](super::Auth::issue_link).
    IssueLink,
    /// [`Auth::revoke_link`](super::Auth::revoke_link).
    RevokeLink,
    /// [`Auth::sign_out_everywhere`](super::Auth::sign_out_everywhere).
    SignOutEverywhere,
    /// [`Auth::revoke_access`](super::Auth::revoke_access).
    RevokeAccess,
}

type AuthorizeFuture = Pin<Box<dyn Future<Output = bool> + Send>>;

/// A hook added with [`AuthBuilder::authorize`](super::AuthBuilder::authorize).
pub(super) type AuthorizeHook =
    Box<dyn Fn(User, UserOperation, User) -> AuthorizeFuture + Send + Sync>;

/// Boxes `hook` as an [`AuthorizeHook`].
pub(super) fn hook<F, Fut>(hook: F) -> AuthorizeHook
where
    F: Fn(User, UserOperation, User) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    Box::new(move |actor, operation, target| Box::pin(hook(actor, operation, target)))
}
