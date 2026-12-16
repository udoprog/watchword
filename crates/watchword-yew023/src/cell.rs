use std::cell::RefCell;

use super::browser::console_error;

/// Access to a [`RefCell`] which reports a conflicting borrow rather than
/// panicking on it.
pub(super) trait RefCellExt<T> {
    /// `f` of the value, or `None` while it is borrowed mutably.
    fn read<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R>;

    /// `f` of the value, or `None` while it is borrowed at all.
    fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R>;
}

impl<T> RefCellExt<T> for RefCell<T> {
    fn read<R>(&self, f: impl FnOnce(&T) -> R) -> Option<R> {
        match self.try_borrow() {
            Ok(value) => Some(f(&value)),
            Err(error) => {
                console_error(&format!("watchword: {error}"));
                None
            }
        }
    }

    fn write<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        match self.try_borrow_mut() {
            Ok(mut value) => Some(f(&mut value)),
            Err(error) => {
                console_error(&format!("watchword: {error}"));
                None
            }
        }
    }
}
