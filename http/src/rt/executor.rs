use commonware_runtime::Spawner;
use std::{future::Future, sync::Arc};

/// Runs Hyper tasks as children of a Commonware context.
///
/// The context's supervising task must outlive all uses of the executor. For a
/// client, it must stay alive across requests so connections can be reused.
pub struct Executor<E>(Arc<E>);

impl<E> Executor<E> {
    /// Use `context` as the long-lived parent of spawned tasks.
    pub fn new(context: E) -> Self {
        Self(Arc::new(context))
    }

    pub(crate) const fn from_shared(context: Arc<E>) -> Self {
        Self(context)
    }
}

impl<E> Clone for Executor<E> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<E, F> hyper::rt::Executor<F> for Executor<E>
where
    E: Spawner,
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        drop(self.0.child("hyper").spawn(move |_| future));
    }
}
