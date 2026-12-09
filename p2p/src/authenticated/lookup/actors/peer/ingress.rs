use crate::authenticated::connection::KillSwitch;
use commonware_utils::channel::{oneshot, ring};
use std::{fmt, num::NonZeroUsize};

/// Messages that can be sent to the peer [super::Actor].
#[derive(Clone, Debug)]
pub enum Message {
    /// Kill the peer actor.
    Kill,
}

pub struct Mailbox {
    sender: ring::Sender<Message>,
    kill: KillSwitch,
}

impl Mailbox {
    #[cfg(test)]
    pub fn new(size: NonZeroUsize) -> (Self, ring::Receiver<Message>) {
        let (mailbox, receiver, _) = Self::with_kill(size);
        (mailbox, receiver)
    }

    pub(crate) fn with_kill(
        size: NonZeroUsize,
    ) -> (Self, ring::Receiver<Message>, oneshot::Receiver<()>) {
        let (sender, receiver) = ring::channel(size);
        let (kill, killed) = KillSwitch::new();
        (Self { sender, kill }, receiver, killed)
    }

    pub fn kill(&self) {
        self.kill.trigger();
        let _ = self.sender.send_lossy(Message::Kill);
    }
}

impl Clone for Mailbox {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            kill: self.kill.clone(),
        }
    }
}

impl fmt::Debug for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Mailbox").finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_utils::NZUsize;
    use futures::{FutureExt, StreamExt};

    #[test]
    fn kill_retained_on_overflow() {
        let (mailbox, mut receiver) = Mailbox::new(NZUsize!(1));
        mailbox.kill();
        mailbox.kill();

        assert!(matches!(
            receiver.next().now_or_never(),
            Some(Some(Message::Kill))
        ));
        assert!(receiver.next().now_or_never().is_none());
    }
}
