use commonware_utils::channel::oneshot;
use std::fmt;

pub struct Mailbox(oneshot::Sender<()>);

impl Mailbox {
    pub(crate) fn new() -> (Self, oneshot::Receiver<()>) {
        let (sender, killed) = oneshot::channel();
        (Self(sender), killed)
    }

    pub fn kill(self) {
        let _ = self.0.send(());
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

    #[test]
    fn kill_signals_receiver() {
        let (mailbox, mut killed) = Mailbox::new();
        mailbox.kill();

        assert_eq!(killed.try_recv(), Ok(()));
    }
}
