use crate::authenticated::connection::KillSwitch;
use commonware_utils::channel::oneshot;
use std::fmt;

#[derive(Clone)]
pub struct Mailbox(KillSwitch);

impl Mailbox {
    pub(crate) fn new() -> (Self, oneshot::Receiver<()>) {
        let (kill, killed) = KillSwitch::new();
        (Self(kill), killed)
    }

    pub fn kill(&self) {
        self.0.trigger();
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
    fn kill_is_idempotent() {
        let (mailbox, mut killed) = Mailbox::new();
        mailbox.kill();
        mailbox.kill();

        assert_eq!(killed.try_recv(), Ok(()));
    }
}
