use commonware_utils::channel::oneshot;

/// Lookup has no gossip queue. The tracker can only end the connection.
#[derive(Debug)]
pub struct Mailbox(oneshot::Sender<()>);

impl Mailbox {
    pub fn new() -> (Self, oneshot::Receiver<()>) {
        let (kill, killed) = oneshot::channel();
        (Self(kill), killed)
    }

    pub fn kill(self) {
        let _ = self.0.send(());
    }
}
