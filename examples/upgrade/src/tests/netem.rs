//! Shape the traffic between the nodes of a process test with Linux `tc netem`.
//!
//! A [Shaping] routes every packet from or to the ports of the nodes on the loopback interface
//! through one `netem` queue. Other loopback traffic is not shaped. Each packet is shaped once,
//! so a round trip between two nodes takes twice the delay of a profile.
//!
//! ```text
//!   lo root 1: prio --- 1:2 (default) ---------------------------- unshaped
//!                   +-- 1:3 <- sport or dport of a node -- 30: netem <profile>
//! ```
//!
//! Shaping changes the qdisc of `lo` for the whole host, so only one process test may run at a
//! time. It needs `tc` and root, or passwordless `sudo`.

use std::process::Command;

/// Environment variable that names the [Profile] of a process test.
pub const PROFILE: &str = "UPGRADE_NETEM";

/// A named set of `netem` parameters applied to every packet between two nodes.
#[derive(Clone, Copy, Debug)]
pub struct Profile {
    /// Name of the profile in [PROFILE].
    pub name: &'static str,

    /// Parameters passed to `netem`. Empty for no shaping.
    netem: &'static [&'static str],
}

/// Every profile, from no shaping to a lossy, jittery wide-area network.
pub const PROFILES: [Profile; 6] = [
    Profile {
        name: "none",
        netem: &[],
    },
    Profile {
        name: "lan",
        netem: &["delay", "5ms", "2ms", "distribution", "normal"],
    },
    Profile {
        name: "wan",
        netem: &["delay", "50ms", "20ms", "distribution", "normal"],
    },
    Profile {
        name: "spikes",
        netem: &["delay", "20ms", "100ms", "distribution", "pareto"],
    },
    Profile {
        name: "loss",
        netem: &[
            "delay",
            "20ms",
            "10ms",
            "distribution",
            "normal",
            "loss",
            "2%",
        ],
    },
    Profile {
        name: "reorder",
        netem: &["delay", "20ms", "reorder", "25%", "50%"],
    },
];

impl Profile {
    /// Returns the profile [PROFILE] names, or `none` if it is not set.
    ///
    /// # Panics
    ///
    /// Panics if [PROFILE] names no profile.
    pub fn from_env() -> Self {
        let name = std::env::var(PROFILE).unwrap_or_else(|_| "none".into());
        PROFILES
            .into_iter()
            .find(|profile| profile.name == name)
            .unwrap_or_else(|| {
                let names: Vec<_> = PROFILES.iter().map(|profile| profile.name).collect();
                panic!("{PROFILE}={name} must be one of {names:?}")
            })
    }
}

/// Keeps a [Profile] applied to the loopback interface until dropped.
pub struct Shaping;

impl Shaping {
    /// Applies `profile` to every packet from or to `ports` on the loopback interface. Returns
    /// `None` for a profile that does not shape.
    ///
    /// # Panics
    ///
    /// Panics if the profile shapes and `tc` fails, as it does on any OS but Linux.
    pub fn apply(profile: Profile, ports: &[u16]) -> Option<Self> {
        if profile.netem.is_empty() {
            return None;
        }

        // Clear what an earlier run may have left, then send unmatched traffic to band 1:2.
        tc(&["qdisc", "del", "dev", "lo", "root"], false);
        let mut root = vec!["qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio"];
        root.extend(["bands", "3", "priomap"]);
        root.extend(["1"; 16]);
        tc(&root, true);
        let shaping = Self;

        // Shape band 1:3 and send the traffic of every node to it.
        let mut netem = vec![
            "qdisc", "add", "dev", "lo", "parent", "1:3", "handle", "30:",
        ];
        netem.extend(["netem", "limit", "100000"]);
        netem.extend(profile.netem);
        tc(&netem, true);
        for port in ports.iter().map(u16::to_string) {
            for field in ["sport", "dport"] {
                tc(
                    &[
                        "filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip", "prio",
                        "1", "u32", "match", "ip", field, &port, "0xffff", "flowid", "1:3",
                    ],
                    true,
                );
            }
        }
        Some(shaping)
    }
}

impl Drop for Shaping {
    fn drop(&mut self) {
        tc(&["qdisc", "del", "dev", "lo", "root"], false);
    }
}

/// Runs `tc` with `args`, through `sudo` unless the test runs as root, and panics on failure
/// if `check` is set.
fn tc(args: &[&str], check: bool) {
    let root = Command::new("id")
        .arg("-u")
        .output()
        .is_ok_and(|output| output.stdout.trim_ascii() == b"0");
    let mut command = if root {
        Command::new("tc")
    } else {
        let mut command = Command::new("sudo");
        command.args(["-n", "tc"]);
        command
    };
    let output = command.args(args).output();
    if !check {
        return;
    }
    match output {
        Ok(output) if output.status.success() => {}
        Ok(output) => panic!(
            "tc {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) => panic!("tc {} failed to start: {error}", args.join(" ")),
    }
}
