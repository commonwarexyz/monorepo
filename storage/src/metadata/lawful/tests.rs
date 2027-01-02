use super::laws::{self, inputs::MetadataCreated};

#[test]
fn metadata_created() {
    for key in [0, 1, u64::MAX] {
        assert!(laws::metadata_created(&MetadataCreated { key }));
    }
}

#[test]
fn observation_boundaries() {
    use super::laws::terms::*;
    assert!(length(7, 7));
    assert!(!length(7, 8));
    assert!(journal(10, 4, 10, 4));
    assert!(!journal(10, 3, 10, 4));
    assert!(!journal(11, 4, 10, 4));
    assert!(healthy(true, false));
    assert!(!healthy(true, true));
    assert!(!healthy(false, false));
    assert!(prefix_byte(None, Some(1)));
    assert!(prefix_byte(Some(1), Some(1)));
    assert!(!prefix_byte(Some(1), Some(2)));
    assert!(!prefix_byte(Some(1), None));
    assert!(pinned(true, false, true, false));
    assert!(pinned(false, false, false, true));
    assert!(!pinned(true, false, false, false));
    assert!(!pinned(false, true, false, false));
    assert!(entry(Some(7), Some(7)));
    assert!(!entry(None, Some(0)));
    assert!(!entry(Some(7), Some(8)));
    assert!(default_version(None));
    assert!(default_version(Some(0)));
    assert!(!default_version(Some(1)));
    assert!(intact_copy(0, 1, 2));
    assert!(!intact_copy(11, 1, 1));
    assert!(intact_copy(12, 1, 1));
    assert!(!intact_copy(12, 1, 2));
}

/// A durable one-byte write leaves just the new byte possible. While pending,
/// it can either land or be lost.
struct Write {
    byte: u8,
    can_land_while_pending: bool,
}

impl super::environment::model::Completion<u8> for Write {
    fn well_formed(&self, _: &u8) -> bool {
        true
    }

    fn stays_within(&self, _: &u8) -> bool {
        true
    }

    fn complete(&self, _: &u8) -> u8 {
        self.byte
    }

    fn crash_state(&self, disk: &u8, pending: bool, candidate: &u8) -> bool {
        candidate == disk || (pending && self.can_land_while_pending && *candidate == self.byte)
    }
}

#[test]
fn completion_preserves_crash_states() {
    let mut input = laws::inputs::Crash {
        disk: b'B',
        request: Write {
            byte: b'X',
            can_land_while_pending: true,
        },
        candidate: b'X',
    };
    assert!(laws::completion_preserves_crash_states(&input));
    input.request.can_land_while_pending = false;
    assert!(!laws::completion_preserves_crash_states(&input));
    input.candidate = b'B';
    assert!(laws::completion_preserves_crash_states(&input));
}
