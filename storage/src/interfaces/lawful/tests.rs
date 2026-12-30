use super::laws::{
    self,
    inputs::{
        BufferSpec, Call, Edit, JournalCall, JournalLive, MetadataSpecFull, OpenScriptHealthy,
        PagedSpec,
    },
};

#[test]
fn buffers() {
    for (start, end) in [(0, 0), (0, 4), (1, 3), (4, 4), (usize::MAX, 0)] {
        assert!(laws::buffer_spec(&BufferSpec {
            bytes: vec![1, 2, 3, 4],
            start,
            end,
            rest: vec![vec![], vec![8, 9], vec![7; 8192]]
        }));
    }
}

#[test]
fn paged_script() {
    for initial in [vec![], vec![9; 4100]] {
        let n = initial.len();
        let input = OpenScriptHealthy {
            initial,
            calls: vec![
                Call::Size,
                Call::NeedsSync,
                Call::Append(vec![1, 2, 3]),
                Call::NeedsSync,
                Call::Read(n, 3),
                Call::ReadAt(n + 1, 2),
                Call::TryRead(n, 3),
                Call::StartSync,
                Call::NeedsSync,
                Call::WaitForSync,
                Call::NeedsSync,
                Call::Append(vec![4]),
                Call::StartSync,
                Call::Append(vec![5]),
                Call::WaitForSync,
                Call::NeedsSync,
                Call::Sync,
                Call::NeedsSync,
                Call::Read(usize::MAX, 1),
            ],
        };
        assert!(laws::open_script_healthy(&input));
    }
}

#[test]
fn metadata_spec_full() {
    let input = MetadataSpecFull {
        calls: vec![
            Edit::Put(1, vec![2]),
            Edit::Put(1, vec![4]),
            Edit::Update(1, 5),
            Edit::Update(2, 0),
            Edit::Upsert(2, 3),
            Edit::Sync,
            Edit::Remove(1),
            Edit::Remove(1),
            Edit::PutSync(0, vec![]),
            Edit::RetainFrom(1),
            Edit::StartSync,
            Edit::Clear,
            Edit::UpsertSync(u64::MAX, 42),
            Edit::UpsertSync(u64::MAX, 0),
        ],
    };
    assert!(laws::metadata_spec_full(&input));
}

#[test]
fn snapshots() {
    for (before, after, offset) in [
        (vec![], vec![], 0),
        (vec![1, 2], vec![3, 4], 1),
        (vec![1], vec![], 1),
        (vec![7; 4094], vec![8], 0),
    ] {
        let input = PagedSpec {
            before,
            after,
            offset,
        };
        assert!(
            laws::paged_spec(&input),
            "offset {offset}, size {}",
            input.before.len()
        );
    }
}

#[test]
fn journal() {
    let input = JournalLive {
        calls: vec![
            JournalCall::Commit,
            JournalCall::Sync,
            JournalCall::Append(10),
            JournalCall::Append(20),
            JournalCall::Commit,
            JournalCall::Sync,
            JournalCall::Append(30),
            JournalCall::Sync,
        ],
    };
    assert!(laws::journal_live(&input));
}
