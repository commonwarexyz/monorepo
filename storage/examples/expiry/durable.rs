//! Replay without a builder. The input pairs each block's expected Current
//! root with its length-prefixed witnesses, terminated by a zero length.

use super::{Db, Digest, Policy, Result, Store, Transaction, Witness};
use commonware_runtime::{Runner as _, Supervisor as _, tokio};
use std::{
    fs::{self, File},
    io::{self, BufRead as _, BufReader, Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

pub fn record(output: &mut impl Write, root: Digest, proofs: &[Witness]) -> io::Result<()> {
    output.write_all(root.as_ref())?;
    for proof in proofs {
        let bytes = proof.to_bytes();
        output.write_all(&(bytes.len() as u32).to_le_bytes())?;
        output.write_all(&bytes)?;
    }
    output.write_all(&0u32.to_le_bytes())
}

fn read<const N: usize>(input: &mut impl Read, db: &Db<N>) -> Result<(Digest, Vec<Witness>)> {
    let mut root = [0; 32];
    input.read_exact(&mut root)?;
    let mut remaining = db.header().policy.max_witness_bytes;
    let mut proofs = Vec::new();
    loop {
        let mut len = [0; 4];
        input.read_exact(&mut len)?;
        let len = u32::from_le_bytes(len);
        if len == 0 {
            return Ok((Digest(root), proofs));
        }
        remaining = remaining.checked_sub(len).ok_or("oversized proof block")?;
        let mut bytes = vec![0; len as usize];
        input.read_exact(&mut bytes)?;
        proofs.push(db.decode_witness(bytes)?);
    }
}

fn report(name: &str, mut samples: Vec<Duration>) {
    if samples.is_empty() {
        return;
    }
    samples.sort_unstable();
    let us = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1].as_micros();
    eprintln!(
        "{name} samples={} p50_us={} p95_us={} p99_us={} max_us={}",
        samples.len(),
        us(50),
        us(95),
        us(99),
        us(100)
    );
}

pub fn replay<const N: usize>(
    blocks: impl Iterator<Item = io::Result<Vec<Transaction>>> + Send + 'static,
    policy: Policy,
    proofs: &str,
    dir: &str,
) -> Result<()> {
    let db = Db::<N>::new(policy)?;
    let mut input = BufReader::new(File::open(proofs)?);
    fs::create_dir(dir)?;
    let cfg = tokio::Config::new().with_storage_directory(PathBuf::from(dir));
    tokio::Runner::new(cfg).start(move |context| async move {
        let mut store = Store::create(context.child("writer"), "state".into(), db).await?;
        let mut commits = Vec::new();
        let mut staged = Vec::new();
        let mut checkpoints = Vec::new();
        let mut latency = Vec::new();
        let mut last = None;
        let mut wall = Instant::now();
        println!("height,checkpoint,validate_us,stage_us,commit_us,publish_prune_us,total_us");
        for txs in blocks {
            let parent = store.db().header();
            if parent.height == policy.lifetime {
                wall = Instant::now();
            }
            let txs = txs?;
            let (expected, witnesses) = read(&mut input, store.db())?;
            let start = Instant::now();
            let batch = store.db().prepare(&txs, &witnesses)?;
            let validate = start.elapsed();
            let header = batch.header();
            if header.root != expected {
                return Err(format!("root mismatch at block {}", header.height).into());
            }
            // Retain at least the parent for bounded recovery. Overlap its
            // checkpoint with publication of the next block.
            let checkpoint = header.height.is_multiple_of(32);
            let before = Instant::now();
            if checkpoint {
                store = store.stage_checkpoint(parent).await?;
            }
            let stage = before.elapsed();
            let before = Instant::now();
            store = store.commit(batch).await?;
            let commit = before.elapsed();
            let before = Instant::now();
            if checkpoint {
                store = store.publish_checkpoint().await?.prune().await?;
            }
            let finish = before.elapsed();
            let elapsed = start.elapsed();
            if header.height > policy.lifetime {
                commits.push(commit);
                latency.push(elapsed);
                if checkpoint {
                    staged.push(commit);
                    checkpoints.push(stage + finish);
                }
                println!("{},{checkpoint},{},{},{},{},{}", header.height, validate.as_micros(),
                    stage.as_micros(), commit.as_micros(), finish.as_micros(), elapsed.as_micros());
            }
            last = Some((parent, txs, witnesses));
        }
        let wall = wall.elapsed();
        if !input.fill_buf()?.is_empty() {
            return Err("trailing proof blocks".into());
        }
        if commits.is_empty() {
            return Err("trace must exceed one lifetime".into());
        }
        let tip = store.db().header();
        let (parent, txs, witnesses) = last.expect("measured at least one block");
        let start = store.log_start();
        drop(store);
        let before = Instant::now();
        let store = Store::<_, N>::open(context.child("latest"), "state".into(), None).await?;
        let open = before.elapsed();
        assert_eq!(store.db().header(), tip);
        assert_eq!(store.log_start(), start);
        drop(store);
        let before = Instant::now();
        let store = Store::<_, N>::open(context.child("bounded"), "state".into(), Some(parent.size)).await?;
        let bounded = before.elapsed();
        assert_eq!(store.db().header(), parent);
        let batch = store.db().prepare(&txs, &witnesses)?;
        let store = store.commit(batch).await?;
        assert_eq!(store.db().header(), tip);
        eprintln!(
            "root={} log_start={start} measured_blocks={} wall_ms={} blocks_per_sec={:.1} reopen_us={} bounded_reopen_us={}",
            tip.root, commits.len(), wall.as_millis(), commits.len() as f64 / wall.as_secs_f64(),
            open.as_micros(), bounded.as_micros()
        );
        report("commit", commits);
        report("commit_during_checkpoint", staged);
        report("stage_publish_prune", checkpoints);
        report("validator", latency);
        Ok(())
    })
}
