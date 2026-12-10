use crate::{STORAGE_DEPTH, config, nanos, p99};
use commonware_runtime::{
    Blob as _, IoBufMut, ReadOptions, Runner as _, Storage as _, WriteOptions, iouring,
};
use futures::{StreamExt as _, stream::FuturesUnordered};
use rand::{Rng as _, SeedableRng, rngs::SmallRng};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, File},
    hint::black_box,
    io,
    mem::MaybeUninit,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const WORKERS: usize = 1;
const READS: usize = 4096;
const BLOCK_SIZE: usize = 4096;
const FILE_BLOCKS: usize = 16_384;
const FILL_CHUNK: usize = 1024 * 1024;
const PARTITION: &str = "pressure-storage";
const BLOB: &[u8] = b"blob";
const BLOB_FILENAME: &str = "626c6f62";

struct RunDirectory(PathBuf);

impl RunDirectory {
    fn create() -> Self {
        let parent = env::var_os("BENCH_DIR").map_or_else(env::temp_dir, PathBuf::from);
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = parent.join(format!("perf-pressure-{}-{suffix}", process::id()));
        fs::create_dir(&root).unwrap_or_else(|error| panic!("create {}: {error}", root.display()));
        Self(root)
    }
}

impl Drop for RunDirectory {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("remove {}: {error}", self.0.display());
        }
    }
}

fn evict(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    // SAFETY: The file owns the valid descriptor throughout the call.
    let error = unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error))
    }
}

fn cpu_clock(id: libc::clockid_t) -> Duration {
    let mut time = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: The output pointer is valid and read only if clock_gettime initialized it.
    let time = unsafe {
        assert_eq!(
            libc::clock_gettime(id, time.as_mut_ptr()),
            0,
            "read CPU clock"
        );
        time.assume_init()
    };
    Duration::new(
        time.tv_sec.try_into().unwrap(),
        time.tv_nsec.try_into().unwrap(),
    )
}

pub fn cold() -> Value {
    let root = RunDirectory::create();
    let runner = iouring::Runner::new(config(WORKERS).with_storage_directory(&root.0));
    let blob_path = root.0.join(PARTITION).join(BLOB_FILENAME);
    let blob_bytes = FILE_BLOCKS * BLOCK_SIZE;
    let mut result = runner.start(move |context| async move {
        let (blob, len) = context
            .open(PARTITION, BLOB)
            .await
            .expect("open scratch blob");
        assert_eq!(len, 0);
        let mut rng = SmallRng::seed_from_u64(0x5880);
        for offset in (0..blob_bytes).step_by(FILL_CHUNK) {
            let mut payload = vec![0; FILL_CHUNK];
            rng.fill_bytes(&mut payload);
            blob.write_at(offset as u64, payload, WriteOptions::default())
                .await
                .expect("fill scratch blob");
        }
        blob.sync()
            .await
            .expect("sync scratch blob before eviction");

        // Multiplication by an odd integer permutes the power-of-two block space.
        let jobs: Vec<_> = (0..READS)
            .map(|index| {
                let block = (index * 4049 + 43) % FILE_BLOCKS;
                (
                    (block * BLOCK_SIZE) as u64,
                    IoBufMut::with_capacity(BLOCK_SIZE),
                )
            })
            .collect();
        let mut samples = Vec::with_capacity(READS);
        evict(&blob_path).expect("evict scratch blob pages");
        let process_start = cpu_clock(libc::CLOCK_PROCESS_CPUTIME_ID);
        let worker_start = cpu_clock(libc::CLOCK_THREAD_CPUTIME_ID);
        let started = Instant::now();
        let mut reads: FuturesUnordered<_> = jobs
            .into_iter()
            .map(|(offset, buffer)| {
                let blob = &blob;
                async move {
                    let result = blob
                        .read_at_buf(offset, BLOCK_SIZE, buffer, ReadOptions::default())
                        .await;
                    (nanos(started.elapsed()), result)
                }
            })
            .collect();
        while let Some((latency, result)) = reads.next().await {
            let read = result.expect("read scratch block");
            assert_eq!(black_box(read).len(), BLOCK_SIZE);
            samples.push(latency);
        }
        let elapsed = nanos(started.elapsed());
        let worker_cpu = nanos(cpu_clock(libc::CLOCK_THREAD_CPUTIME_ID) - worker_start);
        let process_cpu = nanos(cpu_clock(libc::CLOCK_PROCESS_CPUTIME_ID) - process_start);
        assert_eq!(samples.len(), READS);
        let p99 = p99(&mut samples);
        json!({
            "value": p99, "p99_ns": p99, "max_ns": samples.iter().max(), "workers": WORKERS,
            "reads": READS, "storage_queue_depth": STORAGE_DEPTH, "block_bytes": BLOCK_SIZE,
            "file_bytes": blob_bytes, "elapsed_ns": elapsed,
            "wall_ns_per_read": elapsed / READS as u64,
            "cpu_ns_per_read": process_cpu / READS as u64,
            "worker_cpu_ns_per_read": worker_cpu / READS as u64,
            "eviction": "posix_fadvise_dontneed",
        })
    });
    result["storage_parent"] = root.0.parent().unwrap().display().to_string().into();
    result
}
