//! Linux storage latency and interference harness. Emits one JSON record per wave or probe.
//! Run with a fresh root on a real filesystem. Large removals allocate up to 64 GiB.
use commonware_allocator::mimalloc;
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    linux::run()
}

#[cfg(target_os = "linux")]
mod linux {
    use clap::Parser;
    use commonware_formatting::hex;
    use commonware_runtime::{
        Blob, Clock, Listener, Network, ReadOptions, Runner as _, Sink, Spawner, Storage, Stream,
        WriteOptions, iouring, tokio,
    };
    use commonware_utils::sync::Barrier;
    use serde_json::json;
    use std::{
        fs,
        num::NonZeroUsize,
        path::{Path, PathBuf},
        process::Command,
        sync::Arc,
        time::{Duration, Instant},
    };

    #[derive(Parser)]
    struct Args {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        tokio: bool,
        #[arg(long, default_value = "3")]
        workers: NonZeroUsize,
        /// micro, idle, churn or burst.
        #[arg(long)]
        mode: String,
        #[arg(long, default_value_t = 2)]
        seconds: u64,
        /// Minimum number of samples per microbenchmark, except large removals.
        #[arg(long, default_value_t = 128)]
        samples: usize,
    }

    pub fn run() {
        let mut args = Args::parse_from(std::env::args_os().filter(|a| a != "--bench"));
        args.root = args.root.join(format!("namespace-{}", std::process::id()));
        fs::create_dir(&args.root).unwrap();
        if args.tokio {
            tokio::Runner::new(
                tokio::Config::default()
                    .with_worker_threads(args.workers)
                    .with_storage_directory(args.root.clone()),
            )
            .start(|ctx| measure(ctx, &args));
        } else {
            iouring::Runner::new(
                iouring::Config::default()
                    .with_worker_threads(args.workers)
                    .with_storage_directory(args.root.clone()),
            )
            .start(|ctx| measure(ctx, &args));
        }
        fs::remove_dir_all(&args.root).unwrap();
    }

    async fn measure<C: Storage + Spawner + Network + Clock>(ctx: C, args: &Args) {
        let start = Instant::now();
        let (template, _) = ctx.open("seed", b"x").await.unwrap();
        let cold_ns = start.elapsed().as_nanos();
        template
            .write_at(0, vec![7; 4096], WriteOptions::SYNC)
            .await
            .unwrap();
        drop(template);
        println!("{}", json!({"cold_ns":cold_ns}));
        match args.mode.as_str() {
            "micro" => micro(&ctx, &args.root, args.samples).await,
            "burst" => {
                let start = Instant::now();
                let tasks: Vec<_> = (0..640u64)
                    .map(|i| {
                        ctx.child("burst")
                            .shared(i % 32 == 0)
                            .spawn(move |c| async move {
                                c.open("burst", &i.to_le_bytes()).await.unwrap();
                            })
                    })
                    .collect();
                for task in tasks {
                    task.await.unwrap();
                }
                println!("{}", json!({"burst_ns":start.elapsed().as_nanos()}));
            }
            "idle" | "churn" => {
                probes(ctx, args.mode == "churn", Duration::from_secs(args.seconds)).await
            }
            _ => panic!("unknown mode"),
        }
    }

    async fn micro<C: Storage + Spawner>(ctx: &C, root: &Path, samples: usize) {
        // Copy a valid fixture outside each wave. Each caller owns a distinct name.
        let seed = fs::read(root.join("seed/78")).unwrap();
        for entries in [10, 1000] {
            let dir = root.join(format!("scan{entries}"));
            fs::create_dir(&dir).unwrap();
            for i in 0..entries {
                fs::write(dir.join(format!("{i:08x}")), &seed).unwrap();
            }
        }
        for op in [
            "open",
            "create",
            "new_partition",
            "debt",
            "remove",
            "remove_1g",
            "partition",
            "scan10",
            "scan1000",
            "direct",
        ] {
            for n in [1usize, 8, 64] {
                let waves = if op == "remove_1g" {
                    8usize.div_ceil(n)
                } else {
                    samples.div_ceil(n)
                };
                let dir = root.join(op);
                if !dir.exists() {
                    fs::create_dir(&dir).unwrap();
                }
                for wave in 0..waves {
                    let gate = Arc::new(Barrier::new(n));
                    let mut handles = Vec::new();
                    for i in 0..n {
                        let id = wave * n + i;
                        let name = ((id as u64) * 128 + n as u64).to_le_bytes();
                        let partition = match op {
                            "new_partition" | "partition" => format!("{op}_{n}_{id}"),
                            _ => op.to_string(),
                        };
                        let path = dir.join(hex(&name));
                        match op {
                            "partition" => {
                                let p = root.join(&partition);
                                fs::create_dir(&p).unwrap();
                                for j in 0..100 {
                                    fs::write(p.join(format!("{j:08x}")), &seed).unwrap();
                                }
                            }
                            "open" | "debt" | "remove" | "direct" | "remove_1g" => {
                                fs::write(&path, &seed).unwrap();
                                if op == "remove_1g" {
                                    assert!(
                                        Command::new("fallocate")
                                            .args(["-l", "1G"])
                                            .arg(&path)
                                            .status()
                                            .unwrap()
                                            .success()
                                    );
                                    fs::File::open(path).unwrap().sync_all().unwrap();
                                }
                            }
                            _ => {}
                        }
                        let gate = gate.clone();
                        handles.push(ctx.child("caller").spawn(move |c| async move {
                            let mut held = None;
                            if matches!(op, "direct" | "debt") {
                                let (blob, _) = c.open(&partition, &name).await.unwrap();
                                if op == "debt" {
                                    blob.write_at(0, vec![3; 4096], WriteOptions::default())
                                        .await
                                        .unwrap();
                                } else {
                                    held = Some(blob);
                                }
                            }
                            gate.wait().await;
                            let start = Instant::now();
                            match op {
                                "scan10" | "scan1000" => {
                                    assert_eq!(
                                        c.scan(op).await.unwrap().len(),
                                        if op == "scan10" { 10 } else { 1000 }
                                    );
                                }
                                "partition" => c.remove(&partition, None).await.unwrap(),
                                "remove" | "remove_1g" => {
                                    c.remove(&partition, Some(&name)).await.unwrap()
                                }
                                "direct" => {
                                    held.as_ref()
                                        .unwrap()
                                        .read_at(0, 4096, ReadOptions::DONT_CACHE)
                                        .await
                                        .unwrap();
                                }
                                _ => {
                                    held = Some(c.open(&partition, &name).await.unwrap().0);
                                }
                            }
                            let end = Instant::now();
                            drop(held);
                            (start, end)
                        }));
                    }
                    let mut times = Vec::new();
                    for h in handles {
                        times.push(h.await.unwrap());
                    }
                    let start = times.iter().map(|t| t.0).min().unwrap();
                    let span = times.iter().map(|t| t.1).max().unwrap() - start;
                    let ns: Vec<_> = times.iter().map(|t| (t.1 - t.0).as_nanos()).collect();
                    println!("{}", json!({"op":op,"n":n,"ns":ns,"span":span.as_nanos()}));
                }
            }
        }
    }

    async fn probes<C: Storage + Spawner + Network + Clock>(
        ctx: C,
        churn: bool,
        duration: Duration,
    ) {
        let (blob, _) = ctx.open("seed", b"x").await.unwrap();
        let mut listener = ctx.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = ctx.child("echo").spawn(move |_| async move {
            let (_, mut tx, mut rx) = listener.accept().await.unwrap();
            while let Ok(bytes) = rx.recv(8).await {
                tx.send(bytes).await.unwrap();
            }
        });
        let (mut tx, mut rx) = ctx.dial(addr).await.unwrap();
        let gate = Arc::new(Barrier::new(4));
        let mut probes = Vec::new();
        let ready = gate.clone();
        probes.push(ctx.child("timer").spawn(move |c| async move {
            ready.wait().await;
            let end = Instant::now() + duration;
            let mut ns = Vec::new();
            while Instant::now() < end {
                let t = Instant::now();
                c.sleep(Duration::from_millis(1)).await;
                ns.push(t.elapsed().as_nanos().saturating_sub(1_000_000));
            }
            ("timer", ns)
        }));
        let ready = gate.clone();
        probes.push(ctx.child("tcp").spawn(move |c| async move {
            ready.wait().await;
            let end = Instant::now() + duration;
            let mut ns = Vec::new();
            while Instant::now() < end {
                let t = Instant::now();
                tx.send(b"pingpong").await.unwrap();
                rx.recv(8).await.unwrap();
                ns.push(t.elapsed().as_nanos());
                c.sleep(Duration::from_micros(200)).await;
            }
            ("tcp", ns)
        }));
        let ready = gate.clone();
        probes.push(ctx.child("cached").spawn(move |c| async move {
            ready.wait().await;
            let end = Instant::now() + duration;
            let mut ns = Vec::new();
            while Instant::now() < end {
                let t = Instant::now();
                blob.read_at(0, 4096, ReadOptions::default()).await.unwrap();
                ns.push(t.elapsed().as_nanos());
                c.sleep(Duration::from_micros(200)).await;
            }
            ("cached", ns)
        }));
        let sections = ctx
            .child("journal")
            .spawn(move |ctx| async move {
                gate.wait().await;
                let end = Instant::now() + duration;
                let mut sections = 0u64;
                while churn && Instant::now() < end {
                    let (section, _) = ctx.open("log", &sections.to_le_bytes()).await.unwrap();
                    section
                        .write_at(0, vec![1; 1024 * 1024], WriteOptions::default())
                        .await
                        .unwrap();
                    section.sync().await.unwrap();
                    drop(section);
                    if sections >= 4 {
                        ctx.remove("log", Some(&(sections - 4).to_le_bytes()))
                            .await
                            .unwrap();
                    }
                    sections += 1;
                }
                sections
            })
            .await
            .unwrap();
        for probe in probes {
            let (probe, ns) = probe.await.unwrap();
            println!("{}", json!({"probe":probe,"ns":ns,"sections":sections}));
        }
        server.await.unwrap();
    }
}
