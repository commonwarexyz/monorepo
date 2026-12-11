//! Run telemetry in its own process because the subscriber and thread checks are process-wide.

#![cfg(target_os = "linux")]

use bytes::Bytes;
use commonware_http::{
    client::collect_bounded,
    server,
    telemetry::{self, Logs, TracesConfig},
};
use commonware_runtime::{
    Clock as _, Listener as _, Network as _, Runner as _, Spawner as _, Supervisor as _, iouring,
};
use commonware_utils::{Probability, channel::mpsc};
use http::{Method, Request, Response, header::CONTENT_TYPE};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use std::{convert::Infallible, fs, io::ErrorKind, time::Duration};

const SPAN_NAME: &str = "commonware_telemetry_iouring_export";

fn assert_no_tokio_threads() {
    let mut unexpected = Vec::new();
    for task in fs::read_dir("/proc/self/task").unwrap() {
        let task = task.unwrap();
        let comm = match fs::read(task.path().join("comm")) {
            Ok(comm) => comm,
            // A thread can exit between reading the directory and opening comm.
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => panic!("could not read comm for {:?}: {err}", task.file_name()),
        };
        let name = comm.strip_suffix(b"\n").unwrap_or(&comm);
        // Linux comm stores at most 15 bytes of the thread name.
        if matches!(
            name,
            b"reqwest-interna" | b"tokio-runtime-w" | b"tokio-rt-worker"
        ) {
            unexpected.push((task.file_name(), String::from_utf8_lossy(name).into_owned()));
        }
    }
    assert!(
        unexpected.is_empty(),
        "unexpected runtime threads: {unexpected:?}"
    );
}

#[test]
fn iouring_telemetry_exports_without_tokio_threads() {
    let config = iouring::Config::new().with_worker_threads(2);
    iouring::Runner::new(config).start(|context| async move {
        let test = context.child("test");
        let export = async move {
            let listener = test.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (uploads, mut received) = mpsc::channel(1);
            test.child("collector").spawn(move |context| async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let uploads = uploads.clone();
                    async move {
                        let (parts, body) = request.into_parts();
                        let body = collect_bounded(body, 64 * 1024).await.unwrap();
                        uploads.try_send(Request::from_parts(parts, body)).unwrap();
                        let mut response = Response::new(Full::<Bytes>::default());
                        response
                            .headers_mut()
                            .insert(CONTENT_TYPE, "application/x-protobuf".parse().unwrap());
                        Ok::<_, Infallible>(response)
                    }
                });
                server::serve(context, listener, server::Config::default(), service)
                    .await
                    .unwrap();
            });

            telemetry::init(
                test.child("telemetry"),
                Logs {
                    level: tracing::Level::INFO,
                    json: false,
                },
                None,
                Some(TracesConfig {
                    endpoint: format!("http://{address}/v1/traces"),
                    name: "commonware-http-test".into(),
                    rate: Probability::from_f64(1.0).unwrap(),
                }),
            )
            .await
            .unwrap();
            let span = tracing::info_span!(SPAN_NAME);
            assert!(!span.is_disabled());
            drop(span);

            let upload = received
                .recv()
                .await
                .expect("collector stopped before export");
            assert_eq!(upload.method(), Method::POST);
            assert_eq!(upload.uri().path(), "/v1/traces");
            assert_eq!(upload.headers()[CONTENT_TYPE], "application/x-protobuf");
            assert!(
                upload
                    .body()
                    .windows(SPAN_NAME.len())
                    .any(|window| window == SPAN_NAME.as_bytes()),
                "exported span name missing from OTLP body"
            );
            assert_no_tokio_threads();
        };
        context
            .timeout(Duration::from_secs(20), export)
            .await
            .expect("telemetry export timed out");
    });
}
