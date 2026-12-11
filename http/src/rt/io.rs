use bytes::{Buf as _, Bytes, BytesMut};
use commonware_runtime::{Error, IoBufs, RecvSome, Shutdown};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use std::{
    future::Future,
    io::{self, IoSlice},
    mem,
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

const CHUNK_SIZE: usize = 16 * 1024;

type Operation<T> = Pin<Box<dyn Future<Output = T> + Send>>;

enum Reader<S> {
    Idle(S),
    Reading(Operation<(S, Result<Option<IoBufs>, Error>)>),
    Eof,
    Failed(Arc<Error>),
}

enum Writer<S> {
    Idle(S),
    Sending(Operation<(S, Result<(), Error>)>),
    ShuttingDown(Operation<Result<(), Error>>),
    Closed,
    Failed(Arc<Error>),
}

/// Adapts independent Commonware connection halves to Hyper's poll-based I/O.
///
/// Pending operations own their halves and persist across calls. A successful
/// write copies a bounded prefix from the supplied buffer or slices into an
/// owned slot. Flush waits for that slot to finish sending. Poll this adapter
/// on the owning runtime's workers.
pub struct Io<Si, St> {
    reader: Reader<St>,
    unread: IoBufs,
    writer: Writer<Si>,
}

// Only the boxed futures are pinned. Moving this adapter leaves them in place.
impl<Si, St> Unpin for Io<Si, St> {}

impl<Si, St> Io<Si, St> {
    /// Adapt a connected sink and stream.
    pub fn new(sink: Si, stream: St) -> Self {
        Self {
            reader: Reader::Idle(stream),
            unread: IoBufs::default(),
            writer: Writer::Idle(sink),
        }
    }

    fn poll_pending_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = match &mut self.writer {
            Writer::Sending(future) => {
                let (sink, result) = ready!(future.as_mut().poll(cx));
                result.map(|()| Writer::Idle(sink))
            }
            Writer::ShuttingDown(future) => {
                ready!(future.as_mut().poll(cx)).map(|()| Writer::Closed)
            }
            Writer::Idle(_) | Writer::Closed => return Poll::Ready(Ok(())),
            Writer::Failed(error) => return Poll::Ready(Err(io_error(error.clone()))),
        };
        Poll::Ready(match result {
            Ok(next) => {
                self.writer = next;
                Ok(())
            }
            Err(error) => {
                let error = Arc::new(error);
                self.writer = Writer::Failed(error.clone());
                Err(io_error(error))
            }
        })
    }
}

fn io_error(error: Arc<Error>) -> io::Error {
    let kind = match error.as_ref() {
        Error::Timeout => io::ErrorKind::TimedOut,
        Error::Closed => io::ErrorKind::BrokenPipe,
        Error::Io(error) => error.kind(),
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

impl<Si, St: RecvSome> Read for Io<Si, St> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(max) = NonZeroUsize::new(buf.remaining().min(CHUNK_SIZE)) else {
            return Poll::Ready(Ok(()));
        };

        if !this.unread.has_remaining() {
            if matches!(this.reader, Reader::Idle(_)) {
                let Reader::Idle(mut stream) = mem::replace(&mut this.reader, Reader::Eof) else {
                    unreachable!("idle reader has a stream");
                };
                this.reader = Reader::Reading(Box::pin(async move {
                    let result = stream.recv_some(max).await;
                    (stream, result)
                }));
            }

            let (stream, result) = match &mut this.reader {
                Reader::Reading(future) => ready!(future.as_mut().poll(cx)),
                Reader::Eof => return Poll::Ready(Ok(())),
                Reader::Failed(error) => return Poll::Ready(Err(io_error(error.clone()))),
                Reader::Idle(_) => unreachable!("idle stream starts a read"),
            };
            match result {
                Ok(Some(bytes)) => {
                    this.unread = bytes;
                    this.reader = Reader::Idle(stream);
                }
                Ok(None) => {
                    this.reader = Reader::Eof;
                    return Poll::Ready(Ok(()));
                }
                Err(error) => {
                    let error = Arc::new(error);
                    this.reader = Reader::Failed(error.clone());
                    return Poll::Ready(Err(io_error(error)));
                }
            }
        }

        // A later caller can supply a smaller cursor than the one that started the read.
        while buf.remaining() > 0 && this.unread.has_remaining() {
            let chunk = this.unread.chunk();
            let n = buf.remaining().min(chunk.len());
            buf.put_slice(&chunk[..n]);
            this.unread.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Si: Shutdown, St> Io<Si, St> {
    fn poll_write_slot(
        &mut self,
        cx: &mut Context<'_>,
        len: usize,
        copy: impl FnOnce() -> Bytes,
    ) -> Poll<io::Result<usize>> {
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_pending_write(cx))?;

        let Writer::Idle(mut sink) = mem::replace(&mut self.writer, Writer::Closed) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let bytes = copy();
        self.writer = Writer::Sending(Box::pin(async move {
            let result = sink.send(bytes).await;
            (sink, result)
        }));

        // The owned slot accepts this caller's prefix even when delivery is pending.
        if let Poll::Ready(Err(error)) = self.poll_pending_write(cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(len))
    }
}

impl<Si: Shutdown, St> Write for Io<Si, St> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let len = buf.len().min(CHUNK_SIZE);
        self.get_mut()
            .poll_write_slot(cx, len, || Bytes::copy_from_slice(&buf[..len]))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut len = 0;
        for buf in bufs {
            len += buf.len().min(CHUNK_SIZE - len);
            if len == CHUNK_SIZE {
                break;
            }
        }
        self.get_mut().poll_write_slot(cx, len, || {
            let mut bytes = BytesMut::with_capacity(len);
            for buf in bufs {
                let take = buf.len().min(len - bytes.len());
                bytes.extend_from_slice(&buf[..take]);
                if bytes.len() == len {
                    break;
                }
            }
            bytes.freeze()
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_pending_write(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_pending_write(cx))?;
        if let Writer::Idle(sink) = mem::replace(&mut this.writer, Writer::Closed) {
            this.writer = Writer::ShuttingDown(Box::pin(sink.shutdown()));
            return this.poll_pending_write(cx);
        }
        Poll::Ready(Ok(()))
    }
}

impl<Si, St> Connection for Io<Si, St> {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Sink, Stream};
    use commonware_utils::{channel::oneshot, sync::Mutex};
    use futures::task::noop_waker_ref;
    use hyper::rt::ReadBuf;
    use std::collections::VecDeque;

    type ReadResult = Result<Option<IoBufs>, Error>;

    #[derive(Default)]
    struct TestStream {
        ready: Option<oneshot::Receiver<()>>,
        reads: VecDeque<ReadResult>,
    }

    impl Stream for TestStream {
        async fn recv(&mut self, _: usize) -> Result<IoBufs, Error> {
            unreachable!("the adapter reads with recv_some")
        }

        fn peek(&self, _: usize) -> &[u8] {
            &[]
        }
    }

    impl RecvSome for TestStream {
        async fn recv_some(&mut self, max: NonZeroUsize) -> ReadResult {
            if let Some(ready) = self.ready.take() {
                ready.await.unwrap();
            }
            let result = self.reads.pop_front().expect("unexpected read");
            if let Ok(Some(data)) = &result {
                assert!((1..=max.get()).contains(&data.remaining()));
            }
            result
        }
    }

    #[derive(Default)]
    struct TestSink {
        ready: Option<oneshot::Receiver<()>>,
        events: Arc<Mutex<Vec<Option<Bytes>>>>,
        fail: bool,
    }

    impl Sink for TestSink {
        async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
            if let Some(ready) = self.ready.take() {
                ready.await.unwrap();
            }
            if self.fail {
                return Err(Error::SendFailed);
            }
            self.events.lock().push(Some(bufs.into().coalesce().into()));
            Ok(())
        }
    }

    impl Shutdown for TestSink {
        async fn shutdown(self) -> Result<(), Error> {
            self.events.lock().push(None);
            Ok(())
        }
    }

    #[test]
    fn read_preserves_data_when_the_cursor_changes() {
        let (ready, wait) = oneshot::channel();
        let mut io = Box::pin(Io::new(
            TestSink::default(),
            TestStream {
                ready: Some(wait),
                reads: [Ok(Some(Bytes::from_static(b"abcdef").into())), Ok(None)].into(),
            },
        ));
        let mut cx = Context::from_waker(noop_waker_ref());
        let mut data = [0; 8];
        let mut buf = ReadBuf::new(&mut data);
        assert!(io.as_mut().poll_read(&mut cx, buf.unfilled()).is_pending());

        ready.send(()).unwrap();
        let mut smaller = [0; 2];
        let mut buf = ReadBuf::new(&mut smaller);
        assert!(matches!(
            io.as_mut().poll_read(&mut cx, buf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"ab");
        let mut buf = ReadBuf::new(&mut data);
        assert!(matches!(
            io.as_mut().poll_read(&mut cx, buf.unfilled()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"cdef");

        for _ in 0..2 {
            let mut buf = ReadBuf::new(&mut data);
            assert!(matches!(
                io.as_mut().poll_read(&mut cx, buf.unfilled()),
                Poll::Ready(Ok(()))
            ));
            assert!(buf.filled().is_empty());
        }
    }

    #[test]
    fn vectored_write_coalesces_only_a_bounded_prefix() {
        let (ready, wait) = oneshot::channel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut io = Box::pin(Io::new(
            TestSink {
                ready: Some(wait),
                events: events.clone(),
                fail: false,
            },
            TestStream::default(),
        ));
        let mut cx = Context::from_waker(noop_waker_ref());
        let body = vec![b'b'; CHUNK_SIZE];
        let initial = [IoSlice::new(b""), IoSlice::new(b"a"), IoSlice::new(&body)];
        assert!(io.is_write_vectored());
        assert!(matches!(
            io.as_mut().poll_write_vectored(&mut cx, &initial),
            Poll::Ready(Ok(CHUNK_SIZE))
        ));
        let next = [IoSlice::new(b"c"), IoSlice::new(b"d")];
        assert!(io.as_mut().poll_write_vectored(&mut cx, &next).is_pending());
        ready.send(()).unwrap();
        assert!(matches!(
            io.as_mut().poll_write_vectored(&mut cx, &next),
            Poll::Ready(Ok(2))
        ));

        let events = events.lock();
        let [Some(first), Some(second)] = events.as_slice() else {
            panic!("expected exactly two sends");
        };
        assert_eq!(first.len(), CHUNK_SIZE);
        assert_eq!(first[0], b'a');
        assert_eq!(first[1..], body[..CHUNK_SIZE - 1]);
        assert_eq!(second.as_ref(), b"cd");
    }

    #[test]
    fn write_acknowledges_only_the_current_callers_bytes() {
        let (ready, wait) = oneshot::channel();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut io = Box::pin(Io::new(
            TestSink {
                ready: Some(wait),
                events: events.clone(),
                fail: false,
            },
            TestStream::default(),
        ));
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(
            io.as_mut().poll_write(&mut cx, b"first"),
            Poll::Ready(Ok(5))
        ));
        assert!(io.as_mut().poll_write(&mut cx, b"lost").is_pending());
        assert!(io.as_mut().poll_flush(&mut cx).is_pending());
        ready.send(()).unwrap();

        assert!(matches!(
            io.as_mut().poll_write(&mut cx, b"new"),
            Poll::Ready(Ok(3))
        ));
        assert!(matches!(
            io.as_mut().poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            io.as_mut().poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(io.as_mut().poll_write(&mut cx, b"x"),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(
            *events.lock(),
            [
                Some(Bytes::from_static(b"first")),
                Some(Bytes::from_static(b"new")),
                None,
            ]
        );
    }

    #[test]
    fn pending_write_failure_is_sticky() {
        let (ready, wait) = oneshot::channel();
        let mut io = Box::pin(Io::new(
            TestSink {
                ready: Some(wait),
                fail: true,
                ..Default::default()
            },
            TestStream {
                reads: [Err(Error::RecvFailed)].into(),
                ..Default::default()
            },
        ));
        let mut cx = Context::from_waker(noop_waker_ref());
        assert!(matches!(
            io.as_mut().poll_write(&mut cx, b"first"),
            Poll::Ready(Ok(5))
        ));
        ready.send(()).unwrap();
        assert!(matches!(
            io.as_mut().poll_flush(&mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            io.as_mut().poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));

        let mut data = [0; 8];
        let mut buf = ReadBuf::new(&mut data);
        assert!(matches!(
            io.as_mut().poll_read(&mut cx, buf.unfilled()),
            Poll::Ready(Err(_))
        ));
        assert!(matches!(
            io.as_mut().poll_read(&mut cx, buf.unfilled()),
            Poll::Ready(Err(_))
        ));
    }
}
