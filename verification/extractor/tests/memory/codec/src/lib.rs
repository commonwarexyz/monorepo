//! The trait OwnedBytes of commonware-codec, as codec/src/buf.rs defines it, and a type of a
//! Commonware crate with a method of the name of a private field.
#![no_std]

pub mod buf {
    use bytes::Bytes;
    use core::any::Any;

    /// An owned byte container a decoded field can be built in.
    pub trait OwnedBytes: Sized + 'static {
        /// Builds the container from shared bytes.
        fn from_bytes(bytes: Bytes) -> Self;

        /// Claims a view a buffer offers in its own storage type, or returns it unchanged.
        fn claim<V: Any>(view: V) -> Result<Self, V> {
            let mut slot = Some(view);
            let any: &mut dyn Any = &mut slot;
            let claimed = any.downcast_mut::<Option<Self>>().and_then(Option::take);
            claimed.ok_or_else(|| slot.expect("the slot must hold the view"))
        }
    }

    impl OwnedBytes for Bytes {
        fn from_bytes(bytes: Bytes) -> Self {
            bytes
        }
    }
}

pub mod field {
    /// A private field and a method of one name, as in IoBuf::len.
    pub struct Counted {
        len: usize,
    }

    impl Counted {
        pub fn new(len: usize) -> Self {
            Self { len }
        }

        pub fn len(&self) -> usize {
            self.len
        }
    }
}
