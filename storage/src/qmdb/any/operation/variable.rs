use crate::{
    merkle::Family,
    qmdb::{
        any::operation::{
            COMMIT_CONTEXT, DELETE_CONTEXT, Operation, OperationCodec, UPDATE_CONTEXT, Update,
            update,
        },
        operation::{
            Key, commit_variable_payload_size, read_commit_variable, write_commit_variable,
        },
        value::{VariableEncoding, VariableValue},
    },
};
use commonware_codec::{Buf, Copying, EncodeSize, Error as CodecError, Read, ReadExt as _, Write};
use commonware_runtime::BufMut;

impl<F, V, S> OperationCodec<F, S> for VariableEncoding<V>
where
    F: Family,
    V: VariableValue,
    S: Update<Value = V, ValueEncoding = Self>
        + Write
        + Read<Cfg = (<S::Key as Read>::Cfg, <V as Read>::Cfg)>,
{
    type ReadCfg = (<S::Key as Read>::Cfg, <V as Read>::Cfg);

    fn write_operation(op: &Operation<F, S>, buf: &mut impl BufMut) {
        match op {
            Operation::Delete(k) => {
                DELETE_CONTEXT.write(buf);
                k.write(buf);
            }
            Operation::Update(p) => {
                UPDATE_CONTEXT.write(buf);
                p.write(buf);
            }
            Operation::Commit(metadata, floor_loc) => {
                COMMIT_CONTEXT.write(buf);
                write_commit_variable(metadata, *floor_loc, buf);
            }
        }
    }

    fn read_operation(
        buf: &mut impl Buf,
        cfg: &Self::ReadCfg,
    ) -> Result<Operation<F, S>, CodecError> {
        match u8::read(buf)? {
            DELETE_CONTEXT => {
                let key = S::Key::read_cfg(buf, &cfg.0)?;
                Ok(Operation::Delete(key))
            }
            UPDATE_CONTEXT => {
                let payload = S::read_cfg(buf, cfg)?;
                Ok(Operation::Update(payload))
            }
            COMMIT_CONTEXT => {
                let (metadata, floor_loc) = read_commit_variable(buf, &cfg.1)?;
                Ok(Operation::Commit(metadata, floor_loc))
            }
            e => Err(CodecError::InvalidEnum(e)),
        }
    }

    fn read_key(encoded: &[u8], cfg: &Self::ReadCfg) -> Result<Option<(S::Key, bool)>, CodecError> {
        let mut buf = Copying(encoded);
        match u8::read(&mut buf)? {
            DELETE_CONTEXT => Ok(Some((S::Key::read_cfg(&mut buf, &cfg.0)?, true))),
            UPDATE_CONTEXT => Ok(Some((S::Key::read_cfg(&mut buf, &cfg.0)?, false))),
            COMMIT_CONTEXT => Ok(None),
            e => Err(CodecError::InvalidEnum(e)),
        }
    }
}

// EncodeSize for ordered variable operations.
impl<F, K, V> EncodeSize for Operation<F, update::Ordered<K, VariableEncoding<V>>>
where
    F: Family,
    K: Key,
    V: VariableValue,
    update::Ordered<K, VariableEncoding<V>>: EncodeSize,
{
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Delete(k) => k.encode_size(),
            Self::Update(p) => p.encode_size(),
            Self::Commit(v, floor) => commit_variable_payload_size(v, *floor),
        }
    }
}

// EncodeSize for unordered variable operations.
impl<F, K, V> EncodeSize for Operation<F, update::Unordered<K, VariableEncoding<V>>>
where
    F: Family,
    K: Key,
    V: VariableValue,
    update::Unordered<K, VariableEncoding<V>>: EncodeSize,
{
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Delete(k) => k.encode_size(),
            Self::Update(p) => p.encode_size(),
            Self::Commit(v, floor) => commit_variable_payload_size(v, *floor),
        }
    }
}
