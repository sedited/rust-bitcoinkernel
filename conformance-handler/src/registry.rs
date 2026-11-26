//! Named object storage that persists across requests.

use std::collections::HashMap;

use bitcoinkernel::{
    Block, BlockHash, BlockHashRef, BlockHeader, BlockTreeEntry, Chain, Context,
    PrecomputedTransactionData, ScriptPubkey, ScriptPubkeyRef, Transaction, TransactionRef, TxIn,
    TxInRef, TxOut, TxOutPoint, TxOutPointRef, TxOutRef, Txid, TxidRef,
};

use crate::chainstate::TempChainstateManager;
use crate::error::Error;
use crate::request::RefObject;

/// Defines [`Object`] with a variant per storable type, a `From` impl for each,
/// and a typed getter on [`Registry`] for each kind of object.
///
/// `owned` kinds only exist as owned objects; the getter returns a reference.
///
/// `either` kinds are stored in whichever form the C API returned them: owned
/// (e.g. from `*_create`/`*_copy`) or as a view into a parent (e.g.
/// `btck_transaction_get_txid`). The getter always returns a view, so handlers
/// do not care which form they got.
macro_rules! objects {
    (
        owned { $($variant:ident($ty:ty) => $getter:ident,)* }
        either { $($owned:ident | $view:ident => $either_getter:ident,)* }
    ) => {
        /// Every kind of object the handler can store.
        pub enum Object {
            $($variant($ty),)*
            $($owned($owned), $view($view<'static>),)*
        }

        impl Object {
            fn type_name(&self) -> &'static str {
                match self {
                    $(Object::$variant(_) => stringify!($variant),)*
                    $(Object::$owned(_) => stringify!($owned),
                      Object::$view(_) => stringify!($view),)*
                }
            }
        }

        $(
            impl From<$ty> for Object {
                fn from(value: $ty) -> Self {
                    Object::$variant(value)
                }
            }
        )*

        $(
            impl From<$owned> for Object {
                fn from(value: $owned) -> Self {
                    Object::$owned(value)
                }
            }

            impl From<$view<'static>> for Object {
                fn from(value: $view<'static>) -> Self {
                    Object::$view(value)
                }
            }
        )*

        impl Registry {
            $(
                pub fn $getter(&self, r: &RefObject) -> Result<&$ty, Error> {
                    match self.get(r)? {
                        Object::$variant(v) => Ok(v),
                        other => Err(wrong_type(r, stringify!($variant), other)),
                    }
                }
            )*

            $(
                pub fn $either_getter(&self, r: &RefObject) -> Result<$view<'_>, Error> {
                    match self.get(r)? {
                        Object::$owned(v) => Ok(v.as_ref()),
                        Object::$view(v) => Ok(*v),
                        other => Err(wrong_type(r, stringify!($owned), other)),
                    }
                }
            )*
        }
    };
}

objects! {
    owned {
        Context(Context) => context,
        ChainstateManager(TempChainstateManager) => chainstate_manager,
        Chain(Chain<'static>) => chain,
        BlockTreeEntry(BlockTreeEntry<'static>) => block_tree_entry,
        Block(Block) => block,
        BlockHeader(BlockHeader) => block_header,
        PrecomputedTransactionData(PrecomputedTransactionData) => precomputed_transaction_data,
    }
    either {
        BlockHash | BlockHashRef => block_hash,
        ScriptPubkey | ScriptPubkeyRef => script_pubkey,
        Transaction | TransactionRef => transaction,
        TxIn | TxInRef => transaction_input,
        TxOut | TxOutRef => transaction_output,
        TxOutPoint | TxOutPointRef => transaction_out_point,
        Txid | TxidRef => txid,
    }
}

/// Erases a view's lifetime so it can be stored in the registry.
///
/// # Safety
///
/// As in the C API, a view is only valid while the object it was taken from is.
/// The test must not use the view after destroying that object.
pub trait EraseLifetime {
    type Static;
    unsafe fn erase_lifetime(self) -> Self::Static;
}

macro_rules! impl_erase_lifetime {
    ($($view:ident),*) => {
        $(
            impl EraseLifetime for $view<'_> {
                type Static = $view<'static>;
                unsafe fn erase_lifetime(self) -> $view<'static> {
                    // Views are a C pointer plus a lifetime marker (Copy, no
                    // Drop), so this only drops the compile-time borrow check.
                    std::mem::transmute::<$view<'_>, $view<'static>>(self)
                }
            }
        )*
    };
}

impl_erase_lifetime!(
    Chain,
    BlockTreeEntry,
    BlockHashRef,
    ScriptPubkeyRef,
    TransactionRef,
    TxInRef,
    TxOutRef,
    TxOutPointRef,
    TxidRef
);

/// Stores named references to objects created during the test session.
///
/// Objects remain alive until explicitly destroyed or the registry is dropped.
/// Drop order does not matter: views do nothing when dropped.
#[derive(Default)]
pub struct Registry {
    objects: HashMap<String, Object>,
}

impl Registry {
    /// Stores an object under `ref_`, dropping any object previously stored there.
    pub fn store(&mut self, ref_: String, obj: Object) {
        self.objects.insert(ref_, obj);
    }

    /// Removes and drops the object stored under the referenced name.
    pub fn destroy(&mut self, reference: &RefObject) -> Result<(), Error> {
        self.objects
            .remove(&reference.ref_)
            .map(drop)
            .ok_or_else(|| not_found(reference))
    }

    fn get(&self, reference: &RefObject) -> Result<&Object, Error> {
        self.objects
            .get(&reference.ref_)
            .ok_or_else(|| not_found(reference))
    }
}

fn wrong_type(r: &RefObject, expected: &str, got: &Object) -> Error {
    Error::protocol(format!(
        "reference {} is not a {} (got {})",
        r.ref_,
        expected,
        got.type_name()
    ))
}

fn not_found(reference: &RefObject) -> Error {
    Error::protocol(format!("reference not found: {}", reference.ref_))
}
