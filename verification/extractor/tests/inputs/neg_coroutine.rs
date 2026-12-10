// A coroutine that yields outside an await. Nothing may translate it.
#![feature(coroutines, coroutine_trait, stmt_expr_attributes)]

pub fn f() -> impl core::ops::Coroutine<Yield = u64, Return = ()> {
    #[coroutine]
    || {
        yield 1u64;
    }
}
