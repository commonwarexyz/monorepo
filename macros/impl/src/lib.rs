//! Proc-macro implementation for `commonware-macros`.
//!
//! This is an internal crate. Use [`commonware-macros`](https://docs.rs/commonware-macros)
//! instead.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

use crate::nextest::configured_test_groups;
use proc_macro::TokenStream;
use proc_macro_crate::{FoundCrate, crate_name};
use proc_macro2::Span;
use quote::{format_ident, quote};
use syn::{
    Error, Expr, Ident, Item, ItemFn, LitStr, Pat, Token, Visibility, braced,
    parse::{Parse, ParseStream, Result},
    parse_macro_input,
};

mod nextest;

/// Highest stability level index (`EPSILON`).
const MAX_LEVEL: u8 = 5;

/// Error reported for input that is not a level name.
const LEVEL_NAME_ERROR: &str =
    "expected stability level: WIP, ALPHA, BETA, GAMMA, DELTA, or EPSILON";

/// Stability level input: one of the named levels (WIP, ALPHA, BETA, GAMMA, DELTA, EPSILON).
///
/// Integer levels are not accepted, so inserting a level can never silently change what an
/// existing annotation means.
struct StabilityLevel {
    value: u8,
}

impl Parse for StabilityLevel {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let ident: Ident = input
            .parse()
            .map_err(|err| Error::new(err.span(), LEVEL_NAME_ERROR))?;
        let value = match ident.to_string().as_str() {
            "WIP" => 0,
            "ALPHA" => 1,
            "BETA" => 2,
            "GAMMA" => 3,
            "DELTA" => 4,
            "EPSILON" => 5,
            _ => return Err(Error::new(ident.span(), LEVEL_NAME_ERROR)),
        };
        Ok(Self { value })
    }
}

fn level_name(level: u8) -> &'static str {
    match level {
        0 => "WIP",
        1 => "ALPHA",
        2 => "BETA",
        3 => "GAMMA",
        4 => "DELTA",
        5 => "EPSILON",
        _ => unreachable!(),
    }
}

/// Generates cfg identifiers that should exclude an item at the given stability level.
///
/// The stability system works by excluding items when building at higher stability levels.
/// For example, an item marked `#[stability(BETA)]` (level 2) should be excluded when
/// building with `--cfg commonware_stability_GAMMA` (level 3) or higher.
///
/// This function returns identifiers for all levels above the given level, plus `RESERVED`.
///
/// ```text
/// Level 0 (WIP)     -> excludes at: ALPHA, BETA, GAMMA, DELTA, EPSILON, RESERVED
/// Level 1 (ALPHA)   -> excludes at: BETA, GAMMA, DELTA, EPSILON, RESERVED
/// Level 2 (BETA)    -> excludes at: GAMMA, DELTA, EPSILON, RESERVED
/// Level 3 (GAMMA)   -> excludes at: DELTA, EPSILON, RESERVED
/// Level 4 (DELTA)   -> excludes at: EPSILON, RESERVED
/// Level 5 (EPSILON) -> excludes at: RESERVED
/// ```
///
/// `RESERVED` is a special level used by `scripts/find_unstable_public.sh` to exclude ALL
/// stability-marked items, leaving only unmarked public items visible in rustdoc output.
fn exclusion_cfg_names(level: u8) -> Vec<proc_macro2::Ident> {
    let mut names: Vec<_> = ((level + 1)..=MAX_LEVEL)
        .map(|l| format_ident!("commonware_stability_{}", level_name(l)))
        .collect();

    names.push(format_ident!("commonware_stability_RESERVED"));
    names
}

/// Generates the cfg predicate under which an item at the given stability level is compiled.
///
/// Levels at or above `ALPHA` are subtractive: they are compiled unless a higher level is
/// selected, so a build that selects no level compiles them (ALPHA is the default).
///
/// `WIP` is additive: it is compiled only when `commonware_stability_WIP` is set (the
/// monorepo does so in `.cargo/config.toml`) and no other level is selected. Consumers of the
/// library select nothing and therefore never compile `WIP` items.
fn inclusion_cfg(level: u8) -> proc_macro2::TokenStream {
    let exclude_names = exclusion_cfg_names(level);
    if level == 0 {
        let wip = format_ident!("commonware_stability_{}", level_name(0));
        quote! { all(#wip, not(any(#(#exclude_names),*))) }
    } else {
        quote! { not(any(#(#exclude_names),*)) }
    }
}

#[proc_macro_attribute]
pub fn stability(attr: TokenStream, item: TokenStream) -> TokenStream {
    let level = parse_macro_input!(attr as StabilityLevel);
    let cfg = inclusion_cfg(level.value);

    let item2: proc_macro2::TokenStream = item.into();
    let expanded = quote! {
        #[cfg(#cfg)]
        #item2
    };

    TokenStream::from(expanded)
}

/// Input for the `stability_mod!` macro: `level, visibility mod name`
struct StabilityModInput {
    level: StabilityLevel,
    visibility: Visibility,
    name: Ident,
}

impl Parse for StabilityModInput {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let level: StabilityLevel = input.parse()?;
        input.parse::<Token![,]>()?;
        let visibility: Visibility = input.parse()?;
        input.parse::<Token![mod]>()?;
        let name: Ident = input.parse()?;
        Ok(Self {
            level,
            visibility,
            name,
        })
    }
}

#[proc_macro]
pub fn stability_mod(input: TokenStream) -> TokenStream {
    let StabilityModInput {
        level,
        visibility,
        name,
    } = parse_macro_input!(input as StabilityModInput);

    let cfg = inclusion_cfg(level.value);

    let expanded = quote! {
        #[cfg(#cfg)]
        #visibility mod #name;
    };

    TokenStream::from(expanded)
}

/// Input for the `stability_scope!` macro: `level [, cfg(predicate)] { items... }`
struct StabilityScopeInput {
    level: StabilityLevel,
    predicate: Option<syn::Meta>,
    items: Vec<syn::Item>,
}

impl Parse for StabilityScopeInput {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let level: StabilityLevel = input.parse()?;

        // Check for optional cfg predicate
        let predicate = if input.peek(Token![,]) {
            input.parse::<Token![,]>()?;

            // Parse `cfg(...)` - expect the literal identifier "cfg" followed by parenthesized content
            let cfg_ident: Ident = input.parse()?;
            if cfg_ident != "cfg" {
                return Err(Error::new(cfg_ident.span(), "expected `cfg`"));
            }
            let cfg_content;
            syn::parenthesized!(cfg_content in input);
            Some(cfg_content.parse()?)
        } else {
            None
        };

        let content;
        braced!(content in input);

        let mut items = Vec::new();
        while !content.is_empty() {
            items.push(content.parse()?);
        }

        Ok(Self {
            level,
            predicate,
            items,
        })
    }
}

#[proc_macro]
pub fn stability_scope(input: TokenStream) -> TokenStream {
    let StabilityScopeInput {
        level,
        predicate,
        items,
    } = parse_macro_input!(input as StabilityScopeInput);

    let cfg = inclusion_cfg(level.value);

    let cfg_attr = predicate.map_or_else(
        || quote! { #[cfg(#cfg)] },
        |pred| quote! { #[cfg(all(#pred, #cfg))] },
    );

    let expanded_items: Vec<_> = items
        .into_iter()
        .map(|item| {
            quote! {
                #cfg_attr
                #item
            }
        })
        .collect();

    let expanded = quote! {
        #(#expanded_items)*
    };

    TokenStream::from(expanded)
}

#[proc_macro_attribute]
pub fn boxed(_: TokenStream, item: TokenStream) -> TokenStream {
    let mut input = parse_macro_input!(item as ItemFn);
    if input.sig.asyncness.is_none() {
        return Error::new_spanned(&input.sig, "#[boxed] can only be used with async functions")
            .to_compile_error()
            .into();
    }

    let block = input.block;
    input.block = syn::parse_quote!({ ::std::boxed::Box::pin(async move #block).await });

    quote!(#input).into()
}

/// Returns the `#[test]` attribute a test macro adds to a function that carries `attrs`.
///
/// It is empty when the function is already a test. A macro that generates one test per
/// case, such as `rstest`, puts `#[test]` on each of them, and a second one would register
/// the case twice.
fn test_attribute(attrs: &[syn::Attribute]) -> proc_macro2::TokenStream {
    if attrs.iter().any(|attr| attr.path().is_ident("test")) {
        quote!()
    } else {
        quote!(#[test])
    }
}

#[proc_macro_attribute]
pub fn test_async(_: TokenStream, item: TokenStream) -> TokenStream {
    // Parse the input tokens into a syntax tree
    let input = parse_macro_input!(item as ItemFn);

    // Extract function components
    let attrs = input.attrs;
    let vis = input.vis;
    let mut sig = input.sig;
    let block = input.block;

    // Remove 'async' from the function signature (#[test] only
    // accepts sync functions)
    sig.asyncness
        .take()
        .expect("test_async macro can only be used with async functions");

    // Generate output tokens
    let test = test_attribute(&attrs);
    let expanded = quote! {
        #test
        #(#attrs)*
        #vis #sig {
            futures::executor::block_on(async #block);
        }
    };
    TokenStream::from(expanded)
}

/// Detects the path of a dependency crate for generated test code. If it has been renamed or the
/// macro is being used within that crate itself, adjusts the path accordingly.
fn crate_path(package: &str) -> proc_macro2::TokenStream {
    let name = match crate_name(package) {
        Ok(FoundCrate::Itself) => return quote!(crate),
        Ok(FoundCrate::Name(name)) => name,
        Err(_) => package.replace('-', "_"), // fallback
    };
    let ident = Ident::new(&name, Span::call_site());
    quote!(::#ident)
}

/// Ensures one permanent `LevelFilter::OFF` dispatcher is registered before any scoped test
/// dispatcher is created.
///
/// `tracing-core` takes an unlocked single-dispatcher fast path (`Rebuilder::JustOne`) while at
/// most one dispatcher is registered, asking the registering thread's default subscriber for
/// callsite interest. When that sole dispatcher is thread-scoped (`with_default`), another thread
/// touching a callsite first sees `NoSubscriber` and caches `Interest::never()` process-wide (or,
/// in the reverse order, bypasses `enabled()` and receives a dummy span ID).
///
/// Keeping one silent `LevelFilter::OFF` dispatcher permanently registered leaves `MAX_LEVEL` at
/// `OFF` until the first test dispatcher registers as at least the second live dispatcher,
/// permanently disabling the fast path without consuming the global default slot.
///
/// See <https://github.com/tokio-rs/tracing/blob/tracing-core-0.1.36/tracing-core/src/callsite.rs#L544-L574>.
fn init_test_tracing() -> proc_macro2::TokenStream {
    let macros = crate_path("commonware-macros");
    quote! {
        #macros::__init_test_tracing(|| {
            ::tracing::Dispatch::new(::tracing_subscriber::Layer::with_subscriber(
                ::tracing_subscriber::filter::LevelFilter::OFF,
                ::tracing::subscriber::NoSubscriber::new(),
            ))
        });
    }
}

#[proc_macro_attribute]
pub fn test_traced(attr: TokenStream, item: TokenStream) -> TokenStream {
    // Parse the input tokens into a syntax tree
    let input = parse_macro_input!(item as ItemFn);

    // Parse the attribute argument for default log level
    let default_level = if attr.is_empty() {
        "debug".to_string()
    } else {
        let level_str = parse_macro_input!(attr as LitStr);
        let level_ident = level_str.value().to_lowercase();
        match level_ident.as_str() {
            "trace" | "debug" | "info" | "warn" | "error" => level_ident,
            _ => {
                return Error::new_spanned(
                    level_str,
                    "Invalid log level. Expected one of: TRACE, DEBUG, INFO, WARN, ERROR.",
                )
                .to_compile_error()
                .into();
            }
        }
    };

    // Extract function components
    let attrs = input.attrs;
    let vis = input.vis;
    let sig = input.sig;
    let block = input.block;

    // Generate output tokens
    let macros = crate_path("commonware-macros");
    let init = init_test_tracing();
    let test = test_attribute(&attrs);
    let expanded = quote! {
        #test
        #(#attrs)*
        #vis #sig {
            let dispatcher = {
                use ::tracing_subscriber::{
                    EnvFilter, Registry,
                    filter::LevelFilter,
                    layer::SubscriberExt as _,
                };

                #init

                // Use RUST_LOG if set, otherwise fall back to the macro's default level.
                let mut filter = EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| EnvFilter::new(#default_level));

                // With the permanent OFF sentinel registered, callsites cache Interest::sometimes
                // and re-check EnvFilter::enabled, which gates dynamic span lookup on
                // dynamics.max_level >= level:
                // https://github.com/tokio-rs/tracing/blob/tracing-subscriber-0.3.23/tracing-subscriber/src/filter/env/mod.rs#L498-L517
                // Lift dynamics.max_level to filter.max_level_hint() so span directives stay active
                // when their level is stricter than the span's.
                if let Some(level) = filter.max_level_hint().and_then(LevelFilter::into_level) {
                    if #macros::__has_span_directive(&filter) {
                        let directive = match level {
                            ::tracing::Level::ERROR => "[__commonware_never_match]=error",
                            ::tracing::Level::WARN => "[__commonware_never_match]=warn",
                            ::tracing::Level::INFO => "[__commonware_never_match]=info",
                            ::tracing::Level::DEBUG => "[__commonware_never_match]=debug",
                            ::tracing::Level::TRACE => "[__commonware_never_match]=trace",
                        };
                        filter = filter.add_directive(
                            directive.parse().expect("static directive must parse"),
                        );
                    }
                }

                // Build the test subscriber and register its dispatcher.
                let subscriber = Registry::default()
                    .with(
                        ::tracing_subscriber::fmt::layer()
                            .with_test_writer()
                            .with_line_number(true),
                    )
                    .with(filter);
                ::tracing::Dispatch::new(subscriber)
            };

            // Set the subscriber for the scope of the test
            ::tracing::dispatcher::with_default(&dispatcher, || {
                #block
            });
        }
    };
    TokenStream::from(expanded)
}

#[proc_macro_attribute]
pub fn test_group(attr: TokenStream, item: TokenStream) -> TokenStream {
    if attr.is_empty() {
        return Error::new(
            Span::call_site(),
            "test_group requires a string literal filter group name",
        )
        .to_compile_error()
        .into();
    }

    let mut input = parse_macro_input!(item as Item);
    let group_literal = parse_macro_input!(attr as LitStr);

    let group = match nextest::sanitize_group_literal(&group_literal) {
        Ok(group) => group,
        Err(err) => return err.to_compile_error().into(),
    };
    let groups = match configured_test_groups() {
        Ok(groups) => groups,
        Err(_) => {
            // Don't fail the compilation if the file isn't found; just return the original input.
            return TokenStream::from(quote!(#input));
        }
    };

    if let Err(err) = nextest::ensure_group_known(groups, &group, group_literal.span()) {
        return err.to_compile_error().into();
    }

    let alias = match &mut input {
        Item::Fn(item) => {
            item.sig.ident = format_ident!("{}_{}_", item.sig.ident, group);
            None
        }
        // Keep the module's original name as an alias, so code that refers to it is unchanged.
        Item::Mod(item) if item.content.is_some() => {
            let original = item.ident.clone();
            item.ident = format_ident!("{}_{}_", original, group);
            let renamed = &item.ident;
            let vis = &item.vis;
            let cfgs = item.attrs.iter().filter(|attr| attr.path().is_ident("cfg"));
            Some(quote! {
                #(#cfgs)*
                #[allow(unused_imports)]
                #vis use #renamed as #original;
            })
        }
        other => {
            return Error::new_spanned(
                other,
                "test_group applies to test functions and inline test modules",
            )
            .to_compile_error()
            .into();
        }
    };

    TokenStream::from(quote!(#input #alias))
}

#[proc_macro_attribute]
pub fn test_collect_traces(attr: TokenStream, item: TokenStream) -> TokenStream {
    let input = parse_macro_input!(item as ItemFn);

    // Parse the attribute argument for log level
    let log_level = if attr.is_empty() {
        // Default log level is DEBUG
        quote! { ::tracing_subscriber::filter::LevelFilter::DEBUG }
    } else {
        // Parse the attribute as a string literal
        let level_str = parse_macro_input!(attr as LitStr);
        let level_ident = level_str.value().to_uppercase();
        match level_ident.as_str() {
            "TRACE" => quote! { ::tracing_subscriber::filter::LevelFilter::TRACE },
            "DEBUG" => quote! { ::tracing_subscriber::filter::LevelFilter::DEBUG },
            "INFO" => quote! { ::tracing_subscriber::filter::LevelFilter::INFO },
            "WARN" => quote! { ::tracing_subscriber::filter::LevelFilter::WARN },
            "ERROR" => quote! { ::tracing_subscriber::filter::LevelFilter::ERROR },
            _ => {
                // Return a compile error for invalid log levels
                return Error::new_spanned(
                    level_str,
                    "Invalid log level. Expected one of: TRACE, DEBUG, INFO, WARN, ERROR.",
                )
                .to_compile_error()
                .into();
            }
        }
    };

    let attrs = input.attrs;
    let vis = input.vis;
    let sig = input.sig;
    let block = input.block;

    // Create the signature of the inner function that takes the TraceStorage.
    let inner_ident = format_ident!("__{}_inner_traced", sig.ident);
    let mut inner_sig = sig.clone();
    inner_sig.ident = inner_ident.clone();

    // Create the signature of the outer test function.
    let mut outer_sig = sig;
    outer_sig.inputs.clear();

    // Resolve `commonware-runtime` via `Cargo.toml` to handle renamed dependencies
    // and in-crate usage.
    let rt_path = crate_path("commonware-runtime");
    let init = init_test_tracing();

    let expanded = quote! {
        // Inner test function runs the actual test logic, accepting the TraceStorage
        // created by the harness.
        #(#attrs)*
        #vis #inner_sig #block

        #[test]
        #vis #outer_sig {
            let trace_store = #rt_path::telemetry::traces::collector::TraceStorage::default();
            let dispatcher = {
                use ::tracing_subscriber::{Layer as _, Registry, fmt, layer::SubscriberExt as _};
                use #rt_path::telemetry::traces::collector::CollectingLayer;

                #init

                let collecting_layer = CollectingLayer::new(trace_store.clone());
                let fmt_layer = fmt::layer()
                    .with_test_writer()
                    .with_line_number(true)
                    .with_span_events(fmt::format::FmtSpan::CLOSE)
                    .with_filter(#log_level);

                let subscriber = Registry::default().with(collecting_layer).with(fmt_layer);
                ::tracing::Dispatch::new(subscriber)
            };
            ::tracing::dispatcher::with_default(&dispatcher, || {
                #inner_ident(trace_store);
            });
        }
    };

    TokenStream::from(expanded)
}

struct SelectInput {
    branches: Vec<Branch>,
}

struct Branch {
    pattern: Pat,
    future: Expr,
    body: Expr,
}

/// Branch for [select_loop!] with optional `else` clause for `Some` patterns.
struct SelectLoopBranch {
    pattern: Pat,
    future: Expr,
    else_body: Option<Expr>,
    body: Expr,
}

impl Parse for SelectInput {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let mut branches = Vec::new();

        while !input.is_empty() {
            let pattern = Pat::parse_single(input)?;
            input.parse::<Token![=]>()?;
            let future: Expr = input.parse()?;
            input.parse::<Token![=>]>()?;
            let body: Expr = input.parse()?;

            branches.push(Branch {
                pattern,
                future,
                body,
            });

            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            } else {
                break;
            }
        }

        Ok(Self { branches })
    }
}

#[proc_macro]
pub fn select(input: TokenStream) -> TokenStream {
    // Parse the input tokens
    let SelectInput { branches } = parse_macro_input!(input as SelectInput);

    // Generate code from provided statements
    let mut select_branches = Vec::new();
    for Branch {
        pattern,
        future,
        body,
    } in branches.into_iter()
    {
        // Generate branch for `select!` macro
        let branch_code = quote! {
            #pattern = #future => #body,
        };
        select_branches.push(branch_code);
    }

    // Generate the final output code
    quote! {
        {
            ::commonware_macros::__reexport::tokio::select! {
                biased;
                #(#select_branches)*
            }
        }
    }
    .into()
}

/// Input for [select_loop!].
///
/// Parses: `context, [on_start => expr,] on_stopped => expr, branches... [, on_end => expr]`
struct SelectLoopInput {
    context: Expr,
    start_expr: Option<Expr>,
    shutdown_expr: Expr,
    branches: Vec<SelectLoopBranch>,
    end_expr: Option<Expr>,
}

impl Parse for SelectLoopInput {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        // Parse context expression
        let context: Expr = input.parse()?;
        input.parse::<Token![,]>()?;

        // Check for optional `on_start =>`
        let start_expr = if input.peek(Ident) {
            let ident: Ident = input.fork().parse()?;
            if ident == "on_start" {
                input.parse::<Ident>()?; // consume the ident
                input.parse::<Token![=>]>()?;
                let expr: Expr = input.parse()?;
                input.parse::<Token![,]>()?;
                Some(expr)
            } else {
                None
            }
        } else {
            None
        };

        // Parse `on_stopped =>`
        let on_stopped_ident: Ident = input.parse()?;
        if on_stopped_ident != "on_stopped" {
            return Err(Error::new(
                on_stopped_ident.span(),
                "expected `on_stopped` keyword",
            ));
        }
        input.parse::<Token![=>]>()?;

        // Parse shutdown expression
        let shutdown_expr: Expr = input.parse()?;

        // Parse comma after shutdown expression
        input.parse::<Token![,]>()?;

        // Parse branches directly (no surrounding braces)
        // Stop when we see `on_end` or reach end of input
        let mut branches = Vec::new();
        while !input.is_empty() {
            // Check if next token is `on_end`
            if input.peek(Ident) {
                let ident: Ident = input.fork().parse()?;
                if ident == "on_end" {
                    break;
                }
            }

            let pattern = Pat::parse_single(input)?;
            input.parse::<Token![=]>()?;
            let future: Expr = input.parse()?;

            // Parse optional else clause: `else expr`
            let else_body = if input.peek(Token![else]) {
                input.parse::<Token![else]>()?;
                Some(input.parse::<Expr>()?)
            } else {
                None
            };

            input.parse::<Token![=>]>()?;
            let body: Expr = input.parse()?;

            branches.push(SelectLoopBranch {
                pattern,
                future,
                else_body,
                body,
            });

            if input.peek(Token![,]) {
                input.parse::<Token![,]>()?;
            } else {
                break;
            }
        }

        // Check for optional `on_end =>`
        let end_expr = if !input.is_empty() && input.peek(Ident) {
            let ident: Ident = input.parse()?;
            if ident == "on_end" {
                input.parse::<Token![=>]>()?;
                let expr: Expr = input.parse()?;
                if input.peek(Token![,]) {
                    input.parse::<Token![,]>()?;
                }
                Some(expr)
            } else {
                return Err(Error::new(ident.span(), "expected `on_end` keyword"));
            }
        } else {
            None
        };

        Ok(Self {
            context,
            start_expr,
            shutdown_expr,
            branches,
            end_expr,
        })
    }
}

#[proc_macro]
pub fn select_loop(input: TokenStream) -> TokenStream {
    let SelectLoopInput {
        context,
        start_expr,
        shutdown_expr,
        branches,
        end_expr,
    } = parse_macro_input!(input as SelectLoopInput);

    fn is_irrefutable(pat: &Pat) -> bool {
        match pat {
            Pat::Wild(_) | Pat::Rest(_) => true,
            Pat::Ident(i) => i.subpat.as_ref().is_none_or(|(_, p)| is_irrefutable(p)),
            Pat::Type(t) => is_irrefutable(&t.pat),
            Pat::Tuple(t) => t.elems.iter().all(is_irrefutable),
            Pat::Reference(r) => is_irrefutable(&r.pat),
            Pat::Paren(p) => is_irrefutable(&p.pat),
            _ => false,
        }
    }

    for b in &branches {
        if b.else_body.is_none() && !is_irrefutable(&b.pattern) {
            return Error::new_spanned(
                &b.pattern,
                "refutable patterns require an else clause: \
                 `Some(msg) = future else break => { ... }`",
            )
            .to_compile_error()
            .into();
        }
    }

    // Convert branches to tokens for the inner select!
    let branch_tokens: Vec<_> = branches
        .iter()
        .map(|b| {
            let pattern = &b.pattern;
            let future = &b.future;
            let body = &b.body;

            // If else clause is present, use let-else to unwrap
            b.else_body.as_ref().map_or_else(
                // No else: normal pattern binding (already validated as irrefutable)
                || quote! { #pattern = #future => #body, },
                // With else: use let-else for refutable patterns
                |else_expr| {
                    quote! {
                        __select_result = #future => {
                            let #pattern = __select_result else { #else_expr };
                            #body
                        },
                    }
                },
            )
        })
        .collect();

    // Helper to convert an expression to tokens, inlining block contents
    // to preserve variable scope
    fn expr_to_tokens(expr: &Expr) -> proc_macro2::TokenStream {
        match expr {
            Expr::Block(block) => {
                let stmts = &block.block.stmts;
                quote! { #(#stmts)* }
            }
            other => quote! { #other; },
        }
    }

    // Generate on_start and on_end tokens if present
    let on_start_tokens = start_expr.as_ref().map(expr_to_tokens);
    let on_end_tokens = end_expr.as_ref().map(expr_to_tokens);
    let shutdown_tokens = expr_to_tokens(&shutdown_expr);

    quote! {
        {
            let mut shutdown = #context.stopped();
            loop {
                #on_start_tokens

                commonware_macros::select! {
                    _ = &mut shutdown => {
                        #shutdown_tokens

                        // Break the loop after handling shutdown. Some implementations
                        // may divert control flow themselves, so this may be unused.
                        #[allow(unreachable_code)]
                        break;
                    },
                    #(#branch_tokens)*
                }

                #on_end_tokens
            }
        }
    }
    .into()
}

/// Parsed arguments of `#[contract(...)]`.
struct ContractArgs {
    spec: Option<String>,
    law: Option<String>,
    requires: Vec<Expr>,
    ensures: Vec<(Option<Ident>, Expr)>,
}

impl Parse for ContractArgs {
    fn parse(input: ParseStream<'_>) -> Result<Self> {
        let mut spec = None;
        let mut law = None;
        let mut requires = Vec::new();
        let mut ensures = Vec::new();

        while !input.is_empty() {
            let key: Ident = input.parse()?;
            let _eq: Token![=] = input.parse()?;
            match key.to_string().as_str() {
                "spec" => {
                    let lit: LitStr = input.parse()?;
                    let val = lit.value();
                    if !matches!(val.as_str(), "full" | "projected" | "none") {
                        return Err(Error::new(
                            lit.span(),
                            "spec must be one of \"full\", \"projected\", or \"none\"",
                        ));
                    }
                    spec = Some(val);
                }
                "law" => {
                    let lit: LitStr = input.parse()?;
                    law = Some(lit.value());
                }
                "requires" => {
                    let expr: Expr = input.parse()?;
                    requires.push(expr);
                }
                "ensures" => {
                    let expr: Expr = input.parse()?;
                    if let Expr::Closure(cl) = expr {
                        if cl.inputs.len() != 1 {
                            return Err(Error::new_spanned(
                                cl.inputs,
                                "ensures closure must take exactly one argument (the return value)",
                            ));
                        }
                        let pat = cl.inputs.first().unwrap();
                        let ident = match pat {
                            Pat::Ident(pi) => pi.ident.clone(),
                            Pat::Type(pt) => match pt.pat.as_ref() {
                                Pat::Ident(pi) => pi.ident.clone(),
                                _ => {
                                    return Err(Error::new_spanned(
                                        pt,
                                        "ensures parameter must be a simple identifier",
                                    ));
                                }
                            },
                            _ => {
                                return Err(Error::new_spanned(
                                    pat,
                                    "ensures parameter must be a simple identifier",
                                ));
                            }
                        };
                        ensures.push((Some(ident), *cl.body));
                    } else {
                        ensures.push((None, expr));
                    }
                }
                other => {
                    return Err(Error::new(
                        key.span(),
                        format!("unknown #[contract] key `{other}`; expected spec, law, requires, or ensures"),
                    ));
                }
            }
            if !input.is_empty() {
                let _comma: Token![,] = input.parse()?;
            }
        }

        if ensures.is_empty() {
            return Err(Error::new(
                Span::call_site(),
                "#[contract] requires at least one `ensures = ...` clause",
            ));
        }

        Ok(Self {
            spec,
            law,
            requires,
            ensures,
        })
    }
}

/// Unified decorator for lawful method contracts and `audit --spec` functional specifications.
#[proc_macro_attribute]
pub fn contract(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = parse_macro_input!(attr as ContractArgs);
    let func = parse_macro_input!(item as ItemFn);

    let attrs = &func.attrs;
    let vis = &func.vis;
    let fn_name = &func.sig.ident;
    let generics = &func.sig.generics;
    let inputs = &func.sig.inputs;
    let where_clause = &func.sig.generics.where_clause;
    let block = &func.block;
    let ret_ty = match &func.sig.output {
        syn::ReturnType::Type(_, ty) => ty.as_ref().clone(),
        syn::ReturnType::Default => syn::parse_quote!(()),
    };

    let contract_name = if fn_name.to_string().starts_with("contract_") {
        fn_name.clone()
    } else {
        format_ident!("contract_{}", fn_name)
    };

    let req_guards: Vec<_> = args
        .requires
        .iter()
        .map(|r| quote! { if !(#r) { return true; } })
        .collect();

    if let Some(spec_mode) = args.spec {
        let mut param_idents = Vec::new();
        for input in inputs {
            match input {
                syn::FnArg::Typed(pt) => match pt.pat.as_ref() {
                    Pat::Ident(pi) => param_idents.push(pi.ident.clone()),
                    _ => {
                        return Error::new_spanned(
                            pt,
                            "#[contract(spec = ...)] parameters must be simple identifiers",
                        )
                        .to_compile_error()
                        .into();
                    }
                },
                syn::FnArg::Receiver(r) => {
                    return Error::new_spanned(
                        r,
                        "#[contract(spec = ...)] cannot be used on methods with a receiver",
                    )
                    .to_compile_error()
                    .into();
                }
            }
        }

        let domain_name = format_ident!("{}_domain", fn_name);
        let run_name = format_ident!("{}_run", fn_name);
        let allows_name = format_ident!("{}_allows", fn_name);
        let ret_ident = args
            .ensures
            .iter()
            .find_map(|(id, _)| id.clone())
            .unwrap_or_else(|| format_ident!("__lawful_out"));

        let domain_body = if args.requires.is_empty() {
            quote! { true }
        } else {
            let reqs = &args.requires;
            quote! { #((#reqs))&&* }
        };

        let allows_body = {
            let checks: Vec<_> = args
                .ensures
                .iter()
                .map(|(id, body)| {
                    if let Some(id) = id
                        && id != &ret_ident
                    {
                        quote! { { let #id = #ret_ident; (#body) } }
                    } else {
                        quote! { (#body) }
                    }
                })
                .collect();
            quote! { #(#checks)&&* }
        };

        let doc_tag = match &args.law {
            Some(law) => format!("lawful:spec {spec_mode} law={law}"),
            None => format!("lawful:spec {spec_mode}"),
        };

        return quote! {
            #[allow(unused_variables)]
            #vis fn #domain_name #generics(#inputs) -> bool #where_clause {
                #domain_body
            }

            #vis fn #run_name #generics(#inputs) -> #ret_ty #where_clause #block

            #[allow(unused_variables)]
            #vis fn #allows_name #generics(#inputs, #ret_ident: &#ret_ty) -> bool #where_clause {
                #allows_body
            }

            #(#attrs)*
            #[doc = #doc_tag]
            #vis fn #contract_name #generics(#inputs) -> bool #where_clause {
                if !#domain_name(#(#param_idents),*) {
                    return true;
                }
                let #ret_ident = #run_name(#(#param_idents),*);
                #allows_name(#(#param_idents),*, &#ret_ident)
            }
        }
        .into();
    }

    let body_tokens = if args.ensures.len() == 1 {
        let (id, post) = &args.ensures[0];
        if let Some(id) = id {
            quote! {
                #(#req_guards)*
                let #id: #ret_ty = #block;
                #post
            }
        } else {
            quote! {
                #(#req_guards)*
                let _: #ret_ty = #block;
                #post
            }
        }
    } else {
        let out_ident = args
            .ensures
            .iter()
            .find_map(|(id, _)| id.clone())
            .unwrap_or_else(|| format_ident!("__lawful_out"));
        let post_checks: Vec<_> = args
            .ensures
            .iter()
            .map(|(id, post)| {
                if let Some(id) = id
                    && id != &out_ident
                {
                    quote! { { let #id = &#out_ident; if !(#post) { return false; } } }
                } else {
                    quote! { if !(#post) { return false; } }
                }
            })
            .collect();
        quote! {
            #(#req_guards)*
            let #out_ident: #ret_ty = #block;
            #(#post_checks)*
            true
        }
    };

    quote! {
        #(#attrs)*
        #vis fn #contract_name #generics(#inputs) -> bool #where_clause {
            #body_tokens
        }
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::{Meta, punctuated::Punctuated};

    const LEVELS: [&str; 6] = ["WIP", "ALPHA", "BETA", "GAMMA", "DELTA", "EPSILON"];

    /// Evaluates a cfg predicate against the set of stability cfgs that are enabled.
    fn eval(meta: &Meta, enabled: &[&str]) -> bool {
        match meta {
            Meta::Path(path) => {
                let ident = path.get_ident().expect("cfg name").to_string();
                enabled
                    .iter()
                    .any(|level| ident == format!("commonware_stability_{level}"))
            }
            Meta::List(list) => {
                let args = list
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .expect("cfg arguments");
                match list
                    .path
                    .get_ident()
                    .expect("cfg operator")
                    .to_string()
                    .as_str()
                {
                    "all" => args.iter().all(|arg| eval(arg, enabled)),
                    "any" => args.iter().any(|arg| eval(arg, enabled)),
                    "not" => {
                        assert_eq!(args.len(), 1);
                        !eval(&args[0], enabled)
                    }
                    other => panic!("unexpected cfg operator: {other}"),
                }
            }
            Meta::NameValue(_) => panic!("unexpected name-value cfg"),
        }
    }

    /// Returns whether an item marked `level` compiles with the `enabled` stability cfgs.
    fn compiled(level: &str, enabled: &[&str]) -> bool {
        let level: StabilityLevel = syn::parse_str(level).expect("valid level");
        let cfg: Meta = syn::parse2(inclusion_cfg(level.value)).expect("valid cfg");
        eval(&cfg, enabled)
    }

    #[test]
    fn test_inclusion_cfg() {
        for (rank, level) in LEVELS.iter().enumerate() {
            // Consumers set no stability cfg: every level but WIP compiles.
            assert_eq!(compiled(level, &[]), rank > 0, "{level} with no cfg");

            // The monorepo sets only WIP: every level compiles.
            assert!(compiled(level, &["WIP"]), "{level} with WIP");

            // An explicit level excludes lower levels, with or without WIP.
            for (selected_rank, selected) in LEVELS.iter().enumerate().skip(1) {
                let expected = rank >= selected_rank;
                assert_eq!(
                    compiled(level, &[selected]),
                    expected,
                    "{level} with {selected}"
                );
                assert_eq!(
                    compiled(level, &["WIP", selected]),
                    expected,
                    "{level} with WIP and {selected}"
                );
            }

            // RESERVED excludes every marked item.
            assert!(!compiled(level, &["RESERVED"]), "{level} with RESERVED");
            assert!(
                !compiled(level, &["WIP", "RESERVED"]),
                "{level} with WIP and RESERVED"
            );
        }
    }

    #[test]
    fn test_rejects_unnamed_levels() {
        for input in ["0", "1", "5", "alpha", "RESERVED", "UNKNOWN", ""] {
            assert!(
                syn::parse_str::<StabilityLevel>(input).is_err(),
                "accepted {input:?}"
            );
        }
    }
}
