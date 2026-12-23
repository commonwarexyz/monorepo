use commonware_macros::{stability, stability_scope};

/// Whether any explicit stability level (other than `WIP`) is selected.
const EXPLICIT_LEVEL: bool = cfg!(any(
    commonware_stability_ALPHA,
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
));

// All items at EPSILON so they're always available
#[stability(EPSILON)]
const fn level_4_fn() -> u8 {
    4
}

#[stability(EPSILON)]
struct Level4Struct {
    value: u32,
}

#[stability(EPSILON)]
impl Level4Struct {
    const fn new() -> Self {
        Self { value: 42 }
    }
}

#[stability(EPSILON)]
mod level_4_module {
    pub const fn inner() -> u32 {
        100
    }
}

#[test]
fn test_level_4_items_compile() {
    assert_eq!(level_4_fn(), 4);
    let s = Level4Struct::new();
    assert_eq!(s.value, 42);
    assert_eq!(level_4_module::inner(), 100);
}

// Test that lower-level items are excluded at higher stability levels
// These items and their tests are gated together using stability(BETA)
#[stability(BETA)]
mod level_2_tests {
    use commonware_macros::stability;

    #[stability(BETA)]
    const fn level_2_fn() -> u8 {
        2
    }

    #[stability(BETA)]
    struct Level2Struct {
        value: u32,
    }

    #[stability(BETA)]
    impl Level2Struct {
        const fn new() -> Self {
            Self { value: 22 }
        }
    }

    #[test]
    fn test_level_2_items_compile() {
        assert_eq!(level_2_fn(), 2);
        let s = Level2Struct::new();
        assert_eq!(s.value, 22);
    }
}

// Test stability_scope! macro at EPSILON (always available)
stability_scope!(EPSILON {
    const fn scope_level_4_fn() -> u8 {
        44
    }

    struct ScopeLevel4Struct {
        value: u32,
    }

    impl ScopeLevel4Struct {
        const fn new() -> Self {
            Self { value: 444 }
        }
    }
});

#[test]
fn test_stability_scope_level_4() {
    assert_eq!(scope_level_4_fn(), 44);
    let s = ScopeLevel4Struct::new();
    assert_eq!(s.value, 444);
}

// Test stability_scope! at BETA (excluded at GAMMA and above)
#[stability(BETA)]
mod stability_scope_level_2_tests {
    use commonware_macros::stability_scope;

    stability_scope!(BETA {
        pub const fn scope_level_2_fn() -> u8 {
            22
        }

        pub struct ScopeLevel2Struct {
            pub value: u32,
        }

        impl ScopeLevel2Struct {
            pub const fn new() -> Self {
                Self { value: 222 }
            }
        }
    });

    #[test]
    fn test_stability_scope_level_2() {
        assert_eq!(scope_level_2_fn(), 22);
        let s = ScopeLevel2Struct::new();
        assert_eq!(s.value, 222);
    }
}

// Test stability_scope! with cfg predicate
stability_scope!(EPSILON, cfg(test) {
    const fn cfg_scope_fn() -> u8 {
        55
    }

    struct CfgScopeStruct {
        value: u32,
    }

    impl CfgScopeStruct {
        const fn new() -> Self {
            Self { value: 555 }
        }
    }
});

#[test]
fn test_stability_scope_with_cfg() {
    assert_eq!(cfg_scope_fn(), 55);
    let s = CfgScopeStruct::new();
    assert_eq!(s.value, 555);
}

// Test stability_scope! with cfg at BETA level
#[stability(BETA)]
mod stability_scope_with_cfg_level_2_tests {
    use commonware_macros::stability_scope;

    stability_scope!(BETA, cfg(test) {
        pub const fn cfg_scope_level_2_fn() -> u8 {
            33
        }
    });

    #[test]
    fn test_stability_scope_with_cfg_level_2() {
        assert_eq!(cfg_scope_level_2_fn(), 33);
    }
}

// `WIP` items are additive: they are compiled only when the `WIP` cfg is set and no other level
// is selected.
#[stability(WIP)]
const WIP_ITEM_COMPILED: bool = true;

#[cfg(not(all(
    commonware_stability_WIP,
    not(any(
        commonware_stability_ALPHA,
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
)))]
const WIP_ITEM_COMPILED: bool = false;

stability_scope!(WIP {
    const WIP_SCOPE_COMPILED: bool = true;
});

#[cfg(not(all(
    commonware_stability_WIP,
    not(any(
        commonware_stability_ALPHA,
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
)))]
const WIP_SCOPE_COMPILED: bool = false;

// `ALPHA` items are subtractive: they are compiled unless a higher level (or `RESERVED`) is
// selected, including when no level is selected at all.
#[stability(ALPHA)]
const ALPHA_ITEM_COMPILED: bool = true;

#[cfg(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
))]
const ALPHA_ITEM_COMPILED: bool = false;

#[test]
fn test_wip_follows_wip_cfg() {
    let expected = cfg!(commonware_stability_WIP) && !EXPLICIT_LEVEL;
    assert_eq!(WIP_ITEM_COMPILED, expected);
    assert_eq!(WIP_SCOPE_COMPILED, expected);
}

#[test]
fn test_alpha_is_default() {
    let expected = !cfg!(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ));
    assert_eq!(ALPHA_ITEM_COMPILED, expected);
}

// Custom prefixes emit `<prefix>_stability_*` cfgs independently of `commonware_stability_*`.
#[allow(unexpected_cfgs)]
mod custom_prefix_tests {
    use commonware_macros::{stability, stability_mod, stability_scope};

    const CUSTOM_EXPLICIT_LEVEL: bool = cfg!(any(
        custom_stability_ALPHA,
        custom_stability_BETA,
        custom_stability_GAMMA,
        custom_stability_DELTA,
        custom_stability_EPSILON,
        custom_stability_RESERVED
    ));

    #[stability(custom::WIP)]
    const CUSTOM_WIP_COMPILED: bool = true;

    #[cfg(not(all(
        custom_stability_WIP,
        not(any(
            custom_stability_ALPHA,
            custom_stability_BETA,
            custom_stability_GAMMA,
            custom_stability_DELTA,
            custom_stability_EPSILON,
            custom_stability_RESERVED
        ))
    )))]
    const CUSTOM_WIP_COMPILED: bool = false;

    stability_scope!(custom::WIP {
        const CUSTOM_WIP_SCOPE_COMPILED: bool = true;
    });

    #[cfg(not(all(
        custom_stability_WIP,
        not(any(
            custom_stability_ALPHA,
            custom_stability_BETA,
            custom_stability_GAMMA,
            custom_stability_DELTA,
            custom_stability_EPSILON,
            custom_stability_RESERVED
        ))
    )))]
    const CUSTOM_WIP_SCOPE_COMPILED: bool = false;

    stability_mod!(custom::WIP, mod wip_mod);

    #[cfg(not(all(
        custom_stability_WIP,
        not(any(
            custom_stability_ALPHA,
            custom_stability_BETA,
            custom_stability_GAMMA,
            custom_stability_DELTA,
            custom_stability_EPSILON,
            custom_stability_RESERVED
        ))
    )))]
    mod wip_mod {
        pub const COMPILED: bool = false;
    }

    #[test]
    fn test_custom_prefix_is_isolated_from_commonware_cfgs() {
        let expected_wip = cfg!(custom_stability_WIP) && !CUSTOM_EXPLICIT_LEVEL;
        assert_eq!(CUSTOM_WIP_COMPILED, expected_wip);
        assert_eq!(CUSTOM_WIP_SCOPE_COMPILED, expected_wip);
        assert_eq!(wip_mod::COMPILED, expected_wip);
    }
}
