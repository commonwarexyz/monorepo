use commonware_formatting::hex;

/// Every small-order point, in its canonical encoding and every non-canonical one that
/// ZIP215 accepts.
///
/// Sourced from the verification keys of the ZIP215 test vectors at
/// <https://gist.githubusercontent.com/hdevalence/93ed42d17ecab8e42138b213812c8cc7/raw/83851a92916d3289b73aaa9ec64b988aae678eb2/gistfile1.txt>.
pub const ZIP215_POINTS: [[u8; 32]; 14] = [
    hex!("0x0100000000000000000000000000000000000000000000000000000000000000"),
    hex!("0xc7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    hex!("0x0000000000000000000000000000000000000000000000000000000000000080"),
    hex!("0x26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    hex!("0xecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex!("0x26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
    hex!("0x0000000000000000000000000000000000000000000000000000000000000000"),
    hex!("0xc7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
    hex!("0x0100000000000000000000000000000000000000000000000000000000000080"),
    hex!("0xecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex!("0xedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex!("0xedffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    hex!("0xeeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hex!("0xeeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
];
