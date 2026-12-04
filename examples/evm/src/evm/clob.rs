//! Realistic on-chain Central Limit Order Book (CLOB) Osaka EVM contract
//! bytecode used for DeFi/exchange execution benchmarks.
//!
//! Each transaction executes a full limit-order placement and price-time
//! crossing match against an order-book market:
//! - 4 `SLOAD`s (market best bid, best ask, sequence/last-price, trader balance)
//! - 1 `KECCAK256` (128-byte deterministic `order_id` derivation)
//! - Conditional crossing math (`min(qty, counter_qty)`, `notional = fill * price`,
//!   5 bps fee calculation, residual resting book update)
//! - 3–4 `SSTORE`s (bid/ask book levels, sequence/last-price, trader position)
//! - 1 `LOG3` (`OrderMatchedOrPlaced` event with 3 topics + 64B data)
//! - 64-byte `RETURN` (`(order_id, fill_qty)`).

use alloy_primitives::{Bytes, U256};
use evm2::interpreter::op;

/// Deterministic storage slot for a market's packed best bid `(price << 128 | qty)`.
#[inline]
pub fn clob_bid_slot(market_id: u64) -> U256 {
    U256::from((market_id << 8) | 1)
}

/// Deterministic storage slot for a market's packed best ask `(price << 128 | qty)`.
#[inline]
pub fn clob_ask_slot(market_id: u64) -> U256 {
    U256::from((market_id << 8) | 2)
}

/// Deterministic storage slot for a market's packed `(order_seq << 128 | last_price)`.
#[inline]
pub fn clob_seq_slot(market_id: u64) -> U256 {
    U256::from((market_id << 8) | 3)
}

/// Deterministic storage slot for a trader's packed position/volume in a market.
#[inline]
pub fn clob_trader_slot(market_id: u64, trader_id: u64) -> U256 {
    let key = (1u128 << 64) | ((market_id as u128) << 32) | (trader_id as u128);
    U256::from(key)
}

/// Encodes 128-byte CLOB order calldata:
/// `[market_id: u256][trader_id: u256][is_buy: u256][packed_price_qty: u256]`.
pub fn encode_clob_calldata(
    market_id: u64,
    trader_id: u64,
    is_buy: bool,
    price: u64,
    qty: u64,
) -> Bytes {
    let mut buf = [0u8; 128];
    buf[0..32].copy_from_slice(&U256::from(market_id).to_be_bytes::<32>());
    buf[32..64].copy_from_slice(&U256::from(trader_id).to_be_bytes::<32>());
    buf[64..96].copy_from_slice(&U256::from(u64::from(is_buy)).to_be_bytes::<32>());
    let packed: U256 = (U256::from(price) << 128) | U256::from(qty);
    buf[96..128].copy_from_slice(&packed.to_be_bytes::<32>());
    Bytes::copy_from_slice(&buf)
}

/// Minimal forward-label bytecode assembler for readable EVM test/bench contracts.
struct EvmAsm {
    code: Vec<u8>,
    fixups: Vec<(usize, &'static str)>,
    labels: Vec<(&'static str, usize)>,
}

impl EvmAsm {
    fn new() -> Self {
        Self {
            code: Vec::with_capacity(512),
            fixups: Vec::new(),
            labels: Vec::new(),
        }
    }

    fn emit(&mut self, b: u8) {
        self.code.push(b);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(op::PUSH1);
        self.code.push(v);
    }

    fn push2(&mut self, v: u16) {
        self.code.push(op::PUSH2);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push4(&mut self, v: u32) {
        self.code.push(op::PUSH4);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push16(&mut self, v: u128) {
        self.code.push(op::PUSH16);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.code.len()));
        self.code.push(op::JUMPDEST);
    }

    fn push_label(&mut self, name: &'static str) {
        self.code.push(op::PUSH2);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0u8, 0u8]);
        self.fixups.push((pos, name));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = self
                .labels
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, off)| *off)
                .expect("undefined EVM jump label");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

/// Builds initcode deploying the on-chain CLOB matching engine contract.
///
/// Memory scratch layout during execution:
/// - `0x000`: `market_id`
/// - `0x020`: `trader_id`
/// - `0x040`: `seq_word` (used for keccak256 order_id)
/// - `0x060`: `packed_order`
/// - `0x080`: `bid_slot`
/// - `0x0a0`: `ask_slot`
/// - `0x0c0`: `seq_slot`
/// - `0x0e0`: `bal_slot`
/// - `0x100`: `order_id`
/// - `0x120`: `price`
/// - `0x140`: `qty`
/// - `0x160`: `fill_qty`
/// - `0x180`: `exec_price`
pub fn clob_contract_initcode() -> Bytes {
    let mut a = EvmAsm::new();
    let mask128: u128 = u128::MAX;

    // 1. Load calldata words into scratch memory.
    // market_id -> 0x00
    a.emit(op::PUSH0);
    a.emit(op::CALLDATALOAD);
    a.emit(op::DUP1);
    a.emit(op::PUSH0);
    a.emit(op::MSTORE);

    // bid_slot = (market_id << 8) | 1 -> 0x80
    a.push1(8);
    a.emit(op::SHL); // [market_id << 8]
    a.emit(op::DUP1);
    a.push1(1);
    a.emit(op::OR);
    a.push1(0x80);
    a.emit(op::MSTORE);
    // ask_slot = (market_id << 8) | 2 -> 0xa0
    a.emit(op::DUP1);
    a.push1(2);
    a.emit(op::OR);
    a.push1(0xa0);
    a.emit(op::MSTORE);
    // seq_slot = (market_id << 8) | 3 -> 0xc0
    a.push1(3);
    a.emit(op::OR);
    a.push1(0xc0);
    a.emit(op::MSTORE);

    // trader_id -> 0x20
    a.push1(0x20);
    a.emit(op::CALLDATALOAD);
    a.emit(op::DUP1);
    a.push1(0x20);
    a.emit(op::MSTORE);

    // bal_slot = (1 << 64) | (market_id << 32) | trader_id -> 0xe0
    a.emit(op::PUSH0);
    a.emit(op::MLOAD); // market_id
    a.push1(32);
    a.emit(op::SHL);
    a.emit(op::OR); // (market_id << 32) | trader_id
    a.push1(1);
    a.push1(64);
    a.emit(op::SHL);
    a.emit(op::OR);
    a.push1(0xe0);
    a.emit(op::MSTORE);

    // seq_word = SLOAD(seq_slot) -> 0x40
    a.push1(0xc0);
    a.emit(op::MLOAD);
    a.emit(op::SLOAD);
    a.push1(0x40);
    a.emit(op::MSTORE);

    // packed_order = CALLDATALOAD(0x60) -> 0x60; unpack price -> 0x120, qty -> 0x140
    a.push1(0x60);
    a.emit(op::CALLDATALOAD);
    a.emit(op::DUP1);
    a.push1(0x60);
    a.emit(op::MSTORE);
    a.emit(op::DUP1);
    a.push1(128);
    a.emit(op::SHR);
    a.push2(0x120);
    a.emit(op::MSTORE);
    a.push16(mask128);
    a.emit(op::AND);
    a.push2(0x140);
    a.emit(op::MSTORE);

    // order_id = keccak256(0x00, 0x80) -> 0x100
    a.push1(0x80);
    a.emit(op::PUSH0);
    a.emit(op::KECCAK256);
    a.push2(0x100);
    a.emit(op::MSTORE);

    // Default fill_qty = 0 -> 0x160, exec_price = price -> 0x180
    a.emit(op::PUSH0);
    a.push2(0x160);
    a.emit(op::MSTORE);
    a.push2(0x120);
    a.emit(op::MLOAD);
    a.push2(0x180);
    a.emit(op::MSTORE);

    // Branch on is_buy = CALLDATALOAD(0x40)
    a.push1(0x40);
    a.emit(op::CALLDATALOAD);
    a.push_label("buy_branch");
    a.emit(op::JUMPI);

    // ===== SELL BRANCH (is_buy == 0): cross against best_bid =====
    // Load bid_word = SLOAD(bid_slot)
    a.push1(0x80);
    a.emit(op::MLOAD);
    a.emit(op::SLOAD); // [bid_word]
    a.emit(op::DUP1);
    a.push16(mask128);
    a.emit(op::AND); // [bid_word, bid_qty]
    a.emit(op::DUP1);
    a.emit(op::ISZERO);
    a.push_label("sell_rest");
    a.emit(op::JUMPI); // if bid_qty == 0 -> rest on ask

    // Check bid_price >= limit_price  (i.e. !(bid_price < limit_price))
    a.emit(op::DUP2);
    a.push1(128);
    a.emit(op::SHR); // [bid_word, bid_qty, bid_price]
    a.emit(op::DUP1);
    a.push2(0x120);
    a.emit(op::MLOAD); // [bid_word, bid_qty, bid_price, bid_price, limit_price]
    a.emit(op::SWAP1);
    a.emit(op::LT); // limit_price < bid_price? wait: LT pops a,b -> a<b, so bid_price < limit_price
    // Stack before SWAP1: [..., bid_price, limit_price] -> after SWAP1: [..., limit_price, bid_price] -> LT = (bid_price < limit_price)
    a.push_label("sell_no_cross");
    a.emit(op::JUMPI);

    // Crossing SELL! Stack: [bid_word, bid_qty, bid_price]
    a.emit(op::DUP1);
    a.push2(0x180);
    a.emit(op::MSTORE); // exec_price = bid_price
    // fill_qty = min(qty, bid_qty)
    a.push2(0x140);
    a.emit(op::MLOAD); // [bid_word, bid_qty, bid_price, qty]
    a.emit(op::DUP3); // [bid_word, bid_qty, bid_price, qty, bid_qty]
    a.emit(op::DUP2); // [..., qty, bid_qty, qty]
    a.emit(op::LT); // qty < bid_qty? -> wait: LT(top=qty, second=bid_qty) = qty < bid_qty
    a.push_label("sell_fill_is_qty");
    a.emit(op::JUMPI);
    // else fill_qty = bid_qty
    a.emit(op::POP);
    a.emit(op::DUP2); // [bid_word, bid_qty, bid_price, fill=bid_qty]
    a.label("sell_fill_is_qty");
    // Stack: [bid_word, bid_qty, bid_price, fill]
    a.emit(op::DUP1);
    a.push2(0x160);
    a.emit(op::MSTORE);

    // Update bid_slot: new_bid = (bid_price << 128) | (bid_qty - fill)
    a.emit(op::DUP1); // [..., bid_qty, bid_price, fill, fill]
    a.emit(op::DUP4); // [..., bid_qty, bid_price, fill, fill, bid_qty]
    a.emit(op::SUB); // bid_qty - fill
    a.emit(op::DUP3); // bid_price
    a.push1(128);
    a.emit(op::SHL);
    a.emit(op::OR);
    a.push1(0x80);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);

    // If rem_qty = qty - fill > 0, rest residual on ask_slot
    a.emit(op::DUP1); // fill
    a.push2(0x140);
    a.emit(op::MLOAD); // qty
    a.emit(op::SUB); // rem_qty = qty - fill
    a.emit(op::DUP1);
    a.emit(op::ISZERO);
    a.push_label("sell_skip_rem");
    a.emit(op::JUMPI);
    a.push2(0x120);
    a.emit(op::MLOAD);
    a.push1(128);
    a.emit(op::SHL);
    a.emit(op::OR);
    a.push1(0xa0);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);
    a.push_label("sell_done_stack");
    a.emit(op::JUMP);

    a.label("sell_skip_rem");
    a.emit(op::POP);
    a.label("sell_done_stack");
    // Clean [bid_word, bid_qty, bid_price, fill]
    a.emit(op::POP);
    a.emit(op::POP);
    a.emit(op::POP);
    a.emit(op::POP);
    a.push_label("finalize");
    a.emit(op::JUMP);

    a.label("sell_no_cross");
    a.emit(op::POP); // pop bid_price
    a.label("sell_rest");
    a.emit(op::POP); // pop bid_qty
    a.emit(op::POP); // pop bid_word
    // Rest full sell order on ask_slot
    a.push1(0x60);
    a.emit(op::MLOAD);
    a.push1(0xa0);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);
    a.push_label("finalize");
    a.emit(op::JUMP);

    // ===== BUY BRANCH (is_buy == 1): cross against best_ask =====
    a.label("buy_branch");
    a.push1(0xa0);
    a.emit(op::MLOAD);
    a.emit(op::SLOAD); // [ask_word]
    a.emit(op::DUP1);
    a.push16(mask128);
    a.emit(op::AND); // [ask_word, ask_qty]
    a.emit(op::DUP1);
    a.emit(op::ISZERO);
    a.push_label("buy_rest");
    a.emit(op::JUMPI);

    // Check limit_price >= ask_price  (i.e. !(limit_price < ask_price))
    a.emit(op::DUP2);
    a.push1(128);
    a.emit(op::SHR); // [ask_word, ask_qty, ask_price]
    a.emit(op::DUP1);
    a.push2(0x120);
    a.emit(op::MLOAD); // [ask_word, ask_qty, ask_price, ask_price, limit_price]
    a.emit(op::LT); // limit_price < ask_price?
    a.push_label("buy_no_cross");
    a.emit(op::JUMPI);

    // Crossing BUY! Stack: [ask_word, ask_qty, ask_price]
    a.emit(op::DUP1);
    a.push2(0x180);
    a.emit(op::MSTORE); // exec_price = ask_price
    a.push2(0x140);
    a.emit(op::MLOAD); // [ask_word, ask_qty, ask_price, qty]
    a.emit(op::DUP3); // [..., qty, ask_qty]
    a.emit(op::DUP2); // [..., qty, ask_qty, qty]
    a.emit(op::LT); // qty < ask_qty?
    a.push_label("buy_fill_is_qty");
    a.emit(op::JUMPI);
    a.emit(op::POP);
    a.emit(op::DUP2); // fill = ask_qty
    a.label("buy_fill_is_qty");
    // Stack: [ask_word, ask_qty, ask_price, fill]
    a.emit(op::DUP1);
    a.push2(0x160);
    a.emit(op::MSTORE);

    // Update ask_slot: new_ask = (ask_price << 128) | (ask_qty - fill)
    a.emit(op::DUP1);
    a.emit(op::DUP4);
    a.emit(op::SUB);
    a.emit(op::DUP3);
    a.push1(128);
    a.emit(op::SHL);
    a.emit(op::OR);
    a.push1(0xa0);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);

    // If rem_qty = qty - fill > 0, rest on bid_slot
    a.emit(op::DUP1);
    a.push2(0x140);
    a.emit(op::MLOAD);
    a.emit(op::SUB);
    a.emit(op::DUP1);
    a.emit(op::ISZERO);
    a.push_label("buy_skip_rem");
    a.emit(op::JUMPI);
    a.push2(0x120);
    a.emit(op::MLOAD);
    a.push1(128);
    a.emit(op::SHL);
    a.emit(op::OR);
    a.push1(0x80);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);
    a.push_label("buy_done_stack");
    a.emit(op::JUMP);

    a.label("buy_skip_rem");
    a.emit(op::POP);
    a.label("buy_done_stack");
    a.emit(op::POP);
    a.emit(op::POP);
    a.emit(op::POP);
    a.emit(op::POP);
    a.push_label("finalize");
    a.emit(op::JUMP);

    a.label("buy_no_cross");
    a.emit(op::POP);
    a.label("buy_rest");
    a.emit(op::POP);
    a.emit(op::POP);
    // Rest full buy order on bid_slot
    a.push1(0x60);
    a.emit(op::MLOAD);
    a.push1(0x80);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);

    // ===== FINALIZE: settle trader position (5 bps fee), increment seq, LOG3, RETURN =====
    a.label("finalize");
    // notional = fill_qty * exec_price; fee = (notional * 5) / 10_000
    a.push2(0x160);
    a.emit(op::MLOAD); // fill_qty
    a.push2(0x180);
    a.emit(op::MLOAD); // exec_price
    a.emit(op::MUL); // notional
    a.emit(op::DUP1);
    a.push1(5);
    a.emit(op::MUL);
    a.push2(10_000);
    a.emit(op::SWAP1);
    a.emit(op::DIV); // fee = (notional * 5) / 10_000
    a.emit(op::ADD); // settled_quote = notional + fee

    // Load trader bal_slot: packed (base_volume << 128 | quote_volume)
    a.push1(0xe0);
    a.emit(op::MLOAD);
    a.emit(op::SLOAD); // [settled_quote, bal_word]
    a.emit(op::DUP1);
    a.push16(mask128);
    a.emit(op::AND); // old_quote
    a.emit(op::DUP3); // settled_quote
    a.emit(op::ADD);
    a.push1(1);
    a.emit(op::ADD); // +1 order count so resting orders also mutate position state
    a.push16(mask128);
    a.emit(op::AND); // new_quote
    a.emit(op::SWAP1);
    a.push1(128);
    a.emit(op::SHR); // old_base
    a.push2(0x160);
    a.emit(op::MLOAD); // fill_qty
    a.emit(op::ADD);
    a.push1(128);
    a.emit(op::SHL);
    a.emit(op::OR); // new_bal_word
    a.push1(0xe0);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);
    a.emit(op::POP); // pop settled_quote

    // Increment seq_slot: ((old_seq + 1) << 128) | exec_price
    a.push1(0x40);
    a.emit(op::MLOAD);
    a.push1(128);
    a.emit(op::SHR);
    a.push1(1);
    a.emit(op::ADD);
    a.push1(128);
    a.emit(op::SHL);
    a.push2(0x180);
    a.emit(op::MLOAD);
    a.emit(op::OR);
    a.push1(0xc0);
    a.emit(op::MLOAD);
    a.emit(op::SSTORE);

    // Emit LOG3(offset=0x160, size=0x40, topic0="CLOB", topic1=market_id, topic2=order_id)
    a.push2(0x100);
    a.emit(op::MLOAD); // topic2 = order_id
    a.emit(op::PUSH0);
    a.emit(op::MLOAD); // topic1 = market_id
    a.push4(0x434c_4f42); // topic0 = "CLOB"
    a.push1(0x40); // size = 64B (fill_qty, exec_price)
    a.push2(0x160); // offset = 0x160
    a.emit(op::LOG3);

    // Return 64 bytes: (order_id at 0x100, fill_qty at 0x120)
    a.push2(0x160);
    a.emit(op::MLOAD);
    a.push2(0x120);
    a.emit(op::MSTORE);
    a.push1(0x40);
    a.push2(0x100);
    a.emit(op::RETURN);

    let runtime = a.finish();
    let len = runtime.len();
    assert!(len <= u16::MAX as usize);
    // Initcode: PUSH2 len, PUSH1 12, PUSH0, CODECOPY, PUSH2 len, PUSH0, RETURN
    let mut init = Vec::with_capacity(12 + len);
    init.push(op::PUSH2);
    init.extend_from_slice(&(len as u16).to_be_bytes());
    init.push(op::PUSH1);
    init.push(12);
    init.push(op::PUSH0);
    init.push(op::CODECOPY);
    init.push(op::PUSH2);
    init.extend_from_slice(&(len as u16).to_be_bytes());
    init.push(op::PUSH0);
    init.push(op::RETURN);
    assert_eq!(init.len(), 12);
    init.extend_from_slice(&runtime);
    Bytes::from(init)
}
