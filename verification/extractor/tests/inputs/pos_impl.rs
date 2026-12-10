// A control for trait impls: the root never names the impls. The extractor finds the From
// impl behind the ? operator and the one behind a function item used as a value.
pub struct Low(pub u64);
pub struct High(pub u64);
pub struct Wide(pub u64);

impl From<Low> for High {
    fn from(e: Low) -> High {
        High(e.0 + 1)
    }
}

impl From<Wide> for u64 {
    fn from(w: Wide) -> u64 {
        w.0
    }
}

fn step(x: u64) -> Result<u64, Low> {
    if x > 3 { Err(Low(x)) } else { Ok(x) }
}

pub fn f(x: u64, w: Option<Wide>) -> Result<u64, High> {
    let y = step(x)?;
    Ok(y + w.map(u64::from).unwrap_or(0))
}
