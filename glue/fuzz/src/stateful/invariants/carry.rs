//! An engine's records as text fields, so a fixture carries them from the run
//! that captured its storage to a restart in another process, and the checks
//! judge the two runs as one with a crash of every engine between them.
//!
//! Each field is a list of items separated by `,`, and each item a list of
//! values separated by `:`. A digest is lowercase hex, an absent value is
//! `none`, and a flag is `0` or `1`.

use super::{AppliedEvent, EngineObservations, Event, Linkage, Records, Startup, Verdicts};
use crate::stateful::{Digest, backend::StateFold};
use commonware_codec::DecodeExt as _;
use commonware_consensus::types::{Epoch, Height, Round, View};
use commonware_consensus_fuzz_core::storage_fixture::{from_hex, hex};
use std::collections::{BTreeMap, BTreeSet};

/// The fields an engine's records carry, in the order [`carried`] gives them.
///
/// [`carried`]: EngineObservations::carried
pub(in crate::stateful) const FIELDS: [&str; 14] = [
    "delivered",
    "restarting",
    "blocks",
    "tip",
    "states",
    "verdicts",
    "restarts",
    "live_restarts",
    "floors",
    "max_applied",
    "timeline",
    "applied",
    "folds",
    "prepared_handoffs",
];

/// The fields that the records an earlier release carried hold and no record
/// has, each with the one value [`EngineObservations::from_carried`] accepts:
/// the value of a record that never set it, the flag `0` and the empty list.
const LEGACY_FIELDS: [(&str, &str); 2] = [("metadata_flipped", "0"), ("after_metadata_flip", "")];

/// The largest count a carried field may hold, far above any run's. Summing
/// it over every node, or over the keys of fewer than `2^32` folds, cannot
/// overflow a 64-bit `usize`.
const MAX_COUNT: usize = 1 << 32;

fn digest(digest: &Digest) -> String {
    hex(digest.as_ref())
}

fn flag(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

fn optional<T>(value: Option<T>, show: impl FnOnce(T) -> String) -> String {
    value.map_or_else(|| "none".to_string(), show)
}

fn list<T>(items: impl IntoIterator<Item = T>, show: impl FnMut(T) -> String) -> String {
    items.into_iter().map(show).collect::<Vec<_>>().join(",")
}

fn startup(startup: &Startup) -> String {
    format!(
        "S:{}:{}:{}:{}:{}:{}",
        flag(startup.requested),
        flag(startup.should_sync),
        flag(startup.resumed),
        optional(startup.sync_height, |height| height.get().to_string()),
        optional(startup.floor_round, |round| format!(
            "{}.{}",
            round.epoch().get(),
            round.view().get()
        )),
        optional(startup.marshal_processed, |height| height.get().to_string()),
    )
}

fn event(event: &Event) -> String {
    match event {
        Event::Startup(started) => startup(started),
        Event::Delivered(height, delivered) => format!("D:{}:{}", height.get(), digest(delivered)),
        Event::Applied(applied) => format!(
            "A:{}:{}:{}:{}",
            applied.height.get(),
            applied.max_applied.get(),
            flag(applied.new_max),
            optional(applied.oldest_retained, |location| location.to_string()),
        ),
    }
}

impl EngineObservations {
    /// This engine's records as one text value per name of [`FIELDS`].
    ///
    /// # Panics
    ///
    /// Panics when a read-back of the records found a departure from the
    /// closed form: a fixture carries only the records of a run that passed.
    pub(in crate::stateful) fn carried(&self) -> Vec<(&'static str, String)> {
        let records = self.0.lock();
        // Every field is named, so a new one fails to compile until it is
        // carried or listed as not carried.
        let Records {
            delivered,
            restarting,
            blocks,
            tip,
            states,
            verdicts,
            restarts,
            live_restarts,
            floors,
            max_applied,
            timeline,
            applied,
            folds,
            // Subscribers of the running engine, not records.
            waiters: _,
            prepared_handoffs,
            // Read only by the rollback driver.
            #[cfg(all(test, feature = "stateful-cert-mock-rollback-db"))]
                leaders: _,
        } = &*records;
        assert!(
            folds.iter().all(|fold| fold.mismatch.is_none()),
            "a carried read-back found a mismatch"
        );
        let values = [
            list(delivered, |(height, delivered)| {
                format!("{}:{}", height.get(), digest(delivered))
            }),
            flag(*restarting).to_string(),
            list(blocks, |(height, linkage)| {
                format!(
                    "{}:{}:{}:{}",
                    height.get(),
                    digest(&linkage.digest),
                    digest(&linkage.parent),
                    digest(&linkage.context_parent)
                )
            }),
            optional(tip.as_ref(), |(height, tip)| {
                format!("{}:{}", height.get(), digest(tip))
            }),
            list(states, |(height, roots)| {
                let roots: Vec<String> = roots.iter().map(digest).collect();
                format!("{}:{}", height.get(), roots.join("|"))
            }),
            list(verdicts, |(judged, verdicts)| {
                format!(
                    "{}:{}:{}",
                    digest(judged),
                    flag(verdicts.accepted),
                    flag(verdicts.rejected)
                )
            }),
            restarts.to_string(),
            live_restarts.to_string(),
            list(floors, |(height, floor)| {
                format!("{}:{floor}", height.get())
            }),
            optional(*max_applied, |height| height.get().to_string()),
            list(timeline, event),
            list(applied, |(height, view)| {
                format!("{}:{}", height.get(), view.get())
            }),
            list(folds, |fold| {
                format!(
                    "{}:{}:{}",
                    fold.height,
                    optional(fold.counter, |counter| counter.to_string()),
                    fold.keys
                )
            }),
            prepared_handoffs.to_string(),
        ];
        FIELDS.into_iter().zip(values).collect()
    }

    /// What this engine's latest start recorded of its startup plan.
    pub(in crate::stateful) fn last_startup(&self) -> Option<Startup> {
        self.0
            .lock()
            .timeline
            .iter()
            .rev()
            .find_map(|event| match event {
                Event::Startup(startup) => Some(*startup),
                Event::Delivered(..) | Event::Applied(_) => None,
            })
    }

    /// The observations whose records [`Self::carried`] gave as `fields`, by
    /// name, also with the [`LEGACY_FIELDS`] an earlier release carried.
    /// Fails with the name of a missing, unknown or malformed field, a legacy
    /// field with another value than `0` or the empty list, a
    /// count above [`MAX_COUNT`], or an applied history recording could not
    /// have written: each applied event of the `timeline` must hold the
    /// highest height applied up to it and whether it raised that height,
    /// the `applied` heights must be those events' heights in order, and
    /// `max_applied` the highest of them.
    pub(in crate::stateful) fn from_carried(fields: &BTreeMap<&str, &str>) -> Result<Self, String> {
        if let Some(name) = fields.keys().find(|name| {
            !FIELDS.contains(name) && LEGACY_FIELDS.iter().all(|(legacy, _)| legacy != *name)
        }) {
            return Err(format!("unknown field {name}"));
        }
        for (name, unset) in LEGACY_FIELDS {
            if let Some(&text) = fields.get(name)
                && text != unset
            {
                return Err(format!(
                    "field {name}: {text:?}, not the {unset:?} of a record that never set it"
                ));
            }
        }
        let field = |name: &str| -> Result<&str, String> {
            fields
                .get(name)
                .copied()
                .ok_or_else(|| format!("no field {name}"))
        };
        let parsed = |name: &str| -> Result<Parser<'_>, String> {
            Ok(Parser {
                field: name.to_string(),
                text: field(name)?,
            })
        };
        let mut records = Records::default();
        for item in parsed("delivered")?.items() {
            let [height, delivered] = item.values()?;
            records
                .delivered
                .push((item.height(height)?, item.digest(delivered)?));
        }
        records.restarting = parsed("restarting")?.flag()?;
        for item in parsed("blocks")?.items() {
            let [height, block, parent, context_parent] = item.values()?;
            records.blocks.insert(
                item.height(height)?,
                Linkage {
                    digest: item.digest(block)?,
                    parent: item.digest(parent)?,
                    context_parent: item.digest(context_parent)?,
                },
            );
        }
        let tip = parsed("tip")?;
        if tip.text != "none" {
            let item = tip.item(tip.text);
            let [height, digest] = item.values()?;
            records.tip = Some((item.height(height)?, item.digest(digest)?));
        }
        for item in parsed("states")?.items() {
            let [height, roots] = item.values()?;
            let roots = roots
                .split('|')
                .map(|root| item.digest(root))
                .collect::<Result<BTreeSet<_>, _>>()?;
            records.states.insert(item.height(height)?, roots);
        }
        for item in parsed("verdicts")?.items() {
            let [judged, accepted, rejected] = item.values()?;
            records.verdicts.insert(
                item.digest(judged)?,
                Verdicts {
                    accepted: item.flag(accepted)?,
                    rejected: item.flag(rejected)?,
                },
            );
        }
        records.restarts = parsed("restarts")?.count()?;
        records.live_restarts = parsed("live_restarts")?.count()?;
        for item in parsed("floors")?.items() {
            let [height, floor] = item.values()?;
            records
                .floors
                .insert(item.height(height)?, item.number(floor)?);
        }
        let max_applied = parsed("max_applied")?;
        records.max_applied = max_applied
            .item(max_applied.text)
            .optional(max_applied.text, Item::height)?;
        for item in parsed("timeline")?.items() {
            records.timeline.push(item.event()?);
        }
        for item in parsed("applied")?.items() {
            let [height, view] = item.values()?;
            records
                .applied
                .push((item.height(height)?, View::new(item.number(view)?)));
        }
        for item in parsed("folds")?.items() {
            let [height, counter, keys] = item.values()?;
            records.folds.push(StateFold {
                height: item.number(height)?,
                counter: item.optional(counter, Item::number)?,
                keys: item.count(keys)?,
                mismatch: None,
            });
        }
        records.prepared_handoffs = parsed("prepared_handoffs")?.count()?;
        let mut highest: Option<Height> = None;
        let mut heights = Vec::new();
        for (position, event) in records.timeline.iter().enumerate() {
            let Event::Applied(applied) = event else {
                continue;
            };
            let new_max = highest.is_none_or(|max| applied.height > max);
            if new_max {
                highest = Some(applied.height);
            }
            if Some(applied.max_applied) != highest || applied.new_max != new_max {
                return Err(format!(
                    "field timeline: the applied event at position {position} of height {} \
                     records maximum {} and new_max {}, but the heights up to it give \
                     {highest:?} and {new_max}",
                    applied.height, applied.max_applied, applied.new_max
                ));
            }
            heights.push(applied.height);
        }
        if !records
            .applied
            .iter()
            .map(|(height, _)| *height)
            .eq(heights.iter().copied())
        {
            return Err(format!(
                "field applied: {:?}, but the timeline applies heights {heights:?}",
                records.applied
            ));
        }
        if records.max_applied != highest {
            return Err(format!(
                "field max_applied: {:?}, but the applied history reaches {highest:?}",
                records.max_applied
            ));
        }
        Ok(Self(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records),
        )))
    }
}

/// One field's text, for parsing.
struct Parser<'a> {
    field: String,
    text: &'a str,
}

impl<'a> Parser<'a> {
    fn item(&self, text: &'a str) -> Item<'a> {
        Item {
            field: self.field.clone(),
            text,
        }
    }

    /// The items of a list field: none for the empty text, otherwise every
    /// comma-separated segment, an empty one included, so it fails to parse.
    fn items(&self) -> impl Iterator<Item = Item<'a>> + '_ {
        (!self.text.is_empty())
            .then_some(self.text)
            .into_iter()
            .flat_map(|text| text.split(','))
            .map(|text| self.item(text))
    }

    fn flag(&self) -> Result<bool, String> {
        self.item(self.text).flag(self.text)
    }

    fn count(&self) -> Result<usize, String> {
        self.item(self.text).count(self.text)
    }
}

/// One item of a field, for parsing.
struct Item<'a> {
    field: String,
    text: &'a str,
}

impl<'a> Item<'a> {
    fn malformed(&self, what: &str) -> String {
        format!("field {}: {what} in {:?}", self.field, self.text)
    }

    fn values<const N: usize>(&self) -> Result<[&'a str; N], String> {
        let values: Vec<&str> = self.text.split(':').collect();
        values
            .try_into()
            .map_err(|_| self.malformed(&format!("not {N} values")))
    }

    fn number(&self, text: &str) -> Result<u64, String> {
        text.parse().map_err(|_| self.malformed("a number"))
    }

    fn count(&self, text: &str) -> Result<usize, String> {
        text.parse()
            .ok()
            .filter(|count| *count <= MAX_COUNT)
            .ok_or_else(|| self.malformed(&format!("a count of at most {MAX_COUNT}")))
    }

    fn height(&self, text: &str) -> Result<Height, String> {
        self.number(text).map(Height::new)
    }

    fn flag(&self, text: &str) -> Result<bool, String> {
        match text {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(self.malformed("a flag")),
        }
    }

    fn digest(&self, text: &str) -> Result<Digest, String> {
        from_hex(text)
            .and_then(|bytes| Digest::decode(bytes).ok())
            .ok_or_else(|| self.malformed("a digest"))
    }

    fn optional<T>(
        &self,
        text: &str,
        parse: impl FnOnce(&Self, &str) -> Result<T, String>,
    ) -> Result<Option<T>, String> {
        if text == "none" {
            Ok(None)
        } else {
            parse(self, text).map(Some)
        }
    }

    fn event(&self) -> Result<Event, String> {
        match self.text.split_once(':') {
            Some(("S", _)) => {
                let [
                    _,
                    requested,
                    should_sync,
                    resumed,
                    sync_height,
                    floor_round,
                    processed,
                ] = self.values()?;
                let floor_round = self.optional(floor_round, |item, text| {
                    let (epoch, view) = text
                        .split_once('.')
                        .ok_or_else(|| item.malformed("a round"))?;
                    Ok(Round::new(
                        Epoch::new(item.number(epoch)?),
                        View::new(item.number(view)?),
                    ))
                })?;
                Ok(Event::Startup(Startup {
                    requested: self.flag(requested)?,
                    should_sync: self.flag(should_sync)?,
                    resumed: self.flag(resumed)?,
                    sync_height: self.optional(sync_height, Self::height)?,
                    floor_round,
                    marshal_processed: self.optional(processed, Self::height)?,
                }))
            }
            Some(("D", _)) => {
                let [_, height, delivered] = self.values()?;
                Ok(Event::Delivered(
                    self.height(height)?,
                    self.digest(delivered)?,
                ))
            }
            Some(("A", _)) => {
                let [_, height, max_applied, new_max, oldest_retained] = self.values()?;
                Ok(Event::Applied(AppliedEvent {
                    height: self.height(height)?,
                    max_applied: self.height(max_applied)?,
                    new_max: self.flag(new_max)?,
                    oldest_retained: self.optional(oldest_retained, Self::number)?,
                }))
            }
            _ => Err(self.malformed("an event")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{Hasher as _, Sha256};

    fn digest_of(byte: u8) -> Digest {
        Sha256::hash(&[&[byte]])
    }

    fn records() -> Records {
        Records {
            delivered: vec![
                (Height::new(1), digest_of(1)),
                (Height::new(2), digest_of(2)),
            ],
            restarting: true,
            blocks: BTreeMap::from([(
                Height::new(2),
                Linkage {
                    digest: digest_of(2),
                    parent: digest_of(1),
                    context_parent: digest_of(1),
                },
            )]),
            tip: Some((Height::new(2), digest_of(2))),
            states: BTreeMap::from([(
                Height::new(2),
                BTreeSet::from([digest_of(7), digest_of(8)]),
            )]),
            verdicts: BTreeMap::from([(
                digest_of(2),
                Verdicts {
                    accepted: true,
                    rejected: false,
                },
            )]),
            restarts: 3,
            live_restarts: 1,
            floors: BTreeMap::from([(Height::new(2), 9)]),
            max_applied: Some(Height::new(1)),
            timeline: vec![
                Event::Startup(Startup {
                    requested: false,
                    should_sync: true,
                    resumed: false,
                    sync_height: Some(Height::new(0)),
                    floor_round: Some(Round::new(Epoch::new(4), View::new(5))),
                    marshal_processed: None,
                }),
                Event::Delivered(Height::new(1), digest_of(1)),
                Event::Applied(AppliedEvent {
                    height: Height::new(1),
                    max_applied: Height::new(1),
                    new_max: true,
                    oldest_retained: Some(3),
                }),
            ],
            applied: vec![(Height::new(1), View::new(6))],
            folds: vec![StateFold {
                height: 1,
                counter: Some(1),
                keys: 5,
                mismatch: None,
            }],
            prepared_handoffs: 2,
            ..Records::default()
        }
    }

    fn carry(observations: &EngineObservations) -> EngineObservations {
        let carried = observations.carried();
        let fields: BTreeMap<&str, &str> = carried
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        EngineObservations::from_carried(&fields).unwrap()
    }

    #[test]
    fn carried_records_round_trip_every_field() {
        let observations = EngineObservations(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records()),
        ));
        let names: Vec<&str> = observations
            .carried()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, FIELDS);
        let restored = carry(&observations);
        assert_eq!(restored.carried(), observations.carried());
        assert_eq!(restored.timeline(), records().timeline);
        assert_eq!(restored.states(), records().states);

        let empty = carry(&EngineObservations::new());
        assert_eq!(empty.carried(), EngineObservations::new().carried());
    }

    #[test]
    fn a_missing_or_malformed_field_names_itself() {
        let observations = EngineObservations(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records()),
        ));
        let carried = observations.carried();
        let mut fields: BTreeMap<&str, &str> = carried
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        fields.remove("tip");
        let missing = EngineObservations::from_carried(&fields).err().unwrap();
        assert!(missing.contains("tip"), "{missing}");
        fields.insert("tip", "2");
        let malformed = EngineObservations::from_carried(&fields).err().unwrap();
        assert!(malformed.contains("field tip"), "{malformed}");
        fields.insert("tip", "none");
        fields.insert("timeline", "X:1");
        let event = EngineObservations::from_carried(&fields).err().unwrap();
        assert!(event.contains("field timeline"), "{event}");
    }

    /// A `max_applied` other than the highest height the applied history
    /// and the timeline record, and an empty item in a list, are malformed.
    #[test]
    fn a_max_applied_off_its_history_or_an_empty_item_is_refused() {
        let observations = EngineObservations(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records()),
        ));
        let carried = observations.carried();
        let fields: BTreeMap<&str, &str> = carried
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        assert!(EngineObservations::from_carried(&fields).is_ok());
        for max_applied in ["none", "0", "2"] {
            let mut changed = fields.clone();
            changed.insert("max_applied", max_applied);
            let error = EngineObservations::from_carried(&changed).err().unwrap();
            assert!(
                error.contains("field max_applied"),
                "{max_applied}: {error}"
            );
        }
        let applied = format!("{},", fields["applied"]);
        let mut changed = fields.clone();
        changed.insert("applied", &applied);
        let error = EngineObservations::from_carried(&changed).err().unwrap();
        assert!(error.contains("field applied"), "{error}");
    }

    /// Applied histories whose maxima agree but which recording could not
    /// have written: an event above the maximum it records, one with a wrong
    /// `new_max`, and an `applied` list off the events' heights.
    #[test]
    fn an_applied_history_recording_could_not_write_is_refused() {
        let observations = EngineObservations(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records()),
        ));
        let carried = observations.carried();
        let fields: BTreeMap<&str, &str> = carried
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let recorded = ",A:1:1:1:3";
        assert!(fields["timeline"].ends_with(recorded));
        for (event, applied, field) in [
            (",A:2:1:1:3", "1:6", "field timeline"),
            (",A:1:1:0:3", "1:6", "field timeline"),
            (recorded, "1:6,1:7", "field applied"),
        ] {
            let timeline = fields["timeline"].replace(recorded, event);
            let mut changed = fields.clone();
            changed.insert("timeline", &timeline);
            changed.insert("applied", applied);
            let error = EngineObservations::from_carried(&changed).err().unwrap();
            assert!(error.contains(field), "{event} {applied}: {error}");
        }
    }

    /// The records an earlier release carried hold the two [`LEGACY_FIELDS`]
    /// unset: they parse as without them, and the records carry neither
    /// again. Either one set, or not a flag or a list, is refused.
    #[test]
    fn a_legacy_field_parses_only_unset() {
        let observations = EngineObservations(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records()),
        ));
        let carried = observations.carried();
        for (name, _) in &carried {
            assert!(
                LEGACY_FIELDS.iter().all(|(legacy, _)| legacy != name),
                "{name}"
            );
        }
        let mut fields: BTreeMap<&str, &str> = carried
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        fields.insert("metadata_flipped", "0");
        fields.insert("after_metadata_flip", "");
        let restored = EngineObservations::from_carried(&fields).unwrap();
        assert_eq!(restored.carried(), carried);
        for (name, value) in [
            ("metadata_flipped", "1"),
            ("metadata_flipped", ""),
            ("after_metadata_flip", "0"),
            ("after_metadata_flip", "0,4"),
        ] {
            let mut changed = fields.clone();
            changed.insert(name, value);
            let error = EngineObservations::from_carried(&changed).err().unwrap();
            assert!(
                error.contains(&format!("field {name}")),
                "{name}={value}: {error}"
            );
        }
    }

    /// A field no record has, and a count above [`MAX_COUNT`], are refused.
    #[test]
    fn an_unknown_field_or_an_oversized_count_is_refused() {
        let observations = EngineObservations(std::sync::Arc::new(
            commonware_utils::sync::Mutex::new(records()),
        ));
        let carried = observations.carried();
        let fields: BTreeMap<&str, &str> = carried
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let mut changed = fields.clone();
        changed.insert("unknown", "0");
        let error = EngineObservations::from_carried(&changed).err().unwrap();
        assert!(error.contains("unknown field unknown"), "{error}");
        let above = (MAX_COUNT + 1).to_string();
        let folds = format!("1:1:{above}");
        for (field, value) in [
            ("restarts", above.as_str()),
            ("live_restarts", above.as_str()),
            ("prepared_handoffs", above.as_str()),
            ("folds", folds.as_str()),
        ] {
            let mut changed = fields.clone();
            changed.insert(field, value);
            let error = EngineObservations::from_carried(&changed).err().unwrap();
            assert!(
                error.contains(&format!("field {field}")),
                "{field}: {error}"
            );
        }
        let mut at_bound = fields.clone();
        let bound = MAX_COUNT.to_string();
        at_bound.insert("restarts", &bound);
        assert!(EngineObservations::from_carried(&at_bound).is_ok());
    }
}
