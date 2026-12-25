//! The records of one group in memory. Changed only by the store, after the
//! database has accepted the change.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::ops::Bound;

use crate::balance::{Balances, balances};
use crate::digest::{DigestEntry, digest};
use crate::ids::{Hash, MemberKey, RecordId};
use crate::record::{Content, Record};
use crate::validate::MAX_ORDER;

/// Author and id. Together with the group this identifies a record.
pub type RecordKey = (MemberKey, RecordId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub key: MemberKey,
    pub name: String,
    pub joined_at: i64,
}

impl Member {
    pub(crate) fn of(record: &Record) -> Option<Self> {
        match record.content() {
            Content::Member(body) => Some(Self {
                key: record.author(),
                name: body.name.clone(),
                joined_at: record.created_at(),
            }),
            _ => None,
        }
    }
}

/// The current revision of every record of one group.
#[derive(Debug, Default)]
pub struct GroupState {
    records: BTreeMap<RecordKey, Record>,
    /// Unreadable rows with the revision from their column, a mere hint.
    damaged: BTreeMap<RecordKey, i64>,
    /// Unreadable rows whose key is broken too, so nothing can replace them.
    damaged_keys: usize,
}

impl GroupState {
    /// All records including deleted and unknown ones, sorted by key.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.records.values()
    }

    /// The records after `key`, in the same order.
    pub fn records_after(&self, key: Option<RecordKey>) -> impl Iterator<Item = &Record> {
        let start = key.map_or(Bound::Unbounded, Bound::Excluded);
        self.records
            .range((start, Bound::Unbounded))
            .map(|(_, r)| r)
    }

    pub fn get(&self, key: RecordKey) -> Option<&Record> {
        self.records.get(&key)
    }

    /// Number of stored records that cannot be read. They count neither in
    /// balances nor in the digest.
    pub fn damaged(&self) -> usize {
        self.damaged.len() + self.damaged_keys
    }

    /// Checksum to compare with other devices (section 6.2).
    pub fn digest(&self) -> Hash {
        digest(self.records().map(DigestEntry::from))
    }

    pub fn balances(&self) -> Balances {
        balances(self.records())
    }

    /// Sorted by key.
    pub fn members(&self) -> impl Iterator<Item = Member> {
        self.records().filter_map(Member::of)
    }

    /// Expenses and settlements, newest first (section 5.7).
    pub fn timeline(&self) -> Vec<&Record> {
        let mut entries: Vec<_> = self
            .records()
            .filter_map(|r| match r.content() {
                Content::Expense(body) => Some((body.date, r)),
                Content::Settlement(body) => Some((body.date, r)),
                _ => None,
            })
            .collect();
        entries.sort_by_key(|(date, r)| Reverse((*date, r.created_at(), r.author(), r.id())));
        entries.into_iter().map(|(_, r)| r).collect()
    }

    /// Comments on one record in reading order (section 5.7).
    pub fn comments(&self, target: RecordKey) -> Vec<&Record> {
        self.threads().remove(&target).unwrap_or_default()
    }

    /// All comments by the record they belong to, each in reading order.
    pub fn threads(&self) -> BTreeMap<RecordKey, Vec<&Record>> {
        let mut threads: BTreeMap<RecordKey, Vec<(u32, &Record)>> = BTreeMap::new();
        for record in self.records() {
            if let Content::Comment(c) = record.content() {
                let target = (c.target_author, c.target_id);
                threads.entry(target).or_default().push((c.order, record));
            }
        }
        let sorted = threads.into_iter().map(|(target, mut entries)| {
            entries.sort_by_key(|(order, r)| (*order, r.created_at(), r.author(), r.id()));
            (target, entries.into_iter().map(|(_, r)| r).collect())
        });
        sorted.collect()
    }

    fn comments_with_order(&self, target: RecordKey) -> impl Iterator<Item = (u32, &Record)> {
        self.records().filter_map(move |r| match r.content() {
            Content::Comment(c) if (c.target_author, c.target_id) == target => Some((c.order, r)),
            _ => None,
        })
    }

    /// Lamport counter of the thread, so an answer follows its question.
    pub(crate) fn next_comment_order(&self, target: RecordKey) -> u32 {
        let last = self.comments_with_order(target).map(|(order, _)| order);
        last.max().map_or(1, |order| (order + 1).min(MAX_ORDER))
    }

    /// Number of rows in the database.
    pub(crate) fn rows(&self) -> usize {
        self.records.len() + self.damaged()
    }

    pub(crate) fn damaged_rev(&self, key: RecordKey) -> Option<i64> {
        self.damaged.get(&key).copied()
    }

    pub(crate) fn insert(&mut self, record: Record) {
        let key = (record.author(), record.id());
        self.damaged.remove(&key);
        self.records.insert(key, record);
    }

    pub(crate) fn insert_damaged(&mut self, key: Option<RecordKey>, rev: i64) {
        match key {
            Some(key) => {
                self.damaged.insert(key, rev);
            }
            None => self.damaged_keys += 1,
        }
    }
}
