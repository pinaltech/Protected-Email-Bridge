//! `Coll`: a persistent (structurally shared) ordered map used for the
//! large collections of the replica. Cloning is O(1), so a transaction's
//! copy-on-write costs only what it changes, and two versions can be
//! diffed without visiting shared subtrees, so persistence writes only
//! the changed records.

use imbl::OrdMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// An ordered map from object IDs to values with cheap clones and diffs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
#[serde(bound(serialize = "V: Serialize", deserialize = "V: DeserializeOwned"))]
pub struct Coll<V: Clone>(OrdMap<String, V>);

impl<V: Clone> Default for Coll<V> {
    fn default() -> Self {
        Self(OrdMap::new())
    }
}

/// One change between two versions of a collection.
#[derive(Debug, PartialEq)]
pub enum Change<'a, V> {
    /// Added or updated.
    Put(&'a str, &'a V),
    Removed(&'a str),
}

impl<V: Clone> Coll<V> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, k: &str) -> Option<&V> {
        self.0.get(k)
    }
    pub fn get_mut(&mut self, k: &str) -> Option<&mut V> {
        self.0.get_mut(k)
    }
    pub fn insert(&mut self, k: String, v: V) -> Option<V> {
        self.0.insert(k, v)
    }
    pub fn remove(&mut self, k: &str) -> Option<V> {
        self.0.remove(k)
    }
    pub fn contains_key(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn clear(&mut self) {
        self.0 = OrdMap::new();
    }
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.0.values()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.0.iter()
    }
    /// Keep only the entries for which `f` holds.
    pub fn retain(&mut self, mut f: impl FnMut(&String, &mut V) -> bool) {
        let keys: Vec<String> = self.0.keys().cloned().collect();
        for k in keys {
            let keep = match self.0.get_mut(&k) {
                Some(v) => f(&k, v),
                None => true,
            };
            if !keep {
                self.0.remove(&k);
            }
        }
    }
    /// Apply `f` to every value (copying only the values it touches is not
    /// possible to detect, so prefer [`Coll::update_where`]).
    pub fn for_each_mut(&mut self, mut f: impl FnMut(&mut V)) {
        let keys: Vec<String> = self.0.keys().cloned().collect();
        for k in keys {
            if let Some(v) = self.0.get_mut(&k) {
                f(v);
            }
        }
    }
    /// Apply `f` to the values matching `pred`; others stay shared.
    pub fn update_where(&mut self, pred: impl Fn(&V) -> bool, mut f: impl FnMut(&mut V)) {
        let keys: Vec<String> = self
            .0
            .iter()
            .filter(|(_, v)| pred(v))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            if let Some(v) = self.0.get_mut(&k) {
                f(v);
            }
        }
    }
    /// The value of `k`, inserting `f()` first if absent.
    pub fn get_or_insert_with(&mut self, k: &str, f: impl FnOnce() -> V) -> &mut V {
        if !self.0.contains_key(k) {
            self.0.insert(k.to_string(), f());
        }
        self.0.get_mut(k).expect("present")
    }
}

impl<V: Clone + PartialEq> Coll<V> {
    /// The changes from `old` to `self`. Shared subtrees are skipped.
    pub fn changes_since<'a>(&'a self, old: &'a Coll<V>) -> Vec<Change<'a, V>> {
        old.0
            .diff(&self.0)
            .map(|d| match d {
                imbl::ordmap::DiffItem::Add(k, v) => Change::Put(k.as_str(), v),
                imbl::ordmap::DiffItem::Update { new: (k, v), .. } => Change::Put(k.as_str(), v),
                imbl::ordmap::DiffItem::Remove(k, _) => Change::Removed(k.as_str()),
            })
            .collect()
    }
}

impl<V: Clone> FromIterator<(String, V)> for Coll<V> {
    fn from_iter<I: IntoIterator<Item = (String, V)>>(it: I) -> Self {
        Self(it.into_iter().collect())
    }
}

impl<V: Clone> Extend<(String, V)> for Coll<V> {
    fn extend<I: IntoIterator<Item = (String, V)>>(&mut self, it: I) {
        for (k, v) in it {
            self.0.insert(k, v);
        }
    }
}

impl<V: Clone> std::ops::Index<&str> for Coll<V> {
    type Output = V;
    fn index(&self, k: &str) -> &V {
        self.0.get(k).expect("no such key")
    }
}

impl<V: Clone> std::ops::Index<&String> for Coll<V> {
    type Output = V;
    fn index(&self, k: &String) -> &V {
        self.0.get(k.as_str()).expect("no such key")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_and_retain() {
        let mut a: Coll<u32> = (0..1000).map(|i| (format!("{i:04}"), i)).collect();
        let b = a.clone();
        a.insert("0005".into(), 55);
        a.remove("0007");
        a.insert("x".into(), 1);
        let ch = a.changes_since(&b);
        assert_eq!(
            ch,
            vec![
                Change::Put("0005", &55),
                Change::Removed("0007"),
                Change::Put("x", &1)
            ]
        );
        a.retain(|_, v| *v % 2 == 0);
        assert!(a.values().all(|v| v % 2 == 0));
        let s = serde_json::to_string(&a.clone()).unwrap();
        let back: Coll<u32> = serde_json::from_str(&s).unwrap();
        assert_eq!(back, a);
    }
}
