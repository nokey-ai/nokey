use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;

pub use secrecy::{ExposeSecret, SecretBox, SecretString};
pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Zeros a byte buffer in-place and clears its length.
pub fn clear_bytes(b: &mut Vec<u8>) {
    b.zeroize();
}

/// Zeros every byte of a mutable slice in-place without changing its length.
pub fn clear_slice(b: &mut [u8]) {
    b.zeroize();
}

/// Zeros a string's buffer and clears its length.
pub fn clear_string(s: &mut String) {
    s.zeroize();
}

/// Zeros every value in a `HashMap` in-place, then removes all entries.
///
/// Keys (secret names) are not zeroed.
pub fn clear_map<S: BuildHasher>(m: &mut HashMap<String, String, S>) {
    for v in m.values_mut() {
        v.zeroize();
    }
    m.clear();
}

/// Zeros every value in a `BTreeMap` in-place, then removes all entries.
///
/// Keys (secret names) are not zeroed.
pub fn clear_btree_map(m: &mut BTreeMap<String, String>) {
    for v in m.values_mut() {
        v.zeroize();
    }
    m.clear();
}

/// Zeros every string in a `Vec<String>`, then clears the vector.
pub fn clear_vec_strings(ss: &mut Vec<String>) {
    for s in ss.iter_mut() {
        s.zeroize();
    }
    ss.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_helpers_zeroize_and_clear() {
        let mut buf = b"super-secret-bytes".to_vec();
        clear_bytes(&mut buf);
        assert!(buf.is_empty());

        let mut arr = *b"secret-slice";
        clear_slice(&mut arr);
        assert!(arr.iter().all(|&b| b == 0));

        let mut s = String::from("correct-horse-battery");
        clear_string(&mut s);
        assert!(s.is_empty());

        let mut map = HashMap::new();
        map.insert("A".to_string(), "val-a".to_string());
        map.insert("B".to_string(), "val-b".to_string());
        clear_map(&mut map);
        assert!(map.is_empty());

        let mut bmap = BTreeMap::new();
        bmap.insert("A".to_string(), "val-a".to_string());
        clear_btree_map(&mut bmap);
        assert!(bmap.is_empty());

        let mut vec = vec!["one".to_string(), "two".to_string()];
        clear_vec_strings(&mut vec);
        assert!(vec.is_empty());
    }
}
