// The std donor the probe builds: a small program whose compiled std becomes
// `lib.rust.std` in the reference corpus, and whose per-profile builds drive
// comparative profile inference.
//
// This lived in /tmp/stddonor/src/main.rs until 2026-08-12 -- donor_profile_probe.sh
// depended on a file outside the repository that a reboot would have removed.
//
// Deliberately still small. std_donor_broad.rs exercises ~5x more of std and
// carries 732 named std functions against this one's 469, and it was measured to
// be worth +0.1 points of std recall. Breadth
// is not the constraint, so the narrow donor stays the default.

use std::collections::{HashMap, BTreeMap};
use std::io::Write;
// Touch a broad slice of std so the donor carries as much of it as possible.
fn main() {
    let mut m: HashMap<String, Vec<u64>> = HashMap::new();
    let mut b: BTreeMap<u64, String> = BTreeMap::new();
    // Inline format args ("{i}") need rustc 1.58 and this donor must build on
    // every version the corpus uses, down to 1.39. Positional form throughout.
    for i in 0..8u64 { m.entry(format!("k{}", i)).or_default().push(i); b.insert(i, format!("{:x}", i)); }
    let mut s = String::new();
    for (k, v) in &m { s.push_str(&format!("{}:{:?} ", k, v)); }
    let joined: Vec<_> = b.values().cloned().collect();
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{} {} {:?}", s.trim().len(), joined.join(","), std::env::args().len());
    let r: Result<u32, String> = "42".parse::<u32>().map_err(|e| e.to_string());
    let _ = r.map(|x| x.checked_mul(2)).unwrap_or(None);
}
