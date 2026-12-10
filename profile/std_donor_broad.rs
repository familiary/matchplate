// std donor -- the program whose compiled std forms `lib.rust.std` in the
// reference corpus, and whose per-profile builds drive comparative profile
// inference.
//
// It lived in /tmp/stddonor/src/main.rs until 2026-08-12, which meant
// donor_profile_probe.sh depended on a file outside the repository that a reboot
// would have removed. Moved here; the probe copies it.
//
// Two constraints shape it:
//
//   * It must LINK the std code we want, which means actually calling it --
//     the linker drops what nothing references. Hence the `black_box`-ish
//     shuffling of results into a value the compiler cannot discard.
//   * It must compile on old toolchains. The corpus spans 46 rustc versions
//     back to 1.39, so nothing newer than the 2018 edition baseline is used.
//     Note that this was ASSERTED and not true until 2026-08-22: four call sites
//     used inline format args ("{x}"), which need rustc 1.58, so every build
//     below that failed with "there is no argument named x" -- and the probe
//     forced edition 2021 on top, which cargo cannot even parse before 1.56.
//     Both are fixed; the edition is now chosen from the toolchain version.
//
// Breadth matters directly: whatever std this donor does not carry is claimed
// instead by whichever crate binary is merged next, which is the attribution
// noise the broad donor was meant to reduce. Measured std recall with the narrow 15-line
// predecessor was 77-78% on akira and cicada3301.

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt::Write as FmtWrite;
use std::io::Write as IoWrite;

fn sink<T: std::fmt::Debug>(x: T) -> usize {
    // Cheap way to make a value observable without running anything expensive.
    format!("{:?}", x).len()
}

fn collections() -> usize {
    let mut n = 0;
    let mut hm: HashMap<String, Vec<u64>> = HashMap::new();
    let mut bt: BTreeMap<u64, String> = BTreeMap::new();
    let mut hs: HashSet<u64> = HashSet::new();
    let mut bs: BTreeSet<String> = BTreeSet::new();
    let mut dq: VecDeque<u64> = VecDeque::new();
    let mut bh: BinaryHeap<u64> = BinaryHeap::new();
    for i in 0..16u64 {
        hm.entry(format!("k{}", i)).or_default().push(i);
        bt.insert(i, format!("{:x}", i));
        hs.insert(i * 7 % 13);
        bs.insert(format!("s{:03}", i));
        dq.push_back(i);
        dq.push_front(i);
        bh.push(i * 31 % 17);
    }
    hm.retain(|_, v| !v.is_empty());
    n += hm.len() + bt.range(2..9).count() + hs.iter().count() + bs.len();
    n += dq.iter().rev().take(3).count() + bh.into_sorted_vec().len();
    n += bt.keys().zip(bt.values()).filter(|(k, _)| **k % 2 == 0).count();
    n
}

fn iterators() -> usize {
    let v: Vec<i64> = (0..64).map(|x| (x * 37) % 101).collect();
    let mut w = v.clone();
    w.sort();
    w.dedup();
    let evens: Vec<_> = v.iter().copied().filter(|x| x % 2 == 0).collect();
    let sum: i64 = v.iter().sum();
    let prod: i64 = v.iter().take(6).product();
    let mx = v.iter().max().copied().unwrap_or(0);
    let mn = v.iter().min().copied().unwrap_or(0);
    let folded = v.iter().fold(0i64, |a, b| a.wrapping_add(*b));
    let chained: Vec<_> = v.iter().chain(evens.iter()).skip(3).step_by(2).collect();
    let (a, b): (Vec<i64>, Vec<i64>) = v.iter().copied().partition(|x| *x > 50);
    let pos = w.binary_search(&mx);
    let windows = v.windows(3).filter(|s| s[0] < s[2]).count();
    let chunks = v.chunks(5).map(|c| c.len()).sum::<usize>();
    let flat: Vec<_> = vec![vec![1u8, 2], vec![3]].into_iter().flatten().collect();
    let any = v.iter().any(|x| *x == 7);
    let all = v.iter().all(|x| *x >= 0);
    sink((sum, prod, mx, mn, folded, pos, any, all))
        + chained.len() + a.len() + b.len() + windows + chunks + flat.len()
}

fn strings() -> usize {
    let s = "The quick brown fox; jumps over 42 lazy dogs\tand\nsome\r\nlines";
    let mut out = String::new();
    let _ = write!(out, "{:>12}|{:<8.3}|{:+e}|{:#x}|{:08b}", "r", 1.5f64, 1234.5f64, 255, 37);
    let words: Vec<&str> = s.split_whitespace().collect();
    let csv: Vec<&str> = s.split(';').map(|p| p.trim()).collect();
    let up = s.to_uppercase();
    let lo = s.to_lowercase();
    let rep = s.replace("quick", "slow");
    let n: i64 = "-1234".parse().unwrap_or(0);
    let f: f64 = "3.25e-2".parse().unwrap_or(0.0);
    let chars = s.chars().filter(|c| c.is_alphanumeric()).count();
    let bytes = s.bytes().filter(|b| *b > 0x40).count();
    let found = s.find("fox").unwrap_or(0) + s.rfind('o').unwrap_or(0);
    let starts = s.starts_with("The") as usize + s.ends_with("lines") as usize;
    let lines = s.lines().count();
    out.len() + words.len() + csv.len() + up.len() + lo.len() + rep.len()
        + sink((n, f)) + chars + bytes + found + starts + lines
}

fn errors() -> usize {
    fn parse(x: &str) -> Result<u32, Box<dyn std::error::Error>> {
        let v: u32 = x.parse()?;
        Ok(v.checked_mul(3).ok_or("overflow")?)
    }
    let mut n = 0;
    for s in ["12", "x", "4294967295"].iter() {   // .iter() for rustc < 1.53
        match parse(s) {
            Ok(v) => n += v as usize,
            Err(e) => n += e.to_string().len(),
        }
    }
    let o: Option<u32> = Some(5);
    n += o.map(|x| x + 1).filter(|x| *x > 3).unwrap_or_default() as usize;
    let r: Result<u32, String> = Err("e".into());
    n += r.unwrap_or_else(|e| e.len() as u32) as usize;
    n
}

fn io_and_env() -> usize {
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    let _ = writeln!(buf, "{} {}", std::env::args().count(), std::env::vars().count());
    let cur = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
    let p = std::path::Path::new(&cur);
    let joined = p.join("a").join("b.txt");
    let ext = joined.extension().and_then(|e| e.to_str()).unwrap_or("");
    let parent = joined.parent().map(|x| x.to_path_buf()).unwrap_or_default();
    let meta = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let mut sout = std::io::stdout();
    let _ = sout.write_all(&buf);
    let _ = sout.flush();
    buf.len() + cur.len() + ext.len() + parent.as_os_str().len() + meta as usize
}

fn sync_and_time() -> usize {
    use std::sync::{Arc, Mutex, RwLock, atomic::{AtomicU64, Ordering}};
    let m = Arc::new(Mutex::new(vec![1u64, 2, 3]));
    let rw = Arc::new(RwLock::new(String::from("x")));
    let at = Arc::new(AtomicU64::new(0));
    let (tx, rx) = std::sync::mpsc::channel::<u64>();
    let m2 = Arc::clone(&m);
    let at2 = Arc::clone(&at);
    let h = std::thread::spawn(move || {
        if let Ok(mut g) = m2.lock() { g.push(4); }
        at2.fetch_add(1, Ordering::SeqCst);
        let _ = tx.send(7);
    });
    let got = rx.recv().unwrap_or(0);
    let _ = h.join();
    let len = m.lock().map(|g| g.len()).unwrap_or(0);
    let s = rw.read().map(|g| g.len()).unwrap_or(0);
    let t0 = std::time::Instant::now();
    let d = t0.elapsed() + std::time::Duration::from_millis(1);
    let unix = std::time::SystemTime::UNIX_EPOCH.elapsed().map(|x| x.as_secs()).unwrap_or(0);
    len + s + got as usize + at.load(Ordering::SeqCst) as usize
        + d.as_nanos() as usize % 7 + unix as usize % 11
}

fn main() {
    let n = collections() + iterators() + strings() + errors() + io_and_env() + sync_and_time();
    println!("{}", n);
}
