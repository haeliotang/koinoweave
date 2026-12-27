// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Seeded, structure-aware mutation of foreign input. Shared by the `hostile*` tests of all
//! crates with `#[path]`.
//!
//! A run is deterministic. Two environment variables change it:
//! - `KW_HOSTILE_FACTOR=N` runs N times as many iterations (default 1, some 30 seconds for all
//!   `hostile*` tests of the workspace together).
//! - `KW_HOSTILE_SEED=N` starts from another seed (default 1).
//!
//! A failure names its iteration and shows the input. The same seed gives the same inputs, but for
//! the keys and signatures in them, which are new in every run.
//!
//! [`check`] runs one parser on one input and enforces what holds for all of them: no panic, a
//! stable `KW-` code, bounded time, and memory bounded by the size of the input.

#![allow(dead_code)]

use serde_json::{Number, Value, json};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

// -- randomness -------------------------------------------------------------------------------

/// SplitMix64. Only for choosing mutations.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Below `bound`; 0 if `bound` is 0.
    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound.max(1) as u64) as usize
    }

    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn environment(name: &str) -> u64 {
    match std::env::var(name) {
        Ok(text) => text.parse().unwrap_or_else(|_| panic!("{name}={text}")),
        Err(_) => 1,
    }
}

/// Call `f` with the generator of each iteration, and say which one failed.
pub fn campaign(name: &str, iterations: u64, mut f: impl FnMut(&mut Rng)) {
    let iterations = iterations * environment("KW_HOSTILE_FACTOR");
    let first = environment("KW_HOSTILE_SEED") << 32;
    let start = Instant::now();
    for seed in first..first + iterations {
        let run = catch_unwind(AssertUnwindSafe(|| f(&mut Rng::new(seed))));
        if let Err(panic) = run {
            eprintln!("{name}: iteration {} failed", seed - first);
            std::panic::resume_unwind(panic);
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    println!("hostile {name}: {iterations} iterations in {seconds:.1} s");
}

// -- limits -----------------------------------------------------------------------------------

struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(change: isize) {
    // Not available while a thread ends; those allocations do not matter.
    let _ = LIVE.try_with(|live| {
        live.set(live.get() + change);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
    });
}

// SAFETY: every call goes to the system allocator unchanged; counting does not allocate.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        // SAFETY: the caller's contract is that of `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        // SAFETY: as above.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // Both blocks may exist at the same time.
        count(size as isize);
        // SAFETY: as above.
        let moved = unsafe { System.realloc(pointer, layout, size) };
        count(-(layout.size() as isize));
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The greatest amount of memory that `f` held on this thread, beyond what was held before.
pub fn peak_memory<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = LIVE.get();
    PEAK.set(before);
    let value = f();
    (value, (PEAK.get() - before).max(0) as usize)
}

pub struct Limits {
    pub time: Duration,
    /// Bytes of memory for each byte of input, and beyond that.
    pub per_byte: usize,
    pub fixed: usize,
}

/// For parsers without key derivation. Wide enough for a busy machine and a debug build; what
/// they catch is growth out of proportion.
pub const LIMITS: Limits = Limits {
    time: Duration::from_secs(10),
    per_byte: 200,
    fixed: 4 << 20,
};

/// Run one parser on one input. `code` gives the error code.
pub fn check<T, E>(
    input: &[u8],
    limits: &Limits,
    code: impl Fn(&E) -> &'static str,
    parse: impl FnOnce(&[u8]) -> Result<T, E>,
) -> Result<T, &'static str> {
    let start = Instant::now();
    let (result, memory) = peak_memory(|| catch_unwind(AssertUnwindSafe(|| parse(input))));
    let taken = start.elapsed();
    let Ok(result) = result else {
        panic!("a parser panicked on {}", shown(input));
    };
    let allowed = limits.fixed + limits.per_byte * input.len();
    assert!(taken < limits.time, "{taken:?} for {}", shown(input));
    assert!(memory < allowed, "{memory} bytes for {}", shown(input));
    result.map_err(|error| {
        let code = code(&error);
        assert!(is_code(code), "`{code}` for {}", shown(input));
        code
    })
}

pub fn is_code(text: &str) -> bool {
    text.strip_prefix("KW-")
        .or_else(|| text.strip_prefix("KWW-"))
        .is_some_and(|digits| digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The input for a message, with its middle left out.
pub fn shown(input: &[u8]) -> String {
    let text = |part: &[u8]| part.escape_ascii().to_string();
    match input.len() {
        0..=6000 => text(input),
        length => format!(
            "{} … ({length} bytes) … {}",
            text(&input[..4000]),
            text(&input[length - 1500..])
        ),
    }
}

// -- JSON structure ---------------------------------------------------------------------------

/// Paths of all values in a document, the document itself first.
fn paths(value: &Value, at: &mut Vec<String>, out: &mut Vec<String>) {
    out.push(at.iter().map(|part| format!("/{part}")).collect());
    let mut below = |name: String, value: &Value| {
        at.push(name);
        paths(value, at, out);
        at.pop();
    };
    match value {
        Value::Object(members) => {
            for (name, value) in members {
                below(name.replace('~', "~0").replace('/', "~1"), value);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                below(index.to_string(), value);
            }
        }
        _ => {}
    }
}

fn random_path(value: &Value, rng: &mut Rng) -> String {
    let mut all = Vec::new();
    paths(value, &mut Vec::new(), &mut all);
    rng.pick(&all).clone()
}

const NUMBERS: [i64; 14] = [
    0,
    1,
    -1,
    2,
    32,
    65_535,
    65_536,
    65_537,
    i32::MAX as i64,
    u32::MAX as i64,
    u32::MAX as i64 + 1,
    1_000_000_001,
    i64::MAX,
    i64::MIN,
];

const TEXTS: [&str; 22] = [
    "",
    " ",
    "\0",
    "\n",
    "0.2.0",
    "0.2.0\n",
    "0.1.0",
    "id-MLDSA87-ECDSA-P384-SHA512",
    "id-MLDSA65-Ed25519-SHA512",
    "SLH-DSA-SHA2-192s",
    "ED25519",
    "POST_QUANTUM",
    "CLASSICAL_ONLY",
    "2026-02-29T00:00:00Z",
    "9999-12-31T23:59:59Z",
    "2026-06-30T23:59:60Z",
    "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "00000000-0000-4000-8000-000000000000",
    "../../etc/passwd",
    "\u{202e}\u{feff}\u{10ffff}",
    "AAAA",
    "AAB=",
];

/// A value that some schema may not expect.
fn odd_value(rng: &mut Rng) -> Value {
    match rng.below(9) {
        0 => Value::Null,
        1 => Value::Bool(rng.one_in(2)),
        2 | 3 => json!(rng.pick(&NUMBERS)),
        4 => json!(u64::MAX - rng.below(2) as u64),
        5 | 6 => json!(rng.pick(&TEXTS)),
        7 => {
            let length = [100, 5_000, 40_000][rng.below(3)];
            json!(["a", "A", "\u{e9}", "\""][rng.below(4)].repeat(length))
        }
        _ => {
            let mut value = json!(null);
            for _ in 0..rng.below(40) {
                value = if rng.one_in(2) {
                    json!([value])
                } else {
                    json!({"a": value})
                };
            }
            value
        }
    }
}

/// Change a few characters, in ways that matter for hex, base64, times and identifiers.
fn edit_text(text: &str, rng: &mut Rng) -> String {
    let mut chars: Vec<char> = text.chars().collect();
    let at = rng.below(chars.len());
    match rng.below(9) {
        0 if !chars.is_empty() => {
            let c = chars[at];
            chars[at] = if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
        }
        1 if !chars.is_empty() => {
            chars[at] = *rng.pick(&['0', '1', 'f', 'g', 'A', '=', '+', '-', '_', '\n', 'é', '\0']);
        }
        2 if !chars.is_empty() => {
            chars.remove(at);
        }
        3 => chars.insert(at, *rng.pick(&['0', 'a', '=', ' ', '\n', '\u{0660}'])),
        4 => chars.push(*rng.pick(&['\n', '=', ' ', 'Z', '0'])),
        5 => chars.truncate(at),
        6 if chars.len() > 1 => {
            let other = rng.below(chars.len());
            chars.swap(at, other);
        }
        // The last characters of base64 may carry bits that are no part of the value.
        7 if chars.len() > 4 => {
            let at = chars.len() - 1 - rng.below(4);
            chars[at] = *rng.pick(&['A', 'B', 'Q', 'g', 'w', '/', '=']);
        }
        _ => return format!("{text}{text}"),
    }
    chars.into_iter().collect()
}

/// Change one thing in the document. `others` are documents to take parts from.
pub fn mutate_value(document: &mut Value, others: &[Value], rng: &mut Rng) {
    let path = random_path(document, rng);
    let donor = |rng: &mut Rng| {
        let other = rng.pick(others);
        let path = if rng.one_in(2) && other.pointer(&path).is_some() {
            path.clone()
        } else {
            random_path(other, rng)
        };
        other.pointer(&path).unwrap().clone()
    };
    let given = donor(rng);
    let target = document.pointer_mut(&path).unwrap();
    match (rng.below(10), &mut *target) {
        (0, target) => *target = given,
        (1, target) => *target = odd_value(rng),
        (2..=5, Value::String(text)) => *text = edit_text(text, rng),
        (2..=5, Value::Number(number)) => {
            let near = number.as_i64().unwrap_or_default();
            *number = Number::from(match rng.below(4) {
                0 => near.wrapping_add(1),
                1 => near.wrapping_sub(1),
                2 => near.wrapping_neg(),
                _ => *rng.pick(&NUMBERS),
            });
        }
        (2..=5, Value::Bool(flag)) => *flag = !*flag,
        (2..=9, Value::Object(members)) if !members.is_empty() => {
            let names: Vec<String> = members.keys().cloned().collect();
            let name = rng.pick(&names).clone();
            match rng.below(5) {
                0 => drop(members.remove(&name)),
                1 => drop(members.insert(edit_text(&name, rng), given)),
                2 => {
                    let value = members.remove(&name).unwrap();
                    members.insert(edit_text(&name, rng), value);
                }
                3 => {
                    let other = members[rng.pick(&names)].clone();
                    members.insert(name, other);
                }
                _ => drop(members.insert(name, odd_value(rng))),
            }
        }
        (2..=9, Value::Array(items)) if !items.is_empty() => {
            let at = rng.below(items.len());
            match rng.below(6) {
                0 => drop(items.remove(at)),
                1 => items.insert(at, items[at].clone()),
                2 => {
                    let other = rng.below(items.len());
                    items.swap(at, other);
                }
                3 => items.reverse(),
                4 => items.push(given),
                _ => {
                    let many = [40, 300, 5_000][rng.below(3)];
                    let small = items[at].to_string().len() < 200;
                    let item = if small { items[at].clone() } else { json!(1) };
                    items.extend(std::iter::repeat_n(item, many));
                }
            }
        }
        (_, target) => *target = odd_value(rng),
    }
}

/// Write the same document with other white space and other escapes.
pub fn respell(value: &Value, rng: &mut Rng) -> String {
    let mut out = String::new();
    write(value, rng, &mut out);
    gap(rng, &mut out);
    out
}

fn gap(rng: &mut Rng, out: &mut String) {
    if rng.one_in(8) {
        out.push_str([" ", "\n", "\t", "\r\n", "    "][rng.below(5)]);
    }
}

fn write(value: &Value, rng: &mut Rng, out: &mut String) {
    gap(rng, out);
    match value {
        Value::Object(members) => {
            out.push('{');
            let mut members: Vec<_> = members.iter().collect();
            if rng.one_in(2) {
                members.reverse();
            }
            for (index, (name, value)) in members.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                gap(rng, out);
                write_text(name, rng, out);
                gap(rng, out);
                out.push(':');
                write(value, rng, out);
            }
            gap(rng, out);
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, value) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write(value, rng, out);
            }
            gap(rng, out);
            out.push(']');
        }
        Value::String(text) => write_text(text, rng, out),
        other => out.push_str(&other.to_string()),
    }
    gap(rng, out);
}

fn write_text(text: &str, rng: &mut Rng, out: &mut String) {
    let often = rng.one_in(20);
    out.push('"');
    for c in text.chars() {
        let escape = c < ' ' || c == '"' || c == '\\' || (often && rng.one_in(4));
        if escape {
            let mut units = [0; 2];
            for unit in c.encode_utf16(&mut units) {
                if rng.one_in(2) {
                    out.push_str(&format!("\\u{unit:04x}"));
                } else {
                    out.push_str(&format!("\\u{unit:04X}"));
                }
            }
        } else {
            out.push(c);
        }
    }
    out.push('"');
}

// -- text and bytes ---------------------------------------------------------------------------

const TOKENS: [&[u8]; 32] = [
    b"\"",
    b"\\",
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"null",
    b"-0",
    b"1.0",
    b"1e0",
    b"00",
    b"+1",
    b"18446744073709551616",
    b"-9223372036854775809",
    b"9007199254740993",
    b"NaN",
    b"\\ud800",
    b"\\udc00\\ud800",
    b"\\u0000",
    b"\\x41",
    b"\\u0061",
    b"\xef\xbb\xbf",
    b"\xff",
    b"\xc0\x80",
    b"\xed\xa0\x80",
    b"\xe2\x80\xa8",
    b"/**/",
    b"\0",
    b"\"protocol\":\"x\",",
    b"\"signature\":{},",
];

/// Change some bytes without regard for structure, or insert a token at a place where one could
/// stand.
pub fn mutate_bytes(input: &[u8], others: &[&[u8]], rng: &mut Rng) -> Vec<u8> {
    let mut bytes = input.to_vec();
    for _ in 0..=rng.below(3) {
        let at = rng.below(bytes.len());
        let end = (at + 1 + rng.below(64)).min(bytes.len());
        match rng.below(10) {
            0 if !bytes.is_empty() => bytes[at] ^= 1 << rng.below(8),
            1 if !bytes.is_empty() => bytes[at] = rng.next() as u8,
            2 => bytes.truncate(at),
            3 => drop(bytes.drain(at..end)),
            4 => {
                let copy = bytes[at..end].to_vec();
                bytes.splice(at..at, copy);
            }
            5 => {
                let other = rng.pick(others);
                let from = rng.below(other.len());
                let to = (from + rng.below(400)).min(other.len());
                bytes.splice(at..at, other[from..to].iter().copied());
            }
            6 => {
                let deep = 10 + rng.below(100);
                let open = *rng.pick(&[b"[".as_slice(), b"{\"a\":"]);
                bytes.splice(at..at, open.repeat(deep));
            }
            _ => {
                // After a structural byte if there is one near.
                let near = bytes[at..]
                    .iter()
                    .position(|b| b"{}[],:\"".contains(b))
                    .map_or(at, |offset| at + offset + 1);
                bytes.splice(near..near, rng.pick(&TOKENS).iter().copied());
            }
        }
    }
    bytes
}

/// Repeat a member of some object, with the same or another value. No JSON text with that is
/// acceptable, even if both say the same.
pub fn repeat_member(document: &Value, rng: &mut Rng) -> String {
    let mut all = Vec::new();
    paths(document, &mut Vec::new(), &mut all);
    all.retain(|path| {
        let value = document.pointer(path).unwrap();
        value.as_object().is_some_and(|members| !members.is_empty())
    });
    let path = rng.pick(&all);
    let members = document.pointer(path).unwrap().as_object().unwrap();
    let names: Vec<&String> = members.keys().collect();
    let name = *rng.pick(&names);
    let again = if rng.one_in(2) {
        members[name].clone()
    } else {
        odd_value(rng)
    };
    let mut doubled = json!({ "again": again }).to_string();
    let mut spelled = String::new();
    write_text(name, rng, &mut spelled);
    doubled = doubled.replacen("\"again\"", &spelled, 1);
    let original = Value::Object(members.clone()).to_string();
    let inner = &original[1..];
    let text = if rng.one_in(2) {
        format!("{},{inner}", &doubled[..doubled.len() - 1])
    } else {
        format!("{},{}", &original[..original.len() - 1], &doubled[1..])
    };
    // Put it where the object was.
    let mark = "kw-hostile-mark";
    let mut marked = document.clone();
    *marked.pointer_mut(path).unwrap() = json!(mark);
    marked
        .to_string()
        .replacen(&format!("\"{mark}\""), &text, 1)
}

/// What a mutant of `seeds[index]` may be, for a parser of JSON.
pub fn mutant(seeds: &[Value], index: usize, rng: &mut Rng) -> Vec<u8> {
    let mut document = seeds[index].clone();
    match rng.below(10) {
        0..=5 => {
            for _ in 0..=rng.below(2) {
                mutate_value(&mut document, seeds, rng);
            }
            if rng.one_in(4) {
                respell(&document, rng).into_bytes()
            } else {
                document.to_string().into_bytes()
            }
        }
        6 => repeat_member(&document, rng).into_bytes(),
        _ => {
            let text = document.to_string();
            let other = rng.pick(seeds).to_string();
            mutate_bytes(text.as_bytes(), &[other.as_bytes()], rng)
        }
    }
}

/// Standard padded base64, for crates without the dependency.
pub fn base64(bytes: &[u8]) -> Value {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, block[0], block[1], block[2]]);
        for index in 0..4 {
            let digit = ALPHABET[(bits >> (18 - 6 * index) & 63) as usize];
            out.push(if index <= chunk.len() {
                digit.into()
            } else {
                '='
            });
        }
    }
    json!(out)
}
