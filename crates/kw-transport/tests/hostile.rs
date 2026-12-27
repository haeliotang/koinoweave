// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Frames and QR lines from a hostile carrier: changed, mixed, repeated, lost and in any order.
//! What comes out is one of the messages that went in, or nothing. See
//! `kw-contract/tests/hostile/mutate.rs` for how to run more of them.

#[path = "../../kw-contract/tests/hostile/mutate.rs"]
mod mutate;

use kw_transport::*;
use mutate::{LIMITS, Rng, campaign, check, mutate_bytes, peak_memory, shown};

const BUDGET: usize = 64 * 1024;

fn messages(rng: &mut Rng) -> Vec<Vec<u8>> {
    let sizes = [1, 35, 219, 220, 221, 700, 3000];
    (0..3)
        .map(|_| {
            let size = *rng.pick(&sizes);
            (0..size).map(|_| rng.next() as u8).collect()
        })
        .collect()
}

/// Set one header field to an odd value, sometimes with a checksum that fits again.
fn mutate_frame(frame: &mut Vec<u8>, rng: &mut Rng) {
    // magic, version, kind, flags, reserved, id, index, count, total, crc, payload length
    let fields = [
        (0, 2),
        (2, 1),
        (3, 1),
        (4, 1),
        (5, 1),
        (6, 16),
        (22, 2),
        (24, 2),
        (26, 4),
        (30, 4),
        (34, 2),
    ];
    let (start, length) = *rng.pick(&fields);
    if frame.len() < FRAME_HEADER_LEN {
        return;
    }
    let field = &mut frame[start..start + length];
    match rng.below(5) {
        0 => field.fill(0),
        1 => field.fill(0xff),
        2 => field[length - 1] = field[length - 1].wrapping_add(1),
        3 => field[length - 1] = field[length - 1].wrapping_sub(1),
        _ => field[rng.below(length)] = rng.next() as u8,
    }
    if rng.one_in(2) {
        frame.extend((0..rng.below(5)).map(|_| 0));
    }
    if rng.one_in(2) {
        let crc = crc32fast::hash(&frame[FRAME_HEADER_LEN..]);
        frame[30..34].copy_from_slice(&crc.to_be_bytes());
    }
}

#[test]
fn frames() {
    let mut complete = 0;
    campaign("frames", 6000, |rng| {
        let messages = messages(rng);
        let mut frames = Vec::new();
        for message in &messages {
            let size = 1 + rng.below(300);
            for frame in fragment(message, size.max(message.len() / 100), BUDGET).unwrap() {
                frames.push(encode_frame(&frame).unwrap());
            }
        }
        for _ in 0..rng.below(4) {
            let index = rng.below(frames.len());
            let mut frame = frames[index].clone();
            if rng.one_in(3) {
                let other = rng.pick(&frames).clone();
                frame = mutate_bytes(&frame, &[&other], rng);
            } else {
                mutate_frame(&mut frame, rng);
            }
            // Instead of the original or beside it.
            if rng.one_in(2) {
                frames[index] = frame;
            } else {
                frames.push(frame);
            }
        }
        for index in (1..frames.len()).rev() {
            frames.swap(index, rng.below(index + 1));
        }
        let mut reassembler = Reassembler::new(BUDGET, 1 + rng.below(4));
        for bytes in &frames {
            let decoded = check(bytes, &LIMITS, TransportError::code, |bytes| {
                decode_frame(bytes, BUDGET)
            });
            let Ok(frame) = decoded else { continue };
            assert_eq!(encode_frame(&frame).unwrap(), *bytes, "{}", shown(bytes));
            let result = check(bytes, &LIMITS, TransportError::code, |_| {
                reassembler.push(frame)
            });
            if let Ok(Some(message)) = result {
                complete += 1;
                assert!(messages.contains(&message), "{}", shown(&message));
            }
        }
        assert!(reassembler.pending_count() <= 4);
    });
    assert!(complete > 0);
    println!("  {complete} messages arrived");
}

/// Each chunk may be as long as the whole message, and there may be 65,535 of them. The buffer
/// must be bounded by the length of the message, not by that of all chunks.
#[test]
fn a_message_cannot_announce_less_than_it_sends() {
    let total_len = 60_000_u32;
    let frame = |index: u16| Frame {
        kind: FrameKind::Data,
        message_id: [7; 16],
        chunk_index: index,
        chunk_count: 2000,
        total_len,
        payload: vec![1; 50_000],
    };
    let mut reassembler = Reassembler::new(BUDGET, 1);
    assert!(matches!(reassembler.push(frame(0)), Ok(None)));
    let (refused, memory) = peak_memory(|| {
        (1..1000)
            .filter(|index| {
                let error = reassembler.push(frame(*index)).err();
                error.is_some_and(|error| error.code() == "KW-5009")
            })
            .count()
    });
    assert_eq!(refused, 999);
    assert!(memory < 4 * total_len as usize, "{memory} bytes");
    // What was there stays: chunks that fit are still accepted.
    let small = Frame {
        payload: vec![2; 10],
        ..frame(1)
    };
    assert!(matches!(reassembler.push(small), Ok(None)));
    assert_eq!(reassembler.pending_count(), 1);
}

#[test]
fn text_lines() {
    let mut complete = 0;
    campaign("QR lines", 5000, |rng| {
        let messages = messages(rng);
        let message = &messages[0];
        let encode = |message: &Vec<u8>, rng: &mut Rng| {
            encode_text_bundle(message, 1 + message.len() / 20 + rng.below(700)).unwrap()
        };
        let mut lines = encode(message, rng);
        let others = encode(&messages[1], rng);
        for _ in 0..rng.below(3) {
            let index = rng.below(lines.len());
            match rng.below(6) {
                0 => drop(lines.remove(index)),
                1 => lines.push(rng.pick(&others).clone()),
                2 => lines.push(lines[index].clone()),
                3 => {
                    let other = rng.below(lines.len());
                    lines.swap(index, other);
                }
                4 => {
                    let mut fields: Vec<&str> = lines[index].split(':').collect();
                    let odd: [&str; 6] =
                        ["", "0/0", "1/1", "18446744073709551616/1", "+1/2", "KWQ1"];
                    let at = rng.below(fields.len());
                    fields[at] = *rng.pick(&odd);
                    lines[index] = fields.join(":");
                }
                _ => {
                    let other = rng.pick(&others).as_bytes();
                    let line = mutate_bytes(lines[index].as_bytes(), &[other], rng);
                    lines[index] = String::from_utf8_lossy(&line).into_owned();
                }
            }
            if lines.is_empty() {
                break;
            }
        }
        let size = lines.join("\n");
        let result = check(size.as_bytes(), &LIMITS, TransportError::code, |_| {
            decode_text_bundle(&lines, BUDGET)
        });
        match result {
            Ok(body) => {
                complete += 1;
                assert!(messages.contains(&body), "{size}");
            }
            Err(code) => assert_eq!(code, "KW-5007", "{size}"),
        }
    });
    assert!(complete > 0);
    println!("  {complete} messages arrived");
}
