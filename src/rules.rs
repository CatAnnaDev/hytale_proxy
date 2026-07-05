use crate::app::RuleAction;
use crate::relay::Direction;

pub enum Outcome {
    Pass,
    Drop,
    Replace(Vec<u8>),
}

fn decompress(payload: &[u8], compressed: bool) -> Vec<u8> {
    if compressed && !payload.is_empty() {
        zstd::decode_all(payload).unwrap_or_else(|_| payload.to_vec())
    } else {
        payload.to_vec()
    }
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn replace_all(data: &[u8], find: &[u8], replace: &[u8]) -> (Vec<u8>, u32) {
    if find.is_empty() {
        return (data.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    let mut count = 0;
    while i < data.len() {
        if i + find.len() <= data.len() && &data[i..i + find.len()] == find {
            out.extend_from_slice(replace);
            i += find.len();
            count += 1;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    (out, count)
}

const MIN_TEXT_RUN: usize = 6;

fn is_print(b: u8) -> bool {
    b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b)
}

// Replace only inside maximal runs of printable ASCII (real text fields),
// never in structural bytes (lengths, floats, palette ids...). This keeps the
// packet deserializable. Same-length replacements are fully structure-safe.
fn replace_in_text(data: &[u8], find: &[u8], replace: &[u8]) -> Vec<u8> {
    if find.is_empty() {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if is_print(data[i]) {
            let start = i;
            while i < data.len() && is_print(data[i]) {
                i += 1;
            }
            let run = &data[start..i];
            if run.len() >= MIN_TEXT_RUN {
                let (rep, _) = replace_all(run, find, replace);
                out.extend_from_slice(&rep);
            } else {
                out.extend_from_slice(run);
            }
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

pub fn apply(dir: Direction, id: u32, compressed: bool, raw_payload: &[u8]) -> Outcome {
    let Some(app) = crate::app::state() else {
        return Outcome::Pass;
    };
    let c2s = matches!(dir, Direction::ClientToServer);
    let mut rules = app.rules.lock().unwrap();
    if rules.is_empty() {
        return Outcome::Pass;
    }

    let mut decompressed: Option<Vec<u8>> = None;
    let mut work: Option<Vec<u8>> = None;
    let mut changed = false;

    for rule in rules.iter_mut() {
        if !rule.enabled || !rule.dir.matches(c2s) {
            continue;
        }
        if let Some(rid) = rule.id {
            if rid != id {
                continue;
            }
        }
        let needs_content = rule.contains.is_some()
            || matches!(rule.action, RuleAction::ReplaceBytes { .. } | RuleAction::ReplaceText { .. });
        if needs_content && decompressed.is_none() {
            decompressed = Some(decompress(raw_payload, compressed));
        }
        if let Some(sub) = &rule.contains {
            let hay = work.as_deref().or(decompressed.as_deref()).unwrap_or(raw_payload);
            if find_sub(hay, sub.as_bytes()).is_none() {
                continue;
            }
        }

        match &rule.action {
            RuleAction::Drop => {
                rule.hits += 1;
                return Outcome::Drop;
            }
            RuleAction::ReplaceBytes { find, replace } => {
                let base = work.take().unwrap_or_else(|| decompressed.clone().unwrap());
                let (out, n) = replace_all(&base, find, replace);
                if n > 0 {
                    rule.hits += 1;
                    changed = true;
                }
                work = Some(out);
            }
            RuleAction::ReplaceText { find, replace } => {
                let base = work.take().unwrap_or_else(|| decompressed.clone().unwrap());
                let out = replace_in_text(&base, find.as_bytes(), replace.as_bytes());
                if out != base {
                    rule.hits += 1;
                    changed = true;
                }
                work = Some(out);
            }
        }
    }

    if !changed {
        return Outcome::Pass;
    }
    let modified = work.unwrap();
    let new_raw = if compressed {
        zstd::encode_all(&modified[..], 0).unwrap_or(modified)
    } else {
        modified
    };
    Outcome::Replace(new_raw)
}
