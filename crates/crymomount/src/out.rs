//! What `crymomount` tells its caller: lines of text for a person, or with `--json` one JSON object
//! per line for integrating applications. Write errors are ignored: a caller that quit and closed
//! the pipe must not stop a mount that programs are using.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static JSON: AtomicBool = AtomicBool::new(false);

pub fn set_json(on: bool) {
    JSON.store(on, Ordering::Relaxed);
}

pub fn json() -> bool {
    JSON.load(Ordering::Relaxed)
}

/// A field value of an event.
pub enum V<'a> {
    S(&'a str),
    N(u64),
    B(bool),
    L(&'a [String]),
}

/// One event for a program; nothing in text mode.
pub fn event(name: &str, fields: &[(&str, V<'_>)]) {
    if !json() {
        return;
    }
    let mut line = format!("{{\"event\":{}", quote(name));
    for (key, value) in fields {
        line.push(',');
        line.push_str(&quote(key));
        line.push(':');
        match value {
            V::S(text) => line.push_str(&quote(text)),
            V::N(number) => line.push_str(&number.to_string()),
            V::B(flag) => line.push_str(if *flag { "true" } else { "false" }),
            V::L(items) => {
                line.push('[');
                line.push_str(&items.iter().map(|item| quote(item)).collect::<Vec<_>>().join(","));
                line.push(']');
            }
        }
    }
    line.push('}');
    write_line(&line);
}

/// A line for a person; nothing in JSON mode.
pub fn say(text: &str) {
    if !json() {
        write_line(text);
    }
}

fn write_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn strings_are_escaped() {
        assert_eq!(super::quote("a\"b\\c\nd\u{1}é"), "\"a\\\"b\\\\c\\nd\\u0001é\"");
    }
}
