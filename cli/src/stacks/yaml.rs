//! Minimal deterministic YAML emitter for generated Compose override files.
//!
//! Keys are sorted (`BTreeMap`), every scalar string is double-quoted, and `!reset`/`!override`
//! tags are written for Compose's merge semantics.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Str(String),
    Bool(bool),
    Null,
    /// `!reset null`
    ResetNull,
    Map(BTreeMap<String, Node>),
    Seq(Vec<Node>),
    /// `!override` followed by the wrapped sequence or map.
    Override(Box<Node>),
}

impl Node {
    pub fn str(value: impl Into<String>) -> Self {
        Self::Str(value.into())
    }

    pub fn map<const N: usize>(entries: [(&str, Node); N]) -> Self {
        Self::Map(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
}

fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Keys that are plain identifiers stay bare unless YAML would read them as another type.
fn key(name: &str) -> String {
    let plain = !name.is_empty()
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    let reserved = matches!(
        name.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off" | "y" | "n" | "null" | "~"
    );
    if plain && !reserved {
        name.to_string()
    } else {
        quote(name)
    }
}

fn scalar(node: &Node) -> Option<String> {
    match node {
        Node::Str(s) => Some(quote(s)),
        Node::Bool(b) => Some(b.to_string()),
        Node::Null => Some("null".to_string()),
        Node::ResetNull => Some("!reset null".to_string()),
        Node::Map(m) if m.is_empty() => Some("{}".to_string()),
        Node::Seq(s) if s.is_empty() => Some("[]".to_string()),
        _ => None,
    }
}

fn emit_value(node: &Node, indent: usize, out: &mut String) {
    match node {
        Node::Map(map) => emit_map(map, indent, out),
        Node::Seq(items) => emit_seq(items, indent, out),
        _ => unreachable!("scalars are emitted inline"),
    }
}

fn emit_map(map: &BTreeMap<String, Node>, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (name, node) in map {
        let name = key(name);
        if let Some(text) = scalar(node) {
            out.push_str(&format!("{pad}{name}: {text}\n"));
        } else if let Node::Override(inner) = node {
            match scalar(inner) {
                Some(text) => out.push_str(&format!("{pad}{name}: !override {text}\n")),
                None => {
                    out.push_str(&format!("{pad}{name}: !override\n"));
                    emit_value(inner, indent + 2, out);
                }
            }
        } else {
            out.push_str(&format!("{pad}{name}:\n"));
            emit_value(node, indent + 2, out);
        }
    }
}

fn emit_seq(items: &[Node], indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for item in items {
        match item {
            Node::Map(map) if !map.is_empty() => {
                let mut block = String::new();
                emit_map(map, indent + 2, &mut block);
                // The first key shares the dash line.
                out.push_str(&format!("{pad}- {}", &block[indent + 2..]));
            }
            other => match scalar(other) {
                Some(text) => out.push_str(&format!("{pad}- {text}\n")),
                None => unreachable!("sequences of sequences or tagged items are not emitted"),
            },
        }
    }
}

/// Renders a top-level mapping, preceded by `header` (which must end with a newline).
pub fn render(header: &str, root: &BTreeMap<String, Node>) -> String {
    let mut out = header.to_string();
    emit_map(root, 0, &mut out);
    out
}
