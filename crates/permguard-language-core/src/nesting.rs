// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How deep a Cedar-grammar text nests, read before any parser runs: Cedar's own and Dogwood's,
//! which is Cedar's grammar with temporal operators (BUG-0237). Their parsers recurse on nesting,
//! so the depth of the text is the depth of the stack they need, and one pushed text nested deep
//! enough would overflow it, an abort no guard catches.
//!
//! A chain of binary operators nests too, without a bracket: `a || b || c` is one node per
//! operator, left-associated, and every walk of the expression (lowering, validation, evaluation)
//! recurses once per node (BUG-0393). [`operators`] measures that chain for Cedar; Dogwood's own
//! parser bounds it.

/// Which grammar a text is in: what nests differs between the two.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grammar {
    /// A policy: `if … then … else` nests in its branches without a bracket, and an `else if`
    /// chain is a recursion per link for the parser and the evaluator alike. Every `if` counts as a
    /// level, conservatively: a real policy holds a few. A member chain, `a.b.c`, nests one level
    /// per link too, and a `has` path costs time that grows with its square.
    Policy,
    /// A schema: `Set<…>` nests on angle brackets, which a schema uses for nothing else.
    Schema,
}

/// The deepest nesting of `text`, scanning as a splitter does: outside strings and line comments,
/// where a bracket or a keyword is syntax.
pub fn depth(text: &str, grammar: Grammar) -> usize {
    let bytes = text.as_bytes();
    let (mut depth, mut deepest, mut ifs, mut chain) = (0usize, 0usize, 0usize, 0usize);
    let word = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
    for (at, c) in syntax(bytes) {
        // A member chain, `a.b.c` or a `has a.b.c` path, folds into one node per link: a run
        // of consecutive `.` is a level per link. Cedar has no decimal literal outside a
        // string, so a `.` there is always a member access; any other token ends the run.
        if grammar == Grammar::Policy {
            if c == b'.' {
                chain += 1;
            } else if !(word(Some(&c)) || c.is_ascii_whitespace()) {
                chain = 0;
            }
        }
        match c {
            b'{' | b'(' | b'[' => depth += 1,
            b'<' if grammar == Grammar::Schema => depth += 1,
            b'}' | b')' | b']' => depth = depth.saturating_sub(1),
            b'>' if grammar == Grammar::Schema => depth = depth.saturating_sub(1),
            b'i' if grammar == Grammar::Policy
                && bytes.get(at + 1) == Some(&b'f')
                && !word(at.checked_sub(1).and_then(|before| bytes.get(before)))
                && !word(bytes.get(at + 2)) =>
            {
                ifs += 1;
            }
            _ => {}
        }
        deepest = deepest.max(depth + ifs + chain);
    }
    deepest
}

/// The longest chain of binary operators along any path of a Cedar-grammar policy.
///
/// Counted conservatively, as the evaluator's recursion goes: every `||`, `&&`, `+`, `-` and `*`
/// of an expression is a node above its operands, whatever their precedence, and a bracketed
/// operand adds the chain it holds. A `,` or a `;` starts a new expression at its level (the
/// elements of a set, the arguments of a call, the next policy), so a long set literal is not a
/// chain: it is the way to write a long list of alternatives.
pub fn operators(text: &str) -> usize {
    /// One open bracket level: the operators of its current expression, the longest chain of
    /// the brackets closed inside it, and the longest of its expressions already ended.
    #[derive(Default)]
    struct Level {
        operators: usize,
        operand: usize,
        ended: usize,
    }
    impl Level {
        fn chain(&self) -> usize {
            self.ended.max(self.operators + self.operand)
        }
    }

    let bytes = text.as_bytes();
    // The text's own level, and the brackets open inside it, the innermost last.
    let (mut root, mut open) = (Level::default(), Vec::<Level>::new());
    let mut paired = false;
    for (at, c) in syntax(bytes) {
        if paired {
            // The second character of a `||` or a `&&` already counted.
            paired = false;
            continue;
        }
        match c {
            b'{' | b'(' | b'[' => open.push(Level::default()),
            b'}' | b')' | b']' => {
                if let Some(closed) = open.pop() {
                    let level = open.last_mut().unwrap_or(&mut root);
                    level.operand = level.operand.max(closed.chain());
                }
            }
            b',' | b';' => {
                let level = open.last_mut().unwrap_or(&mut root);
                level.ended = level.chain();
                level.operators = 0;
                level.operand = 0;
            }
            b'|' | b'&' if bytes.get(at + 1) == Some(&c) => {
                paired = true;
                open.last_mut().unwrap_or(&mut root).operators += 1;
            }
            b'+' | b'-' | b'*' => open.last_mut().unwrap_or(&mut root).operators += 1,
            _ => {}
        }
    }
    // Brackets left open close at the end of the text, the innermost first.
    while let Some(closed) = open.pop() {
        let level = open.last_mut().unwrap_or(&mut root);
        level.operand = level.operand.max(closed.chain());
    }
    root.chain()
}

/// The bytes of `text` that are syntax, with their offsets: outside strings and line comments, as
/// a splitter reads them. The quote that opens a string and the `//` of a comment are not yielded.
fn syntax(bytes: &[u8]) -> impl Iterator<Item = (usize, u8)> + '_ {
    let (mut in_string, mut escaped, mut in_comment) = (false, false, false);
    bytes.iter().enumerate().filter_map(move |(at, &c)| {
        if in_comment {
            in_comment = c != b'\n';
        } else if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
        } else if c == b'/' && bytes.get(at + 1) == Some(&b'/') {
            in_comment = true;
        } else {
            return Some((at, c));
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::operators;

    #[test]
    fn a_chain_counts_each_operator_once() {
        assert_eq!(operators("a || b || c"), 2);
        assert_eq!(operators("a && b || c + d - e * f"), 5);
        assert_eq!(
            operators("principal == User::\"alice\""),
            0,
            "a comparison is no chain"
        );
    }

    #[test]
    fn brackets_add_the_chain_they_hold_to_the_one_around_them() {
        assert_eq!(operators("a || (b || (c || d))"), 3);
        assert_eq!(
            operators("(a || b || c) || d"),
            3,
            "the level outside, once the bracket closed"
        );
    }

    #[test]
    fn a_comma_or_a_semicolon_starts_a_new_expression() {
        assert_eq!(operators("[a || b, c || d, e || f]"), 1, "a set's elements");
        assert_eq!(
            operators(
                "permit (principal, action, resource) when { a || b };\nforbid (principal, action, resource) when { c || d };"
            ),
            1
        );
    }

    #[test]
    fn strings_and_comments_are_not_syntax() {
        assert_eq!(operators(r#"context.name like "*||*" // a || b && c"#), 0);
        assert_eq!(
            operators(r#""\" || " || a"#),
            1,
            "an escaped quote does not end the string"
        );
    }
}
