// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identity block: the ASCII art and the three lines under it.
//!
//! It is assembled here rather than stored as one frozen string because it is
//! *styled*: the art in Permguard cyan, the tagline bold, the small print dim
//! — and styling is a property of where the output lands, so it has to be
//! decided when the banner is rendered, not when the binary is compiled.
//! Piped or `NO_COLOR`, the very same call returns plain text (see `style`).

use std::cell::Cell;
use std::sync::{Mutex, OnceLock, PoisonError};

use permguard_core::brand;

use crate::style;
use crate::version::version;

/// Prefix for the art. The art's own left edge sits one column in, so three
/// spaces here put it at column four — where the wording below it starts.
const ART_INDENT: &str = "   ";

/// Prefix for the wording under the art.
const TEXT_INDENT: &str = "    ";

/// The banner shown by every help, by the bare `permguard`, and by `version`.
///
/// Built once per colour depth. It is stamped onto every command in the tree, and the tree is
/// built on every invocation, so building it per command would be the same few hundred bytes of
/// gradient computed fifty times to say one thing. The depth is the run's, not the process's: a
/// program embedding the CLI captures one run without colour and the next with it, and the
/// banner of the second is as coloured as the rest of its output.
///
/// The line that says which CLI this is is the title of the run, the community CLI's unless the
/// program running it named its own (see [`with_title`]).
pub fn banner() -> &'static str {
    static BANNERS: [OnceLock<String>; 4] = [const { OnceLock::new() }; 4];

    let depth = style::depth();
    match TITLE.with(Cell::get) {
        None => BANNERS[depth as usize]
            .get_or_init(|| render(depth, brand::PERMGUARD_CLI_TITLE))
            .as_str(),
        Some(title) => titled(title, depth),
    }
}

thread_local! {
    /// The title the program running the CLI on this thread gave it, if any.
    static TITLE: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Runs `run` with the banner naming `title`, when there is one, in place of the community CLI's
/// own; then puts back what was there. Kept per run and per thread, as the capture of a run is:
/// one process may run the CLI as itself and as a program that is the CLI and more.
pub(crate) fn with_title<T>(title: Option<&'static str>, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<&'static str>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TITLE.with(|held| held.set(self.0));
        }
    }

    let _restore = Restore(TITLE.with(|held| held.replace(title)));
    run()
}

/// The banner of a program's own title, built once per title and colour depth and kept for the
/// process, as the community's is. A program names one title, so this holds at most four.
fn titled(title: &'static str, depth: style::Depth) -> &'static str {
    static TITLED: Mutex<Vec<(&'static str, style::Depth, &'static str)>> = Mutex::new(Vec::new());

    let mut held = TITLED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, _, banner)) = held
        .iter()
        .find(|(kept, kept_depth, _)| *kept == title && *kept_depth == depth)
    {
        return banner;
    }
    let banner: &'static str = Box::leak(render(depth, title).into_boxed_str());
    held.push((title, depth, banner));
    banner
}

/// The banner with no colour at all.
///
/// What every consumer that is not a terminal sees, and the only form worth
/// asserting on: clap keeps `before_help` as a styled string and drops the
/// escapes when it renders it back, so comparing against the coloured banner
/// compares two different things whenever a developer runs the suite in a
/// terminal.
#[cfg(test)]
pub(crate) fn plain() -> String {
    render(style::Depth::None, brand::PERMGUARD_CLI_TITLE)
}

fn render(depth: style::Depth, title: &str) -> String {
    let art = style::brand_gradient(depth, brand::PERMGUARD_ART);
    let mut lines: Vec<String> = art
        .lines()
        .map(|line| format!("{ART_INDENT}{line}"))
        .collect();

    lines.push(String::new());
    lines.push(format!(
        "{TEXT_INDENT}{}",
        style::bold_with(depth, brand::PERMGUARD_TAGLINE)
    ));
    lines.push(format!("{TEXT_INDENT}{title}"));

    // The same sentence the planes print at startup, so "which build am I
    // talking to" reads identically whether it came from a server log or from
    // `permguard --help`.
    let build = version();
    lines.push(format!(
        "{TEXT_INDENT}{}",
        style::dim_with(
            depth,
            &format!("Version {} (build {})", build.version, build.commit)
        )
    ));

    lines.push(format!(
        "{TEXT_INDENT}{}",
        style::dim_with(
            depth,
            &format!(
                "Copyright © {} {}",
                brand::PERMGUARD_COPYRIGHT_YEAR,
                brand::PERMGUARD_COPYRIGHT_HOLDER
            )
        )
    ));
    lines.push(format!(
        "{TEXT_INDENT}{}",
        style::dim_with(depth, &format!("Docs: {}", brand::PERMGUARD_CLI_DOCS_URL))
    ));

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_banner_indents_the_art_and_the_wording_to_the_same_column() {
        let rendered = plain();
        let lines: Vec<&str> = rendered.lines().collect();

        // Measured on the uncoloured banner: an escape sequence occupies bytes
        // and no columns, so the same art measured coloured answers a different
        // question than the one this test asks.
        let art_edge = lines[1].find('|');
        let text_edge = lines[lines.len() - 1].find("Docs:");

        assert!(art_edge.is_some(), "the art has a left edge to measure");
        assert_eq!(art_edge, text_edge);
    }

    #[test]
    fn test_the_banner_carries_the_product_wording() {
        let rendered = banner();

        assert!(rendered.contains(brand::PERMGUARD_TAGLINE));
        assert!(rendered.contains(brand::PERMGUARD_CLI_TITLE));
        assert!(rendered.contains(brand::PERMGUARD_COPYRIGHT_HOLDER));
        assert!(rendered.contains(brand::PERMGUARD_CLI_DOCS_URL));
    }

    #[test]
    fn test_a_run_given_a_title_names_it_and_the_next_run_names_the_cli_again() {
        let titled = with_title(Some("The official Example Command Line Interface"), || {
            banner().to_owned()
        });

        assert!(titled.contains("    The official Example Command Line Interface\n"));
        assert!(!titled.contains(brand::PERMGUARD_CLI_TITLE));
        assert!(titled.contains(brand::PERMGUARD_TAGLINE));
        assert!(banner().contains(brand::PERMGUARD_CLI_TITLE));
        assert!(!banner().contains("Example"));
    }

    #[test]
    fn test_the_banner_states_the_build_it_came_from() {
        let rendered = banner();
        let build = version();

        assert!(rendered.contains(&format!(
            "Version {} (build {})",
            build.version, build.commit
        )));
    }

    #[test]
    fn test_the_banner_is_plain_text_when_the_output_is_not_a_terminal() {
        assert!(!plain().contains('\x1b'));
    }

    /// A run captured with colour gets a coloured banner after one captured without, and the
    /// other way round: the cache is the depth's, never the first caller's.
    #[test]
    fn test_the_banner_follows_the_colour_of_each_captured_run() {
        let plain_run = crate::shell::run_captured(["help"], false);
        let coloured_run = crate::shell::run_captured(["help"], true);
        let plain_text = String::from_utf8_lossy(&plain_run.stdout);
        let coloured_text = String::from_utf8_lossy(&coloured_run.stdout);
        assert!(plain_text.contains(brand::PERMGUARD_TAGLINE));
        assert!(!plain_text.contains('\x1b'), "no colour in a plain run");
        assert!(
            coloured_text.contains('\x1b'),
            "the coloured run's banner carries colour: {coloured_text}"
        );
    }
}
