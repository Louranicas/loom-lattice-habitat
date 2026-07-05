//! `ll-kdl-validate` CLI — thin argv/IO wrapper over the `ll_kdl_validate`
//! library (`src/lib.rs`). See that crate's doc header for the "why" (T1.5's
//! offline, zero-zellij-session "KDL validated by parse" acceptance leg).
//!
//! ```text
//! ll-kdl-validate <PATH> [--expect-tabs N] [--expect-tab-name NAME]...
//!                        [--require-plugin SUBSTRING]... [--require-template]
//! ```
//!
//! Exit codes: `0` every supplied expectation (and the baseline "exactly one
//! top-level `layout` node") held; `1` the file parsed but at least one
//! expectation failed, or the file failed to parse/read; `2` a usage error
//! (missing path, unknown flag, missing flag value).

#![forbid(unsafe_code)]

use std::env;
use std::fmt;
use std::fs;
use std::process::ExitCode;

use ll_kdl_validate::{any_contains, validate_gold_layout};

/// Parsed command-line options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Options {
    path: Option<String>,
    expect_tabs: Option<usize>,
    expect_tab_names: Vec<String>,
    require_plugin_substrings: Vec<String>,
    require_template: bool,
}

/// A command-line argument-parsing failure.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ArgsError {
    /// No positional file path was supplied at all.
    MissingPath,
    /// A second positional argument was supplied (only one path is
    /// accepted).
    UnexpectedExtraPositional(String),
    /// An unrecognized `--flag` was supplied.
    UnknownFlag(String),
    /// A flag that requires a value was the last argument (or otherwise had
    /// no following value).
    MissingValueFor(String),
    /// `--expect-tabs`'s value did not parse as a non-negative integer.
    InvalidNumber(String),
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArgsError::MissingPath => write!(f, "no layout file path supplied"),
            ArgsError::UnexpectedExtraPositional(value) => {
                write!(f, "unexpected extra positional argument '{value}' (only one path is accepted)")
            }
            ArgsError::UnknownFlag(flag) => write!(f, "unknown flag '{flag}'"),
            ArgsError::MissingValueFor(flag) => write!(f, "flag '{flag}' requires a value"),
            ArgsError::InvalidNumber(value) => {
                write!(f, "expected a non-negative integer, got '{value}'")
            }
        }
    }
}

/// Parses raw CLI argv (excluding `argv[0]`) into [`Options`].
fn parse_args<I, S>(args: I) -> Result<Options, ArgsError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut options = Options::default();
    let mut iter = args.into_iter().map(Into::into);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--expect-tabs" => {
                let value = iter.next().ok_or(ArgsError::MissingValueFor(arg))?;
                let count: usize =
                    value.parse().map_err(|_| ArgsError::InvalidNumber(value.clone()))?;
                options.expect_tabs = Some(count);
            }
            "--expect-tab-name" => {
                let value = iter.next().ok_or(ArgsError::MissingValueFor(arg))?;
                options.expect_tab_names.push(value);
            }
            "--require-plugin" => {
                let value = iter.next().ok_or(ArgsError::MissingValueFor(arg))?;
                options.require_plugin_substrings.push(value);
            }
            "--require-template" => {
                options.require_template = true;
            }
            other if other.starts_with("--") => {
                return Err(ArgsError::UnknownFlag(other.to_owned()));
            }
            other => {
                if options.path.is_some() {
                    return Err(ArgsError::UnexpectedExtraPositional(other.to_owned()));
                }
                options.path = Some(other.to_owned());
            }
        }
    }
    if options.path.is_none() {
        return Err(ArgsError::MissingPath);
    }
    Ok(options)
}

/// Prints the usage banner to stderr.
fn print_usage() {
    eprintln!(
        "usage: ll-kdl-validate <PATH> [--expect-tabs N] [--expect-tab-name NAME]...\n                       [--require-plugin SUBSTRING]... [--require-template]"
    );
}

fn main() -> ExitCode {
    let argv: Vec<String> = env::args().skip(1).collect();
    let options = match parse_args(argv) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("usage error: {err}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    // parse_args guarantees Some(path) on the Ok branch.
    let Some(path) = options.path.clone() else {
        eprintln!("internal error: parsed options carried no path");
        return ExitCode::from(2);
    };

    let raw = match fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("failed to read '{path}': {err}");
            return ExitCode::FAILURE;
        }
    };

    let report = match validate_gold_layout(&raw) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("FAIL: {path}: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{path}: layout_node_count={} tab_count={} has_template={} plugin_locations={}",
        report.layout_node_count,
        report.tab_count,
        report.has_template,
        report.plugin_locations.len()
    );
    for name in &report.tab_names {
        println!("  tab: {name}");
    }
    for location in &report.plugin_locations {
        println!("  plugin: {location}");
    }

    let mut failures: Vec<String> = Vec::new();
    if report.layout_node_count != 1 {
        failures.push(format!(
            "expected exactly 1 top-level 'layout' node, found {}",
            report.layout_node_count
        ));
    }
    if let Some(expected) = options.expect_tabs {
        if report.tab_count != expected {
            failures.push(format!(
                "expected {expected} top-level 'tab' nodes, found {}",
                report.tab_count
            ));
        }
    }
    if !options.expect_tab_names.is_empty() && options.expect_tab_names != report.tab_names {
        failures.push(format!(
            "tab name sequence mismatch: expected {:?}, found {:?}",
            options.expect_tab_names, report.tab_names
        ));
    }
    if options.require_template && !report.has_template {
        failures.push("expected a 'default_tab_template' node, none found".to_owned());
    }
    for substring in &options.require_plugin_substrings {
        if !any_contains(&report.plugin_locations, substring) {
            failures.push(format!(
                "expected a plugin location containing '{substring}', none found"
            ));
        }
    }

    if failures.is_empty() {
        println!("PASS: {path} is valid KDL and matches every supplied expectation");
        ExitCode::SUCCESS
    } else {
        for failure in &failures {
            eprintln!("FAIL: {failure}");
        }
        ExitCode::FAILURE
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{parse_args, ArgsError, Options};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_args_accepts_a_bare_path() {
        let options = parse_args(args(&["layouts/gold-11.kdl"])).expect("valid");
        assert_eq!(options.path.as_deref(), Some("layouts/gold-11.kdl"));
        assert_eq!(options.expect_tabs, None);
        assert!(options.expect_tab_names.is_empty());
        assert!(!options.require_template);
    }

    #[test]
    fn parse_args_errors_when_no_path_supplied() {
        let err = parse_args(args(&[])).expect_err("must fail");
        assert_eq!(err, ArgsError::MissingPath);
    }

    #[test]
    fn parse_args_errors_when_path_supplied_only_as_flags() {
        let err = parse_args(args(&["--require-template"])).expect_err("must fail");
        assert_eq!(err, ArgsError::MissingPath);
    }

    #[test]
    fn parse_args_parses_expect_tabs() {
        let options = parse_args(args(&["x.kdl", "--expect-tabs", "11"])).expect("valid");
        assert_eq!(options.expect_tabs, Some(11));
    }

    #[test]
    fn parse_args_rejects_a_non_numeric_expect_tabs_value() {
        let err = parse_args(args(&["x.kdl", "--expect-tabs", "eleven"])).expect_err("must fail");
        assert_eq!(err, ArgsError::InvalidNumber("eleven".to_owned()));
    }

    #[test]
    fn parse_args_rejects_expect_tabs_with_no_value() {
        let err = parse_args(args(&["x.kdl", "--expect-tabs"])).expect_err("must fail");
        assert_eq!(err, ArgsError::MissingValueFor("--expect-tabs".to_owned()));
    }

    #[test]
    fn parse_args_collects_repeated_expect_tab_name_in_order() {
        let options = parse_args(args(&[
            "x.kdl",
            "--expect-tab-name",
            "orchestrator",
            "--expect-tab-name",
            "watcher",
        ]))
        .expect("valid");
        assert_eq!(options.expect_tab_names, vec!["orchestrator", "watcher"]);
    }

    #[test]
    fn parse_args_collects_repeated_require_plugin() {
        let options = parse_args(args(&[
            "x.kdl",
            "--require-plugin",
            "glass-spine.wasm",
            "--require-plugin",
            "lattice-navigator.wasm",
        ]))
        .expect("valid");
        assert_eq!(
            options.require_plugin_substrings,
            vec!["glass-spine.wasm", "lattice-navigator.wasm"]
        );
    }

    #[test]
    fn parse_args_sets_require_template_flag() {
        let options = parse_args(args(&["x.kdl", "--require-template"])).expect("valid");
        assert!(options.require_template);
    }

    #[test]
    fn parse_args_rejects_an_unknown_flag() {
        let err = parse_args(args(&["x.kdl", "--bogus"])).expect_err("must fail");
        assert_eq!(err, ArgsError::UnknownFlag("--bogus".to_owned()));
    }

    #[test]
    fn parse_args_rejects_a_second_positional_argument() {
        let err = parse_args(args(&["a.kdl", "b.kdl"])).expect_err("must fail");
        assert_eq!(err, ArgsError::UnexpectedExtraPositional("b.kdl".to_owned()));
    }

    #[test]
    fn parse_args_handles_every_flag_combined() {
        let options = parse_args(args(&[
            "layouts/gold-11.kdl",
            "--expect-tabs",
            "11",
            "--expect-tab-name",
            "orchestrator",
            "--require-plugin",
            "glass-spine.wasm",
            "--require-template",
        ]))
        .expect("valid");
        let expected = Options {
            path: Some("layouts/gold-11.kdl".to_owned()),
            expect_tabs: Some(11),
            expect_tab_names: vec!["orchestrator".to_owned()],
            require_plugin_substrings: vec!["glass-spine.wasm".to_owned()],
            require_template: true,
        };
        assert_eq!(options, expected);
    }

    #[test]
    fn args_error_display_messages_name_the_offending_value() {
        assert!(ArgsError::UnknownFlag("--z".to_owned()).to_string().contains("--z"));
        assert!(ArgsError::MissingValueFor("--expect-tabs".to_owned())
            .to_string()
            .contains("--expect-tabs"));
        assert!(ArgsError::InvalidNumber("nope".to_owned()).to_string().contains("nope"));
        assert!(!ArgsError::MissingPath.to_string().is_empty());
        assert!(ArgsError::UnexpectedExtraPositional("b.kdl".to_owned())
            .to_string()
            .contains("b.kdl"));
    }

    #[test]
    fn options_default_has_no_path_and_no_expectations() {
        let options = Options::default();
        assert!(options.path.is_none());
        assert!(options.expect_tabs.is_none());
        assert!(options.expect_tab_names.is_empty());
        assert!(options.require_plugin_substrings.is_empty());
        assert!(!options.require_template);
    }
}
