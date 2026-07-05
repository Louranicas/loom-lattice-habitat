//! Detects `#[cfg(test)] { ... }` block spans in *fully masked* Rust source
//! (see [`crate::mask::mask_rust`]) so the `unwrap`/`expect` scanner can skip
//! the one carve-out `clippy.toml` also grants: test code.
//!
//! Convention-bound (v0, documented limitation): this only recognises the
//! inline `#[cfg(test)] mod tests { ... }` / `#[cfg(test)] fn ... { ... }`
//! shape used throughout this workspace (`CLAUDE.md` "50 tests/module").
//! An external `#[cfg(test)] mod tests;` pointing at a separate file is not
//! resolved here (that separate file is still scanned as ordinary source);
//! callers who use that shape should route it through the normal `tests/`
//! directory convention instead, which `ll-gate` does not specially exempt.

/// Returns, for each 0-indexed line of `masked_source`, whether that line
/// falls inside a `#[cfg(test)]`-attributed brace block.
#[must_use]
pub fn test_context_lines(masked_source: &str) -> Vec<bool> {
    let lines: Vec<&str> = masked_source.split('\n').collect();
    let mut result = vec![false; lines.len()];
    let mut depth: i64 = 0;
    let mut test_block_depth: Option<i64> = None;
    let mut pending_cfg_test = false;

    for (idx, line) in lines.iter().enumerate() {
        let mut line_in_test = test_block_depth.is_some();
        if line.contains("#[cfg(test)]") {
            pending_cfg_test = true;
        }
        for ch in line.chars() {
            match ch {
                '{' => {
                    if pending_cfg_test && test_block_depth.is_none() {
                        test_block_depth = Some(depth);
                        line_in_test = true;
                        pending_cfg_test = false;
                    }
                    depth += 1;
                }
                '}' => {
                    depth -= 1;
                    if let Some(test_depth) = test_block_depth {
                        if depth <= test_depth {
                            test_block_depth = None;
                        }
                    }
                }
                ';' => {
                    // A `#[cfg(test)]`-attributed item that ends in a bare
                    // semicolon (e.g. `#[cfg(test)] mod tests;`, `#[cfg(test)]
                    // use x;`) never opens a block on this file's text at
                    // all — stop treating later, unrelated braces as test
                    // context.
                    pending_cfg_test = false;
                }
                _ => {}
            }
        }
        result[idx] = line_in_test;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::test_context_lines;

    #[test]
    fn marks_no_lines_when_no_cfg_test_present() {
        let src = "fn a() {}\nfn b() {}\n";
        assert!(test_context_lines(src).iter().all(|b| !*b));
    }

    #[test]
    fn marks_inline_test_module_block() {
        let src = "\
fn prod() {}
#[cfg(test)]
mod tests {
    fn t() { assert!(true); }
}
fn after() {}
";
        let flags = test_context_lines(src);
        // line 0: fn prod() {}            -> false
        // line 1: #[cfg(test)]            -> false (attribute line itself)
        // line 2: mod tests {              -> true
        // line 3: fn t() { .. }            -> true
        // line 4: }                        -> true (closes the module)
        // line 5: fn after() {}            -> false
        assert!(!flags[0]);
        assert!(!flags[1]);
        assert!(flags[2]);
        assert!(flags[3]);
        assert!(flags[4]);
        assert!(!flags[5]);
    }

    #[test]
    fn marks_single_line_cfg_test_module() {
        let src = "#[cfg(test)] mod tests { fn t() { assert!(true); } }";
        let flags = test_context_lines(src);
        assert!(flags[0]);
    }

    #[test]
    fn handles_multiple_separate_test_blocks() {
        let src = "\
fn a() {}
#[cfg(test)]
mod tests_a {
    fn one() {}
}
fn b() {}
#[cfg(test)]
mod tests_b {
    fn two() {}
}
fn c() {}
";
        let flags = test_context_lines(src);
        assert!(!flags[0]);
        assert!(flags[2]);
        assert!(flags[3]);
        assert!(flags[4]);
        assert!(!flags[5]);
        assert!(flags[7]);
        assert!(flags[8]);
        assert!(flags[9]);
        assert!(!flags[10]);
    }

    #[test]
    fn handles_nested_braces_inside_test_module() {
        let src = "\
#[cfg(test)]
mod tests {
    mod nested {
        fn deep() {
            if true {
                let _x = 1;
            }
        }
    }
}
fn after() {}
";
        let flags = test_context_lines(src);
        for line in &flags[1..9] {
            assert!(*line, "expected every line inside the module to be test-context");
        }
        assert!(!flags[10]);
    }

    #[test]
    fn external_module_declaration_does_not_leak_into_later_code() {
        let src = "\
#[cfg(test)]
mod tests;
fn later() {
    let x = 1;
}
";
        let flags = test_context_lines(src);
        assert!(!flags[0]);
        assert!(!flags[1]);
        assert!(!flags[2]);
        assert!(!flags[3]);
    }

    #[test]
    fn stacked_attributes_before_module_still_detected() {
        let src = "\
#[cfg(test)]
#[allow(clippy::items_after_statements)]
mod tests {
    fn t() {}
}
";
        let flags = test_context_lines(src);
        assert!(flags[2]);
        assert!(flags[3]);
        assert!(flags[4]);
    }

    #[test]
    fn empty_source_returns_empty_vec_of_one_false_line() {
        let flags = test_context_lines("");
        assert_eq!(flags.len(), 1);
        assert!(!flags[0]);
    }

    #[test]
    fn cfg_test_fn_without_mod_wrapper_is_detected() {
        let src = "\
fn prod() {}
#[cfg(test)]
fn only_test_target() {
    assert!(true);
}
";
        let flags = test_context_lines(src);
        assert!(!flags[0]);
        assert!(flags[2]);
        assert!(flags[3]);
    }
}
