//! `ll-router::adapter` — T7.2 (`SPEC_p6-p8-completion-and-seal_LL20260707.md`
//! §2 P7-1): the single provider-adapter trait (F4 one-trait contract) so a
//! new provider (anthropic/openai/google/xai/local) is exactly one impl.
//!
//! # Shape only, no transport
//!
//! [`ProviderAdapter::build_request`] returns a [`RequestShape`] — plain
//! data describing what WOULD be sent (model id, provider family, an
//! illustrative endpoint hint, the prompt, an optional secret reference).
//! Nothing in this module ever opens a socket or makes an HTTP call: the
//! actual network transport is a distinct, later seam (a daemon-edge
//! `Transport` trait this crate does not define at this build phase — see
//! `SPEC_p6-p8-completion-and-seal_LL20260707.md` §2's "no live HTTP
//! anywhere, everything offline-testable" requirement). Every test in this
//! module runs fully offline.
//!
//! # Secrets law
//!
//! Provider API keys are referenced by **environment variable name only**
//! ([`ProviderAdapter::secret_env_var`]). [`SecretHandle`] stores that name
//! and resolves the actual value lazily, only when [`SecretHandle::resolve`]
//! is called (meant to happen at the daemon edge, immediately before a real
//! request is built) — never eagerly, never at adapter-construction time.
//! Both [`SecretHandle`] and the [`SecretValue`] it resolves to redact their
//! [`std::fmt::Debug`] and [`std::fmt::Display`] output unconditionally (see
//! `tests::secret_handle_debug_never_leaks_the_env_var_name_as_a_value` and
//! the sibling `secret_value_*` tests) — a secret value can never appear in
//! a log line, a receipt, or an error string produced by formatting either
//! type.

use std::env;
use std::fmt;

use thiserror::Error;

use crate::registry::ProviderFamily;

/// An opaque handle to a secret: stores only the **environment variable
/// name** it will be resolved from, never the value itself. Construct one
/// per [`ProviderAdapter::secret_env_var`] result; call [`Self::resolve`]
/// only at the point a real request is about to be sent.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretHandle {
    env_var_name: String,
}

impl SecretHandle {
    /// Builds a handle naming `env_var_name` as the environment variable a
    /// secret value will later be resolved from. Does not read the
    /// environment — resolution is always a separate, explicit step (see
    /// [`Self::resolve`]).
    #[must_use]
    pub fn new(env_var_name: impl Into<String>) -> Self {
        Self {
            env_var_name: env_var_name.into(),
        }
    }

    /// Returns the environment variable name this handle will resolve from
    /// (never the secret value — the name itself is not sensitive).
    #[must_use]
    pub fn env_var_name(&self) -> &str {
        &self.env_var_name
    }

    /// Resolves the secret value from the process environment, right now.
    /// Callers should invoke this as late as possible (immediately before
    /// building a real, live request), never eagerly at adapter-construction
    /// time.
    ///
    /// # Errors
    ///
    /// Returns [`AdapterError::SecretNotSet`] if the named environment
    /// variable is unset, or [`AdapterError::SecretNotUtf8`] if it is set
    /// but is not valid UTF-8.
    pub fn resolve(&self) -> Result<SecretValue, AdapterError> {
        match env::var(&self.env_var_name) {
            Ok(value) => Ok(SecretValue(value)),
            Err(env::VarError::NotPresent) => Err(AdapterError::SecretNotSet(self.env_var_name.clone())),
            Err(env::VarError::NotUnicode(_)) => Err(AdapterError::SecretNotUtf8(self.env_var_name.clone())),
        }
    }
}

impl fmt::Debug for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretHandle")
            .field("env_var_name", &self.env_var_name)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretHandle(env={}, value=<redacted>)", self.env_var_name)
    }
}

/// A resolved secret value. Exposed only through [`Self::expose`] — a name
/// deliberately chosen to make every read site visually conspicuous.
/// [`std::fmt::Debug`]/[`std::fmt::Display`] always redact, regardless of
/// what the underlying value is.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    /// Returns the raw secret value. Named `expose` (not `as_str`/`value`)
    /// deliberately, so every call site reads as a visible, greppable
    /// admission that a real secret is about to leave this type's
    /// protection — never format this return value into a log, receipt, or
    /// error string.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretValue(<redacted>)")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted>")
    }
}

/// A built request's shape — plain data, never transmitted by this crate.
/// See the module docs' "shape only, no transport" section.
#[derive(Debug, Clone, PartialEq)]
pub struct RequestShape {
    /// The model id the request targets.
    pub model_id: String,
    /// The provider family the request targets.
    pub provider_family: ProviderFamily,
    /// An illustrative endpoint description (never dialed by this crate).
    pub endpoint_hint: String,
    /// The verbatim prompt/payload text the caller supplied.
    pub prompt: String,
    /// The secret reference this request would authenticate with, if the
    /// provider family requires one (`None` for [`ProviderFamily::Local`]).
    pub secret_ref: Option<SecretHandle>,
}

/// Errors from provider-adapter secret resolution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AdapterError {
    /// The named environment variable was not set.
    #[error("environment variable '{0}' is not set")]
    SecretNotSet(String),
    /// The named environment variable was set but not valid UTF-8.
    #[error("environment variable '{0}' is set but is not valid UTF-8")]
    SecretNotUtf8(String),
}

/// The single provider-adapter contract (F4 one-trait contract): a new
/// provider is exactly one `impl` of this trait, never a new branch bolted
/// onto an existing one.
pub trait ProviderAdapter {
    /// Returns this adapter's model id.
    fn identity(&self) -> &str;

    /// Returns this adapter's provider family.
    fn family(&self) -> ProviderFamily;

    /// Returns the environment variable name this adapter's secret would be
    /// resolved from, or `None` if this provider family requires no secret
    /// (e.g. [`ProviderFamily::Local`]).
    fn secret_env_var(&self) -> Option<&str>;

    /// Builds this adapter's [`SecretHandle`] from [`Self::secret_env_var`],
    /// or `None` if this provider requires no secret.
    fn secret_handle(&self) -> Option<SecretHandle> {
        self.secret_env_var().map(SecretHandle::new)
    }

    /// Builds a [`RequestShape`] for `prompt` — data only, never sent.
    fn build_request(&self, prompt: &str) -> RequestShape;
}

/// The Anthropic (Claude family) adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnthropicAdapter {
    model_id: String,
}

impl AnthropicAdapter {
    /// Builds an adapter for `model_id`.
    #[must_use]
    pub fn new(model_id: impl Into<String>) -> Self {
        Self { model_id: model_id.into() }
    }
}

impl ProviderAdapter for AnthropicAdapter {
    fn identity(&self) -> &str {
        &self.model_id
    }

    fn family(&self) -> ProviderFamily {
        ProviderFamily::Anthropic
    }

    fn secret_env_var(&self) -> Option<&str> {
        Some("ANTHROPIC_API_KEY")
    }

    fn build_request(&self, prompt: &str) -> RequestShape {
        RequestShape {
            model_id: self.model_id.clone(),
            provider_family: self.family(),
            endpoint_hint: "https://api.anthropic.com/v1/messages".to_string(),
            prompt: prompt.to_string(),
            secret_ref: self.secret_handle(),
        }
    }
}

/// The `OpenAI` (GPT family) adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenAiAdapter {
    model_id: String,
}

impl OpenAiAdapter {
    /// Builds an adapter for `model_id`.
    #[must_use]
    pub fn new(model_id: impl Into<String>) -> Self {
        Self { model_id: model_id.into() }
    }
}

impl ProviderAdapter for OpenAiAdapter {
    fn identity(&self) -> &str {
        &self.model_id
    }

    fn family(&self) -> ProviderFamily {
        ProviderFamily::OpenAi
    }

    fn secret_env_var(&self) -> Option<&str> {
        Some("OPENAI_API_KEY")
    }

    fn build_request(&self, prompt: &str) -> RequestShape {
        RequestShape {
            model_id: self.model_id.clone(),
            provider_family: self.family(),
            endpoint_hint: "https://api.openai.com/v1/chat/completions".to_string(),
            prompt: prompt.to_string(),
            secret_ref: self.secret_handle(),
        }
    }
}

/// The Google (Gemini family) adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleAdapter {
    model_id: String,
}

impl GoogleAdapter {
    /// Builds an adapter for `model_id`.
    #[must_use]
    pub fn new(model_id: impl Into<String>) -> Self {
        Self { model_id: model_id.into() }
    }
}

impl ProviderAdapter for GoogleAdapter {
    fn identity(&self) -> &str {
        &self.model_id
    }

    fn family(&self) -> ProviderFamily {
        ProviderFamily::Google
    }

    fn secret_env_var(&self) -> Option<&str> {
        Some("GOOGLE_API_KEY")
    }

    fn build_request(&self, prompt: &str) -> RequestShape {
        RequestShape {
            model_id: self.model_id.clone(),
            provider_family: self.family(),
            endpoint_hint: "https://generativelanguage.googleapis.com/v1beta/models".to_string(),
            prompt: prompt.to_string(),
            secret_ref: self.secret_handle(),
        }
    }
}

/// The `xAI` (Grok family) adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XaiAdapter {
    model_id: String,
}

impl XaiAdapter {
    /// Builds an adapter for `model_id`.
    #[must_use]
    pub fn new(model_id: impl Into<String>) -> Self {
        Self { model_id: model_id.into() }
    }
}

impl ProviderAdapter for XaiAdapter {
    fn identity(&self) -> &str {
        &self.model_id
    }

    fn family(&self) -> ProviderFamily {
        ProviderFamily::Xai
    }

    fn secret_env_var(&self) -> Option<&str> {
        Some("XAI_API_KEY")
    }

    fn build_request(&self, prompt: &str) -> RequestShape {
        RequestShape {
            model_id: self.model_id.clone(),
            provider_family: self.family(),
            endpoint_hint: "https://api.x.ai/v1/chat/completions".to_string(),
            prompt: prompt.to_string(),
            secret_ref: self.secret_handle(),
        }
    }
}

/// The local/self-hosted-model adapter — no cloud provider, no secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAdapter {
    model_id: String,
}

impl LocalAdapter {
    /// Builds an adapter for `model_id`.
    #[must_use]
    pub fn new(model_id: impl Into<String>) -> Self {
        Self { model_id: model_id.into() }
    }
}

impl ProviderAdapter for LocalAdapter {
    fn identity(&self) -> &str {
        &self.model_id
    }

    fn family(&self) -> ProviderFamily {
        ProviderFamily::Local
    }

    fn secret_env_var(&self) -> Option<&str> {
        None
    }

    fn build_request(&self, prompt: &str) -> RequestShape {
        RequestShape {
            model_id: self.model_id.clone(),
            provider_family: self.family(),
            endpoint_hint: "http://127.0.0.1:11434/api/generate".to_string(),
            prompt: prompt.to_string(),
            secret_ref: self.secret_handle(),
        }
    }
}

/// Builds the standard [`ProviderAdapter`] impl for `family`/`model_id` —
/// the "one trait, one impl per provider" contract expressed as a factory:
/// adding a sixth provider means adding one arm here and one new `impl`,
/// never touching [`ProviderAdapter`] itself.
#[must_use]
pub fn adapter_for(family: ProviderFamily, model_id: impl Into<String>) -> Box<dyn ProviderAdapter> {
    let model_id = model_id.into();
    match family {
        ProviderFamily::Anthropic => Box::new(AnthropicAdapter::new(model_id)),
        ProviderFamily::OpenAi => Box::new(OpenAiAdapter::new(model_id)),
        ProviderFamily::Google => Box::new(GoogleAdapter::new(model_id)),
        ProviderFamily::Xai => Box::new(XaiAdapter::new(model_id)),
        ProviderFamily::Local => Box::new(LocalAdapter::new(model_id)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        adapter_for, AdapterError, AnthropicAdapter, GoogleAdapter, LocalAdapter, OpenAiAdapter, ProviderAdapter,
        SecretHandle, XaiAdapter,
    };
    use crate::registry::ProviderFamily;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A unique-per-call env var name, so parallel `#[test]` threads mutating
    /// the process environment never collide with each other.
    fn unique_env_var_name(label: &str) -> String {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        format!("LL_ROUTER_ADAPTER_TEST_{label}_{n}_{}", std::process::id())
    }

    // ---- AnthropicAdapter ---------------------------------------------------

    #[test]
    fn anthropic_identity_is_the_model_id() {
        assert_eq!(AnthropicAdapter::new("claude-x").identity(), "claude-x");
    }

    #[test]
    fn anthropic_family_is_anthropic() {
        assert_eq!(AnthropicAdapter::new("claude-x").family(), ProviderFamily::Anthropic);
    }

    #[test]
    fn anthropic_secret_env_var_is_anthropic_api_key() {
        assert_eq!(AnthropicAdapter::new("claude-x").secret_env_var(), Some("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn anthropic_build_request_carries_the_model_id() {
        let request = AnthropicAdapter::new("claude-x").build_request("hello");
        assert_eq!(request.model_id, "claude-x");
        assert_eq!(request.provider_family, ProviderFamily::Anthropic);
        assert_eq!(request.prompt, "hello");
    }

    #[test]
    fn anthropic_build_request_has_a_secret_ref() {
        let request = AnthropicAdapter::new("claude-x").build_request("hello");
        assert!(request.secret_ref.is_some());
    }

    #[test]
    fn anthropic_build_request_endpoint_hint_names_anthropic() {
        let request = AnthropicAdapter::new("claude-x").build_request("hello");
        assert!(request.endpoint_hint.contains("anthropic"));
    }

    // ---- OpenAiAdapter --------------------------------------------------------

    #[test]
    fn openai_identity_is_the_model_id() {
        assert_eq!(OpenAiAdapter::new("gpt-x").identity(), "gpt-x");
    }

    #[test]
    fn openai_family_is_openai() {
        assert_eq!(OpenAiAdapter::new("gpt-x").family(), ProviderFamily::OpenAi);
    }

    #[test]
    fn openai_secret_env_var_is_openai_api_key() {
        assert_eq!(OpenAiAdapter::new("gpt-x").secret_env_var(), Some("OPENAI_API_KEY"));
    }

    #[test]
    fn openai_build_request_endpoint_hint_names_openai() {
        let request = OpenAiAdapter::new("gpt-x").build_request("hello");
        assert!(request.endpoint_hint.contains("openai"));
    }

    #[test]
    fn openai_build_request_has_a_secret_ref() {
        assert!(OpenAiAdapter::new("gpt-x").build_request("hi").secret_ref.is_some());
    }

    // ---- GoogleAdapter -------------------------------------------------------

    #[test]
    fn google_identity_is_the_model_id() {
        assert_eq!(GoogleAdapter::new("gemini-x").identity(), "gemini-x");
    }

    #[test]
    fn google_family_is_google() {
        assert_eq!(GoogleAdapter::new("gemini-x").family(), ProviderFamily::Google);
    }

    #[test]
    fn google_secret_env_var_is_google_api_key() {
        assert_eq!(GoogleAdapter::new("gemini-x").secret_env_var(), Some("GOOGLE_API_KEY"));
    }

    #[test]
    fn google_build_request_endpoint_hint_names_google() {
        let request = GoogleAdapter::new("gemini-x").build_request("hello");
        assert!(request.endpoint_hint.contains("googleapis"));
    }

    #[test]
    fn google_build_request_has_a_secret_ref() {
        assert!(GoogleAdapter::new("gemini-x").build_request("hi").secret_ref.is_some());
    }

    // ---- XaiAdapter -----------------------------------------------------------

    #[test]
    fn xai_identity_is_the_model_id() {
        assert_eq!(XaiAdapter::new("grok-x").identity(), "grok-x");
    }

    #[test]
    fn xai_family_is_xai() {
        assert_eq!(XaiAdapter::new("grok-x").family(), ProviderFamily::Xai);
    }

    #[test]
    fn xai_secret_env_var_is_xai_api_key() {
        assert_eq!(XaiAdapter::new("grok-x").secret_env_var(), Some("XAI_API_KEY"));
    }

    #[test]
    fn xai_build_request_endpoint_hint_names_x_ai() {
        let request = XaiAdapter::new("grok-x").build_request("hello");
        assert!(request.endpoint_hint.contains("x.ai"));
    }

    #[test]
    fn xai_build_request_has_a_secret_ref() {
        assert!(XaiAdapter::new("grok-x").build_request("hi").secret_ref.is_some());
    }

    // ---- LocalAdapter ---------------------------------------------------------

    #[test]
    fn local_identity_is_the_model_id() {
        assert_eq!(LocalAdapter::new("llama-x").identity(), "llama-x");
    }

    #[test]
    fn local_family_is_local() {
        assert_eq!(LocalAdapter::new("llama-x").family(), ProviderFamily::Local);
    }

    #[test]
    fn local_secret_env_var_is_none() {
        assert_eq!(LocalAdapter::new("llama-x").secret_env_var(), None);
    }

    #[test]
    fn local_build_request_has_no_secret_ref() {
        let request = LocalAdapter::new("llama-x").build_request("hello");
        assert!(request.secret_ref.is_none());
    }

    #[test]
    fn local_build_request_endpoint_hint_is_loopback() {
        let request = LocalAdapter::new("llama-x").build_request("hello");
        assert!(request.endpoint_hint.contains("127.0.0.1"));
    }

    // ---- adapter_for factory ----------------------------------------------------

    #[test]
    fn adapter_for_every_family_reports_the_matching_family() {
        for family in ProviderFamily::ALL {
            let adapter = adapter_for(family, "some-model");
            assert_eq!(adapter.family(), family, "family={family}");
        }
    }

    #[test]
    fn adapter_for_every_family_carries_the_model_id() {
        for family in ProviderFamily::ALL {
            let adapter = adapter_for(family, "carried-id");
            assert_eq!(adapter.identity(), "carried-id", "family={family}");
        }
    }

    #[test]
    fn adapter_for_local_has_no_secret_env_var() {
        assert_eq!(adapter_for(ProviderFamily::Local, "m").secret_env_var(), None);
    }

    #[test]
    fn adapter_for_every_non_local_family_has_a_secret_env_var() {
        for family in [ProviderFamily::Anthropic, ProviderFamily::OpenAi, ProviderFamily::Google, ProviderFamily::Xai] {
            assert!(adapter_for(family, "m").secret_env_var().is_some(), "family={family}");
        }
    }

    #[test]
    fn adapter_for_produces_distinct_endpoint_hints_per_family() {
        let mut hints: Vec<String> = ProviderFamily::ALL.iter().map(|&family| adapter_for(family, "m").build_request("p").endpoint_hint).collect();
        let before = hints.len();
        hints.sort();
        hints.dedup();
        assert_eq!(hints.len(), before, "every provider family must have a distinct endpoint hint");
    }

    // ---- SecretHandle / SecretValue: redaction -----------------------------

    #[test]
    fn secret_handle_env_var_name_roundtrips() {
        let handle = SecretHandle::new("MY_TOKEN");
        assert_eq!(handle.env_var_name(), "MY_TOKEN");
    }

    #[test]
    fn secret_handle_resolve_fails_when_env_var_is_unset() {
        let name = unique_env_var_name("unset");
        std::env::remove_var(&name);
        let handle = SecretHandle::new(&name);
        let err = handle.resolve().expect_err("must fail");
        assert_eq!(err, AdapterError::SecretNotSet(name));
    }

    #[test]
    fn secret_handle_resolve_succeeds_when_env_var_is_set() {
        let name = unique_env_var_name("set");
        std::env::set_var(&name, "super-secret-value-123");
        let handle = SecretHandle::new(&name);
        let resolved = handle.resolve().expect("resolves");
        assert_eq!(resolved.expose(), "super-secret-value-123");
        std::env::remove_var(&name);
    }

    #[test]
    fn secret_handle_debug_never_leaks_a_resolved_secret_value() {
        let name = unique_env_var_name("debug-leak-check");
        let secret_marker = "MARKER-VALUE-SHOULD-NEVER-APPEAR-IN-DEBUG";
        std::env::set_var(&name, secret_marker);
        let handle = SecretHandle::new(&name);
        let debug_text = format!("{handle:?}");
        assert!(!debug_text.contains(secret_marker), "debug output leaked the secret: {debug_text}");
        std::env::remove_var(&name);
    }

    #[test]
    fn secret_handle_display_never_leaks_a_resolved_secret_value() {
        let name = unique_env_var_name("display-leak-check");
        let secret_marker = "MARKER-VALUE-SHOULD-NEVER-APPEAR-IN-DISPLAY";
        std::env::set_var(&name, secret_marker);
        let handle = SecretHandle::new(&name);
        let display_text = format!("{handle}");
        assert!(!display_text.contains(secret_marker), "display output leaked the secret: {display_text}");
        std::env::remove_var(&name);
    }

    #[test]
    fn secret_handle_debug_still_names_the_env_var() {
        let handle = SecretHandle::new("SOME_ENV_VAR_NAME");
        assert!(format!("{handle:?}").contains("SOME_ENV_VAR_NAME"));
    }

    #[test]
    fn secret_value_debug_never_leaks_the_underlying_string() {
        let name = unique_env_var_name("value-debug-leak-check");
        let secret_marker = "MARKER-FOR-SECRET-VALUE-DEBUG";
        std::env::set_var(&name, secret_marker);
        let resolved = SecretHandle::new(&name).resolve().expect("resolves");
        let debug_text = format!("{resolved:?}");
        assert!(!debug_text.contains(secret_marker), "SecretValue Debug leaked: {debug_text}");
        std::env::remove_var(&name);
    }

    #[test]
    fn secret_value_display_never_leaks_the_underlying_string() {
        let name = unique_env_var_name("value-display-leak-check");
        let secret_marker = "MARKER-FOR-SECRET-VALUE-DISPLAY";
        std::env::set_var(&name, secret_marker);
        let resolved = SecretHandle::new(&name).resolve().expect("resolves");
        let display_text = format!("{resolved}");
        assert!(!display_text.contains(secret_marker), "SecretValue Display leaked: {display_text}");
        std::env::remove_var(&name);
    }

    #[test]
    fn secret_value_expose_returns_the_real_value() {
        let name = unique_env_var_name("expose-check");
        std::env::set_var(&name, "the-real-value");
        let resolved = SecretHandle::new(&name).resolve().expect("resolves");
        assert_eq!(resolved.expose(), "the-real-value");
        std::env::remove_var(&name);
    }

    #[test]
    fn secret_handle_never_reads_the_environment_until_resolve_is_called() {
        // Constructing a handle for a variable that happens to be unset must
        // not itself fail or panic -- only `resolve()` touches the
        // environment.
        let name = unique_env_var_name("lazy-check");
        std::env::remove_var(&name);
        let handle = SecretHandle::new(&name);
        assert_eq!(handle.env_var_name(), name);
    }

    #[test]
    fn secret_handle_clone_is_independent_and_equal() {
        let handle = SecretHandle::new("CLONE_ME");
        let cloned = handle.clone();
        assert_eq!(handle, cloned);
    }

    #[test]
    fn adapter_error_secret_not_set_message_includes_the_var_name() {
        assert!(AdapterError::SecretNotSet("X_VAR".to_string()).to_string().contains("X_VAR"));
    }

    #[test]
    fn adapter_error_secret_not_utf8_message_includes_the_var_name() {
        assert!(AdapterError::SecretNotUtf8("Y_VAR".to_string()).to_string().contains("Y_VAR"));
    }

    #[test]
    fn adapter_error_variants_are_distinguishable() {
        assert_ne!(AdapterError::SecretNotSet("a".to_string()), AdapterError::SecretNotUtf8("a".to_string()));
    }

    // ---- prompt is carried verbatim, every provider -------------------------

    #[test]
    fn anthropic_build_request_prompt_is_carried_verbatim() {
        let request = AnthropicAdapter::new("claude-x").build_request("explain this diff");
        assert_eq!(request.prompt, "explain this diff");
    }

    #[test]
    fn openai_build_request_prompt_is_carried_verbatim() {
        let request = OpenAiAdapter::new("gpt-x").build_request("write a test");
        assert_eq!(request.prompt, "write a test");
    }

    #[test]
    fn google_build_request_prompt_is_carried_verbatim() {
        let request = GoogleAdapter::new("gemini-x").build_request("summarize the graph");
        assert_eq!(request.prompt, "summarize the graph");
    }

    #[test]
    fn xai_build_request_prompt_is_carried_verbatim() {
        let request = XaiAdapter::new("grok-x").build_request("debug this shell script");
        assert_eq!(request.prompt, "debug this shell script");
    }

    #[test]
    fn local_build_request_prompt_is_carried_verbatim() {
        let request = LocalAdapter::new("llama-x").build_request("stay entirely offline");
        assert_eq!(request.prompt, "stay entirely offline");
    }

    #[test]
    fn build_request_with_an_empty_prompt_does_not_panic() {
        let request = AnthropicAdapter::new("claude-x").build_request("");
        assert_eq!(request.prompt, "");
    }

    // ---- RequestShape: end-to-end secret redaction --------------------------

    #[test]
    fn request_shape_debug_never_leaks_a_resolved_secret_even_when_present_in_env() {
        let name = unique_env_var_name("request-shape-leak-check");
        let marker = "REQUEST-SHAPE-MARKER-SHOULD-NEVER-LEAK";
        std::env::set_var(&name, marker);
        let request = super::RequestShape {
            model_id: "m".to_string(),
            provider_family: ProviderFamily::Anthropic,
            endpoint_hint: "https://example.invalid".to_string(),
            prompt: "hello".to_string(),
            secret_ref: Some(SecretHandle::new(&name)),
        };
        let debug_text = format!("{request:?}");
        assert!(!debug_text.contains(marker), "RequestShape Debug leaked the secret: {debug_text}");
        std::env::remove_var(&name);
    }

    #[test]
    fn request_shape_equality_is_structural() {
        let a = super::RequestShape {
            model_id: "m".to_string(),
            provider_family: ProviderFamily::Local,
            endpoint_hint: "e".to_string(),
            prompt: "p".to_string(),
            secret_ref: None,
        };
        let b = super::RequestShape {
            model_id: "m".to_string(),
            provider_family: ProviderFamily::Local,
            endpoint_hint: "e".to_string(),
            prompt: "p".to_string(),
            secret_ref: None,
        };
        assert_eq!(a, b);
    }

    #[test]
    fn request_shape_clone_is_independent_and_equal() {
        let original = AnthropicAdapter::new("claude-x").build_request("hi");
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    // ---- misc edge cases --------------------------------------------------

    #[test]
    fn adapter_for_preserves_a_model_id_containing_punctuation() {
        let adapter = adapter_for(ProviderFamily::Anthropic, "claude-3.5-sonnet-v2:20260101");
        assert_eq!(adapter.identity(), "claude-3.5-sonnet-v2:20260101");
    }

    #[test]
    fn secret_handle_with_an_empty_env_var_name_never_panics_on_resolve() {
        let handle = SecretHandle::new("");
        // An empty env var name is never a valid, set variable on any
        // reasonable platform; this must degrade to an honest error, never
        // panic.
        assert!(handle.resolve().is_err());
    }

    #[test]
    fn secret_handle_new_accepts_a_string_owned_argument_too() {
        let owned = String::from("OWNED_NAME");
        let handle = SecretHandle::new(owned);
        assert_eq!(handle.env_var_name(), "OWNED_NAME");
    }

    #[test]
    fn adapter_for_every_family_build_request_never_panics_on_a_long_prompt() {
        let long_prompt = "x".repeat(10_000);
        for family in ProviderFamily::ALL {
            let request = adapter_for(family, "m").build_request(&long_prompt);
            assert_eq!(request.prompt.len(), 10_000, "family={family}");
        }
    }
}
