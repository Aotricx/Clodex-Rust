//! Port of Go package `internal/oauth`: the ChatGPT OAuth protocol (authorization code with
//! PKCE, refresh, and device code) and the interactive browser login.

mod login;
#[cfg(test)]
mod test_support;

use std::fmt;
use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::crypto::{fill_random, sha256};
use crate::encoding::RAW_URL_ENCODING;
use crate::http::{self, Url, body_error_kind};
use crate::json::{self, Value};
use crate::redact;
use crate::util::{Cancel, Values, format_duration, go_quote, query_escape};

pub use login::{DEFAULT_CALLBACK_PORT, FALLBACK_CALLBACK_PORT, Opener, open_browser};

pub const DEFAULT_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const DEFAULT_ISSUER: &str = "https://auth.openai.com";
pub const SCOPES: &str =
    "openid profile email offline_access api.connectors.read api.connectors.invoke";
pub const DEVICE_VERIFICATION_URI: &str = "https://auth.openai.com/codex/device";
const DEFAULT_ORIGINATOR: &str = "codex_cli_rs";
const DEFAULT_DEVICE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const MAX_ERROR_BODY_BYTES: usize = 4096;
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// `http` may report a deadline this much early.
const DEADLINE_SLACK: Duration = Duration::from_millis(5);

/// Boxed error used for caller-supplied failures (browser openers).
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

/// Issued tokens. Absent fields are empty (or zero), as in Go.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenSet {
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
    pub account_id: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCode {
    pub verification_uri: String,
    pub user_code: String,
    pub device_auth_id: String,
    pub interval: Duration,
}

/// Entropy source override (Go `Client.Random`).
pub type RandomSource = Arc<Mutex<dyn Read + Send>>;
/// Clock override (Go `Client.Now`).
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;
/// Sleep override (Go `Client.Sleep`).
pub type Sleeper = Arc<dyn Fn(&Cancel, Duration) -> Result<(), OAuthError> + Send + Sync>;

/// The OAuth client. Empty, zero and `None` settings select the defaults.
#[derive(Clone, Default)]
pub struct Client {
    pub issuer: String,
    pub client_id: String,
    /// `None`: the shared transport with a 30-second limit per request.
    pub http_client: Option<http::Client>,
    pub random: Option<RandomSource>,
    pub now: Option<Clock>,
    pub sleep: Option<Sleeper>,
    pub device_timeout: Duration,
    pub callback_ports: Vec<u16>,
}

/// A non-2xx response; `body` is already redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub status_code: u16,
    pub retry_after: String,
    pub body: String,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "oauth endpoint returned HTTP {}", self.status_code)?;
        if !self.body.is_empty() {
            write!(f, ": {}", self.body)?;
        }
        Ok(())
    }
}

impl std::error::Error for HttpError {}

/// An `error` parameter delivered to the login callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthCallbackError {
    pub code: String,
    pub description: String,
}

impl fmt::Display for OAuthCallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OAuth callback error: {}", redact::text(&self.code))?;
        let description = redact::text(&self.description);
        if !description.is_empty() {
            write!(f, ": {description}")?;
        }
        Ok(())
    }
}

impl std::error::Error for OAuthCallbackError {}

#[derive(Debug)]
pub enum OAuthError {
    Http(HttpError),
    Callback(OAuthCallbackError),
    /// The caller's [`Cancel`] fired (Go `context.Canceled`).
    Canceled,
    /// Device polling ran out of time (wraps Go `context.DeadlineExceeded`).
    DeviceTimeout(Duration),
    /// The network or the per-request limit timed out (matches Go `context.DeadlineExceeded`).
    Timeout(String),
    /// The browser opener failed.
    OpenBrowser(BoxError),
    /// The login's authorization-code exchange failed.
    Exchange(Box<OAuthError>),
    Message(String),
}

impl OAuthError {
    fn message(text: impl Into<String>) -> Self {
        OAuthError::Message(text.into())
    }

    fn innermost(&self) -> &OAuthError {
        match self {
            OAuthError::Exchange(inner) => inner.innermost(),
            other => other,
        }
    }

    /// Go `errors.As(err, **HTTPError)`.
    pub fn http_error(&self) -> Option<&HttpError> {
        match self.innermost() {
            OAuthError::Http(error) => Some(error),
            _ => None,
        }
    }

    /// Go `errors.Is(err, context.Canceled)`.
    pub fn is_canceled(&self) -> bool {
        matches!(self.innermost(), OAuthError::Canceled)
    }

    /// Go `errors.Is(err, context.DeadlineExceeded)`.
    pub fn is_deadline_exceeded(&self) -> bool {
        matches!(
            self.innermost(),
            OAuthError::DeviceTimeout(_) | OAuthError::Timeout(_)
        )
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OAuthError::Http(error) => error.fmt(f),
            OAuthError::Callback(error) => error.fmt(f),
            OAuthError::Canceled => f.write_str("context canceled"),
            OAuthError::DeviceTimeout(timeout) => write!(
                f,
                "device auth timed out after {}: context deadline exceeded",
                format_duration(*timeout)
            ),
            OAuthError::OpenBrowser(error) => write!(f, "open browser: {error}"),
            OAuthError::Exchange(error) => {
                write!(f, "exchange OAuth authorization code: {error}")
            }
            OAuthError::Timeout(text) | OAuthError::Message(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for OAuthError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            OAuthError::Http(error) => Some(error),
            OAuthError::Callback(error) => Some(error),
            OAuthError::OpenBrowser(error) => Some(error.as_ref()),
            OAuthError::Exchange(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// A caller's cancellation plus an optional deadline (Go `context.Context`).
#[derive(Clone, Copy)]
struct Context<'a> {
    cancel: &'a Cancel,
    /// The instant and the configured timeout it came from.
    deadline: Option<(Instant, Duration)>,
}

impl<'a> Context<'a> {
    fn new(cancel: &'a Cancel) -> Self {
        Context {
            cancel,
            deadline: None,
        }
    }

    /// Go `context.Cause(ctx)`.
    fn check(&self) -> Result<(), OAuthError> {
        if self.cancel.is_cancelled() {
            return Err(OAuthError::Canceled);
        }
        match self.deadline {
            Some((at, timeout)) if Instant::now() + DEADLINE_SLACK >= at => {
                Err(OAuthError::DeviceTimeout(timeout))
            }
            _ => Ok(()),
        }
    }
}

/// Go `io.ReadFull` from the override, or the OS CSPRNG.
fn read_random(random: Option<&RandomSource>, buffer: &mut [u8]) -> Result<(), String> {
    let Some(random) = random else {
        fill_random(buffer);
        return Ok(());
    };
    let mut random = random.lock().unwrap_or_else(|error| error.into_inner());
    let mut filled = 0;
    while filled < buffer.len() {
        match random.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Err("EOF".to_owned()),
            Ok(0) => return Err("unexpected EOF".to_owned()),
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(())
}

/// Generates a PKCE pair from 64 random bytes (`None`: the OS CSPRNG).
pub fn generate_pkce(random: Option<&RandomSource>) -> Result<Pkce, OAuthError> {
    let mut buffer = [0u8; 64];
    read_random(random, &mut buffer)
        .map_err(|error| OAuthError::Message(format!("generate PKCE verifier: {error}")))?;
    let verifier = RAW_URL_ENCODING.encode(buffer);
    let challenge = RAW_URL_ENCODING.encode(sha256(&verifier));
    Ok(Pkce {
        verifier,
        challenge,
    })
}

impl Client {
    pub fn authorize_url(
        &self,
        redirect_uri: &str,
        pkce: &Pkce,
        state: &str,
    ) -> Result<String, OAuthError> {
        let mut endpoint = self.endpoint("/oauth/authorize")?;
        let values: Values = [
            ("response_type", "code"),
            ("client_id", self.client_id()),
            ("redirect_uri", redirect_uri),
            ("scope", SCOPES),
            ("code_challenge", &pkce.challenge),
            ("code_challenge_method", "S256"),
            ("id_token_add_organizations", "true"),
            ("codex_cli_simplified_flow", "true"),
            ("state", state),
            ("originator", DEFAULT_ORIGINATOR),
        ]
        .into_iter()
        .collect();
        endpoint.raw_query = values.encode();
        Ok(endpoint.to_string())
    }

    pub fn exchange_code(
        &self,
        cancel: &Cancel,
        code: &str,
        redirect_uri: &str,
        pkce: &Pkce,
    ) -> Result<TokenSet, OAuthError> {
        self.exchange(Context::new(cancel), code, redirect_uri, pkce)
    }

    fn exchange(
        &self,
        context: Context<'_>,
        code: &str,
        redirect_uri: &str,
        pkce: &Pkce,
    ) -> Result<TokenSet, OAuthError> {
        let form: Values = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", self.client_id()),
            ("code_verifier", &pkce.verifier),
        ]
        .into_iter()
        .collect();
        let tokens: TokenSet = self.request_json(
            context,
            "/oauth/token",
            "application/x-www-form-urlencoded",
            form.encode(),
            &[code, &pkce.verifier],
        )?;
        for (name, value) in [
            ("id_token", &tokens.id_token),
            ("access_token", &tokens.access_token),
            ("refresh_token", &tokens.refresh_token),
        ] {
            if value.is_empty() {
                return Err(OAuthError::Message(format!(
                    "token response missing {name}"
                )));
            }
        }
        Ok(tokens)
    }

    /// Refreshes tokens. The endpoint may omit `refresh_token` when it does not rotate it.
    pub fn refresh(&self, cancel: &Cancel, refresh_token: &str) -> Result<TokenSet, OAuthError> {
        let body = json_object(&[
            ("client_id", self.client_id()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ]);
        let tokens: TokenSet = self.request_json(
            Context::new(cancel),
            "/oauth/token",
            "application/json",
            body,
            &[refresh_token],
        )?;
        if tokens.access_token.is_empty() {
            return Err(OAuthError::message("token response missing access_token"));
        }
        Ok(tokens)
    }

    pub fn start_device(&self, cancel: &Cancel) -> Result<DeviceCode, OAuthError> {
        let response: DeviceStartResponse = self.request_json(
            Context::new(cancel),
            "/api/accounts/deviceauth/usercode",
            "application/json",
            json_object(&[("client_id", self.client_id())]),
            &[],
        )?;
        let user_code = if response.user_code.is_empty() {
            response.user_code_alt
        } else {
            response.user_code
        };
        if response.device_auth_id.is_empty() {
            return Err(OAuthError::message(
                "device-code response missing device_auth_id",
            ));
        }
        if user_code.is_empty() {
            return Err(OAuthError::message(
                "device-code response missing user_code",
            ));
        }
        if response.interval == 0 {
            return Err(OAuthError::message(
                "device-code response interval must be positive",
            ));
        }
        // Go's time.Duration is an int64 nanosecond count.
        if response.interval > i64::MAX as u64 / 1_000_000_000 {
            return Err(OAuthError::message(
                "device-code response interval is too large",
            ));
        }
        Ok(DeviceCode {
            verification_uri: format!("{}/codex/device", self.issuer().trim_end_matches('/')),
            user_code,
            device_auth_id: response.device_auth_id,
            interval: Duration::from_secs(response.interval),
        })
    }

    /// Polls until the user approves the device code, then exchanges the code for tokens.
    pub fn poll_device(
        &self,
        cancel: &Cancel,
        device: &DeviceCode,
    ) -> Result<TokenSet, OAuthError> {
        if device.interval.is_zero() {
            return Err(OAuthError::message(
                "device polling interval must be positive",
            ));
        }
        let start = self.now();
        let timeout = if self.device_timeout.is_zero() {
            DEFAULT_DEVICE_TIMEOUT
        } else {
            self.device_timeout
        };
        let context = Context {
            cancel,
            deadline: Instant::now().checked_add(timeout).map(|at| (at, timeout)),
        };
        // The configured clock decides between polls; the real one bounds requests in flight.
        let remaining = || {
            let elapsed = self.now().duration_since(start).unwrap_or_default();
            timeout
                .checked_sub(elapsed)
                .filter(|left| !left.is_zero())
                .ok_or(OAuthError::DeviceTimeout(timeout))
        };
        loop {
            context.check()?;
            remaining()?;
            let polled = self.poll_device_once(context, device);
            context.check()?;
            if let Some(response) = polled? {
                let redirect_uri = format!(
                    "{}/deviceauth/callback",
                    self.issuer().trim_end_matches('/')
                );
                let tokens = self.exchange(
                    context,
                    &response.authorization_code,
                    &redirect_uri,
                    &Pkce {
                        verifier: response.code_verifier,
                        challenge: response.code_challenge,
                    },
                );
                context.check()?;
                return tokens;
            }
            let pause = remaining()?.min(device.interval);
            let slept = match &self.sleep {
                Some(sleep) => sleep(cancel, pause),
                None => cancel.sleep(pause).map_err(|_| OAuthError::Canceled),
            };
            if let Err(error) = slept {
                context.check()?;
                return Err(error);
            }
        }
    }

    /// `None` while the authorization is still pending.
    fn poll_device_once(
        &self,
        context: Context<'_>,
        device: &DeviceCode,
    ) -> Result<Option<DevicePollResponse>, OAuthError> {
        let body = json_object(&[
            ("device_auth_id", &device.device_auth_id),
            ("user_code", &device.user_code),
        ]);
        let mut response = self.post(
            context,
            "/api/accounts/deviceauth/token",
            "application/json",
            body,
            "device poll request",
        )?;
        if response.status == 403 || response.status == 404 {
            // Read to the end, the connection can serve the next poll.
            let _ = read_at_most(&mut response.body, MAX_ERROR_BODY_BYTES);
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(OAuthError::Http(new_http_error(
                response,
                &[&device.device_auth_id, &device.user_code],
            )));
        }
        let decoded: DevicePollResponse =
            decode_response(context, response, "decode device poll response")?;
        if decoded.authorization_code.is_empty()
            || decoded.code_challenge.is_empty()
            || decoded.code_verifier.is_empty()
        {
            return Err(OAuthError::message(
                "device poll response missing authorization_code, code_challenge, or code_verifier",
            ));
        }
        Ok(Some(decoded))
    }

    /// Go `doJSON`: posts and decodes a 2xx response; `secrets` are scrubbed from error bodies.
    fn request_json<T: FromJson>(
        &self,
        context: Context<'_>,
        path: &str,
        content_type: &str,
        body: String,
        secrets: &[&str],
    ) -> Result<T, OAuthError> {
        let response = self.post(context, path, content_type, body, "oauth request")?;
        if !(200..300).contains(&response.status) {
            return Err(OAuthError::Http(new_http_error(response, secrets)));
        }
        decode_response(context, response, "decode oauth response")
    }

    fn post(
        &self,
        context: Context<'_>,
        path: &str,
        content_type: &str,
        body: String,
        operation: &str,
    ) -> Result<http::Response, OAuthError> {
        let url = self.endpoint(path)?.to_string();
        context.check()?;
        let failed = |error| OAuthError::Message(format!("{operation}: {error}"));
        let mut request = http::Request::new("POST", &url)
            .map_err(failed)?
            .header("Content-Type", content_type)
            .body(body)
            .cancel(context.cancel);
        request.deadline = context.deadline.map(|(at, _)| at);
        let client = self.http_client.clone().unwrap_or_else(default_http_client);
        client.send(request).map_err(|error| {
            context.check().err().unwrap_or_else(|| {
                if error.is_timeout() {
                    OAuthError::Timeout(format!("{operation}: {error}"))
                } else {
                    failed(error)
                }
            })
        })
    }

    fn endpoint(&self, path: &str) -> Result<Url, OAuthError> {
        let mut url = Url::parse(self.issuer())
            .map_err(|error| OAuthError::Message(format!("parse OAuth issuer: {error}")))?;
        if url.scheme != "http" && url.scheme != "https" {
            return Err(OAuthError::message("OAuth issuer must use http or https"));
        }
        if url.host.is_empty() {
            return Err(OAuthError::message("OAuth issuer must include a host"));
        }
        url.path = format!("{}{path}", url.path.trim_end_matches('/'));
        url.raw_path.clear();
        url.raw_query.clear();
        url.fragment.clear();
        Ok(url)
    }

    fn issuer(&self) -> &str {
        if self.issuer.trim().is_empty() {
            DEFAULT_ISSUER
        } else {
            &self.issuer
        }
    }

    fn client_id(&self) -> &str {
        if self.client_id.trim().is_empty() {
            DEFAULT_CLIENT_ID
        } else {
            &self.client_id
        }
    }

    fn now(&self) -> SystemTime {
        self.now.as_ref().map_or_else(SystemTime::now, |now| now())
    }
}

/// Go `defaultHTTPClient`; like every `http::Client` it returns redirects instead of following
/// them, which would hand the credentials in the body to another origin.
fn default_http_client() -> http::Client {
    http::Client::default().with_timeout(HTTP_TIMEOUT)
}

/// Go `json.Marshal` of a struct of strings, in field order.
fn json_object(fields: &[(&str, &str)]) -> String {
    let map: json::Map = fields
        .iter()
        .map(|&(name, value)| (name.to_owned(), Value::from(value)))
        .collect();
    json::to_string(&Value::Object(map))
}

/// Reads up to `limit` bytes; on failure the error comes with what arrived before it.
fn read_at_most(body: &mut http::Body, limit: usize) -> (Vec<u8>, io::Result<()>) {
    let mut data = Vec::new();
    let result = body.take(limit as u64).read_to_end(&mut data);
    (data, result.map(drop))
}

fn decode_response<T: FromJson>(
    context: Context<'_>,
    mut response: http::Response,
    operation: &str,
) -> Result<T, OAuthError> {
    let (data, result) = read_at_most(&mut response.body, MAX_RESPONSE_BYTES + 1);
    let decoded = match result {
        Ok(()) => decode_json(&data),
        Err(error) => {
            let kind = body_error_kind(&error);
            if matches!(kind, http::ErrorKind::Cancelled | http::ErrorKind::Timeout) {
                context.check()?;
            }
            if kind == http::ErrorKind::Timeout {
                return Err(OAuthError::Timeout(format!("{operation}: {error}")));
            }
            Err(error.to_string())
        }
    };
    decoded.map_err(|error| OAuthError::Message(format!("{operation}: {error}")))
}

/// Go `decodeJSON`.
fn decode_json<T: FromJson>(data: &[u8]) -> Result<T, String> {
    if data.len() > MAX_RESPONSE_BYTES {
        return Err("OAuth response is too large".to_owned());
    }
    T::from_json(&json::parse(data).map_err(|error| error.to_string())?)
}

/// Go `json.Unmarshal` into one of this module's structs.
trait FromJson: Sized {
    fn from_json(value: &Value) -> Result<Self, String>;
}

/// Where a struct field's value is stored.
enum Field<'a> {
    String(&'a mut String),
    Int64(&'a mut i64),
    /// Go `stringInterval`.
    Interval(&'a mut u64),
}

/// Go's struct decoding: unknown members are skipped, names match case-insensitively when not
/// exact, null leaves a field alone, and the first type mismatch is reported after the rest has
/// been decoded.
fn decode_struct(
    value: &Value,
    type_name: &str,
    go_type: &str,
    fields: &mut [(&str, Field<'_>)],
) -> Result<(), String> {
    let members = match value {
        Value::Null => return Ok(()),
        Value::Object(members) => members,
        other => {
            return Err(format!(
                "json: cannot unmarshal {} into Go value of type {go_type}",
                other.kind()
            ));
        }
    };
    let mut first_mismatch = None;
    for (key, member) in members.iter() {
        let index = fields.iter().position(|(name, _)| name == key).or_else(|| {
            fields
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(key))
        });
        let Some(index) = index else { continue };
        let (name, field) = &mut fields[index];
        let expected = match (field, member) {
            (Field::Interval(slot), member) => {
                **slot = parse_interval(member)?;
                continue;
            }
            (_, Value::Null) => continue,
            (Field::String(slot), Value::String(text)) => {
                slot.clone_from(text);
                continue;
            }
            (Field::String(_), _) => "string",
            (Field::Int64(slot), member) => {
                if let Some(number) = member.as_number().and_then(|n| n.as_str().parse().ok()) {
                    **slot = number;
                    continue;
                }
                "int64"
            }
        };
        let found = match (expected, member) {
            ("int64", Value::Number(number)) => format!("number {number}"),
            _ => member.kind().to_owned(),
        };
        first_mismatch.get_or_insert_with(|| {
            format!(
                "json: cannot unmarshal {found} into Go struct field {type_name}.{name} of type {expected}"
            )
        });
    }
    first_mismatch.map_or(Ok(()), Err)
}

/// Go `stringInterval.UnmarshalJSON`: seconds as a decimal string.
fn parse_interval(value: &Value) -> Result<u64, String> {
    let text = match value {
        Value::Null => return Ok(0),
        Value::String(text) => text.trim(),
        _ => return Err("device interval must be a string".to_owned()),
    };
    let problem = if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        "invalid syntax"
    } else if let Ok(seconds) = text.parse() {
        return Ok(seconds);
    } else {
        "value out of range"
    };
    Err(format!(
        "parse device interval: strconv.ParseUint: parsing {}: {problem}",
        go_quote(text)
    ))
}

impl FromJson for TokenSet {
    fn from_json(value: &Value) -> Result<Self, String> {
        let mut tokens = TokenSet::default();
        decode_struct(
            value,
            "TokenSet",
            "oauth.TokenSet",
            &mut [
                ("id_token", Field::String(&mut tokens.id_token)),
                ("access_token", Field::String(&mut tokens.access_token)),
                ("refresh_token", Field::String(&mut tokens.refresh_token)),
                ("account_id", Field::String(&mut tokens.account_id)),
                ("expires_in", Field::Int64(&mut tokens.expires_in)),
            ],
        )?;
        Ok(tokens)
    }
}

#[derive(Default)]
struct DeviceStartResponse {
    device_auth_id: String,
    user_code: String,
    user_code_alt: String,
    interval: u64,
}

impl FromJson for DeviceStartResponse {
    fn from_json(value: &Value) -> Result<Self, String> {
        let mut response = DeviceStartResponse::default();
        decode_struct(
            value,
            "",
            r#"struct { DeviceAuthID string "json:\"device_auth_id\""; UserCode string "json:\"user_code\""; UserCodeAlt string "json:\"usercode\""; Interval oauth.stringInterval "json:\"interval\"" }"#,
            &mut [
                (
                    "device_auth_id",
                    Field::String(&mut response.device_auth_id),
                ),
                ("user_code", Field::String(&mut response.user_code)),
                ("usercode", Field::String(&mut response.user_code_alt)),
                ("interval", Field::Interval(&mut response.interval)),
            ],
        )?;
        Ok(response)
    }
}

#[derive(Default)]
struct DevicePollResponse {
    authorization_code: String,
    code_challenge: String,
    code_verifier: String,
}

impl FromJson for DevicePollResponse {
    fn from_json(value: &Value) -> Result<Self, String> {
        let mut response = DevicePollResponse::default();
        decode_struct(
            value,
            "devicePollResponse",
            "oauth.devicePollResponse",
            &mut [
                (
                    "authorization_code",
                    Field::String(&mut response.authorization_code),
                ),
                (
                    "code_challenge",
                    Field::String(&mut response.code_challenge),
                ),
                ("code_verifier", Field::String(&mut response.code_verifier)),
            ],
        )?;
        Ok(response)
    }
}

fn new_http_error(mut response: http::Response, secrets: &[&str]) -> HttpError {
    let (mut body, _) = read_at_most(&mut response.body, MAX_ERROR_BODY_BYTES + 1);
    let truncated = body.len() > MAX_ERROR_BODY_BYTES;
    body.truncate(MAX_ERROR_BODY_BYTES);
    let mut redacted = redact_error_body(&body);
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        redacted = redacted.replace(secret, redact::MARKER);
        redacted = redacted.replace(&query_escape(secret), redact::MARKER);
    }
    if truncated {
        redacted.push_str("...");
    }
    HttpError {
        status_code: response.status,
        retry_after: response.headers.get_str("Retry-After").to_owned(),
        body: redacted,
    }
}

fn redact_error_body(body: &[u8]) -> String {
    let body_text = redact::go_lossy(body);
    let trimmed = body_text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match redact::json(body) {
        Ok(redacted) => redact::go_lossy(&redacted),
        Err(_) => redact::text(&redact_malformed_structured_fields(trimmed)),
    }
}

/// Redacts `"sensitive": value` pairs in text that is not (or no longer) valid JSON.
fn redact_malformed_structured_fields(input: &str) -> String {
    let bytes = input.as_bytes();
    let skip_whitespace = |mut index: usize| {
        while matches!(bytes.get(index), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            index += 1;
        }
        index
    };
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while cursor < input.len() {
        let key = input[cursor..].find('"').and_then(|offset| {
            let start = cursor + offset;
            quoted_string_end(bytes, start + 1).map(|end| (start, end))
        });
        let Some((key_start, key_end)) = key else {
            output.push_str(&input[cursor..]);
            break;
        };
        let colon = skip_whitespace(key_end + 1);
        if bytes.get(colon) != Some(&b':')
            || !redact::sensitive_name(&input[key_start + 1..key_end])
        {
            output.push_str(&input[cursor..=key_end]);
            cursor = key_end + 1;
            continue;
        }
        let value_start = skip_whitespace(colon + 1);
        output.push_str(&input[cursor..value_start]);
        if bytes.get(value_start) == Some(&b'"') {
            output.push('"');
            output.push_str(redact::MARKER);
            output.push('"');
            match quoted_string_end(bytes, value_start + 1) {
                Some(value_end) => cursor = value_end + 1,
                None => break,
            }
            continue;
        }
        output.push_str(redact::MARKER);
        match input[value_start..].find([',', '}', '\r', '\n']) {
            Some(offset) => cursor = value_start + offset,
            None => break,
        }
    }
    output
}

fn quoted_string_end(input: &[u8], start: usize) -> Option<usize> {
    let mut escaped = false;
    for (index, &byte) in input.iter().enumerate().skip(start) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Some(index),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests;
