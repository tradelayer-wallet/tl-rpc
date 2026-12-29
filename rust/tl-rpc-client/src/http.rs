//! Read-only RPC transport. HTTPS always verifies TLS; plain HTTP requires loopback.
use crate::{
    Client, Error, Limits, Outcome, ReadCall, Request, Response, Transport, TransportError,
    MAX_WIRE_INTEGER,
};
use reqwest::{
    header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE},
    redirect::Policy,
    Client as HttpClient, Url,
};
use serde::{
    de::{self, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, fmt, net::IpAddr, time::Duration};

const MAX_CREDENTIAL_LEN: usize = 4096;
const MAX_CA_PEM_BYTES: usize = 256 * 1024;

/// A credential pair with no fallback defaults. Debug never exposes secrets.
pub struct Credentials {
    username: String,
    password: String,
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}
impl Credentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Result<Self, Error> {
        let username = username.into();
        let password = password.into();
        if username.is_empty()
            || username.len() > MAX_CREDENTIAL_LEN
            || username.contains(':')
            || username.bytes().any(|b| b.is_ascii_control())
            || password.is_empty()
            || password.len() > MAX_CREDENTIAL_LEN
            || password.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Error::InvalidRequest);
        }
        Ok(Self { username, password })
    }
}

/// The caller supplies a trusted URL, credentials and optionally a PEM CA root.
pub struct HttpTransport {
    url: Url,
    credentials: Credentials,
    client: HttpClient,
    runtime: tokio::runtime::Runtime,
}
impl HttpTransport {
    pub fn new(
        endpoint: &str,
        credentials: Credentials,
        ca_pem: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if endpoint.is_empty()
            || endpoint
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Error::InvalidRequest);
        }
        let url = Url::parse(endpoint).map_err(|_| Error::InvalidRequest)?;
        if url.host_str().is_none()
            || url.port() == Some(0)
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::InvalidRequest);
        }
        match url.scheme() {
            "https" => {}
            "http" if is_loopback_host(url.host_str().unwrap_or_default()) => {}
            _ => return Err(Error::InvalidRequest),
        }
        // No environment proxies or redirects, so Basic credentials stay at the selected origin.
        // Pin the localhost hostname to loopback, even if local DNS is changed.
        // Literal loopback IPs are already accepted by the URL policy.
        let mut builder = HttpClient::builder()
            .no_proxy()
            .redirect(Policy::none())
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(10));
        if url.host_str() == Some("localhost") {
            let port = url.port_or_known_default().ok_or(Error::InvalidRequest)?;
            builder = builder.resolve(
                "localhost",
                std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            );
        }
        if let Some(pem) = ca_pem {
            if url.scheme() != "https" || pem.is_empty() || pem.len() > MAX_CA_PEM_BYTES {
                return Err(Error::InvalidRequest);
            }
            let pem_text = std::str::from_utf8(pem).map_err(|_| Error::InvalidRequest)?;
            if !pem_text.contains("-----BEGIN CERTIFICATE-----")
                || !pem_text.contains("-----END CERTIFICATE-----")
                || pem_text.contains("PRIVATE KEY")
            {
                return Err(Error::InvalidRequest);
            }
            let certs =
                reqwest::Certificate::from_pem_bundle(pem).map_err(|_| Error::InvalidRequest)?;
            if certs.is_empty() {
                return Err(Error::InvalidRequest);
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|_| Error::Transport(TransportError::Other("TLS setup failed".into())))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                Error::Transport(TransportError::Other(
                    "async runtime initialization failed".into(),
                ))
            })?;
        Ok(Self {
            url,
            credentials,
            client,
            runtime,
        })
    }
}
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(|a| a.is_loopback())
}
impl Transport for HttpTransport {
    type Value = Value;
    fn exchange(
        &mut self,
        request: &Request,
        limits: Limits,
    ) -> Result<Response<Value>, TransportError> {
        let call = async {
            let mut response = self
                .client
                .post(self.url.clone())
                .basic_auth(&self.credentials.username, Some(&self.credentials.password))
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json")
                .header(ACCEPT_ENCODING, "identity")
                .body(request.body().to_vec())
                .send()
                .await
                .map_err(map_reqwest_error)?;
            let status_code = response.status().as_u16();
            if status_code == 401 {
                return Ok(Response {
                    id: None,
                    status_code,
                    body_bytes: 0,
                    outcome: Outcome::Malformed,
                });
            }
            if !(200..300).contains(&status_code) && status_code != 500 {
                return Ok(Response {
                    id: Some(request.id()),
                    status_code,
                    body_bytes: 0,
                    outcome: Outcome::Result(Value::Null),
                });
            }
            for encoding in response.headers().get_all(CONTENT_ENCODING) {
                let value = encoding
                    .to_str()
                    .map_err(|_| TransportError::MalformedResponse)?;
                if !value
                    .split(',')
                    .all(|token| token.trim().eq_ignore_ascii_case("identity"))
                {
                    return Err(TransportError::MalformedResponse);
                }
            }
            let max = limits.max_response_bytes();
            if response.content_length().is_some_and(|n| n > max as u64) {
                return Err(TransportError::ResponseTooLarge);
            }
            // Response::chunk awaits per chunk. An outer timeout cancels the
            // entire future, including headers and any stalled body read.
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
                if bytes.len().saturating_add(chunk.len()) > max {
                    return Err(TransportError::ResponseTooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            let reply: WireReply =
                serde_json::from_slice(&bytes).map_err(|_| TransportError::MalformedResponse)?;
            let outcome = match reply.outcome {
                ParsedOutcome::Result(v) => Outcome::Result(v),
                ParsedOutcome::Fault { code, message } => Outcome::RpcError { code, message },
            };
            Ok(Response {
                id: reply.id,
                status_code,
                body_bytes: bytes.len(),
                outcome,
            })
        };
        self.runtime.block_on(async {
            tokio::time::timeout(limits.timeout(), call)
                .await
                .map_err(|_| TransportError::Timeout)?
        })
    }
}
fn map_reqwest_error(err: reqwest::Error) -> TransportError {
    if err.is_timeout() {
        TransportError::Timeout
    } else if err.is_body() || err.is_decode() {
        TransportError::Closed
    } else {
        TransportError::Other("HTTP/TLS request failed".into())
    }
}

/// Strict JSON `Value` deserializer that rejects duplicate keys at every object nesting level.
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(v.into())))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| StrictValue(Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite float"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(StrictValue(elem)) = seq.next_element::<StrictValue>()? {
                    out.push(elem);
                }
                Ok(StrictValue(Value::Array(out)))
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let StrictValue(val) = map.next_value::<StrictValue>()?;
                    out.insert(key, val);
                }
                Ok(StrictValue(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct RpcFault {
    code: i64,
    message: String,
}

impl<'de> Deserialize<'de> for RpcFault {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FaultVisitor;
        impl<'de> Visitor<'de> for FaultVisitor {
            type Value = RpcFault;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON-RPC error object with code and message")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut code: Option<i64> = None;
                let mut message: Option<String> = None;
                let mut seen_extra: BTreeSet<String> = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "code" => {
                            if code.is_some() {
                                return Err(de::Error::duplicate_field("code"));
                            }
                            code = Some(map.next_value()?);
                        }
                        "message" => {
                            if message.is_some() {
                                return Err(de::Error::duplicate_field("message"));
                            }
                            message = Some(map.next_value()?);
                        }
                        _ => {
                            if !seen_extra.insert(key) {
                                return Err(de::Error::custom("duplicate error field"));
                            }
                            let _: StrictValue = map.next_value()?;
                        }
                    }
                }
                Ok(RpcFault {
                    code: code.ok_or_else(|| de::Error::missing_field("code"))?,
                    message: message.ok_or_else(|| de::Error::missing_field("message"))?,
                })
            }
        }
        deserializer.deserialize_map(FaultVisitor)
    }
}

enum ParsedOutcome {
    Result(Value),
    Fault { code: i64, message: String },
}
struct WireReply {
    id: Option<u64>,
    outcome: ParsedOutcome,
}
impl<'de> Deserialize<'de> for WireReply {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ReplyVisitor;
        impl<'de> Visitor<'de> for ReplyVisitor {
            type Value = WireReply;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON-RPC object with an id and result or error")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let (mut seen_id, mut seen_result, mut seen_error) = (false, false, false);
                let (mut id, mut result, mut fault) = (None, None, None);
                let mut seen_extra: BTreeSet<String> = BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "id" => {
                            if seen_id {
                                return Err(de::Error::duplicate_field("id"));
                            }
                            seen_id = true;
                            let StrictValue(v) = map.next_value()?;
                            id = if v.is_null() {
                                None
                            } else {
                                let n = v
                                    .as_u64()
                                    .ok_or_else(|| de::Error::custom("invalid id type"))?;
                                if n > MAX_WIRE_INTEGER {
                                    return Err(de::Error::custom("id exceeds exact range"));
                                }
                                Some(n)
                            };
                        }
                        "result" => {
                            if seen_result {
                                return Err(de::Error::duplicate_field("result"));
                            }
                            seen_result = true;
                            let StrictValue(v) = map.next_value()?;
                            result = Some(v);
                        }
                        "error" => {
                            if seen_error {
                                return Err(de::Error::duplicate_field("error"));
                            }
                            seen_error = true;
                            fault = map.next_value::<Option<RpcFault>>()?;
                        }
                        _ => {
                            if !seen_extra.insert(key) {
                                return Err(de::Error::custom("duplicate envelope field"));
                            }
                            let _: StrictValue = map.next_value()?;
                        }
                    }
                }
                let outcome = if let Some(e) = fault {
                    if result.as_ref().is_some_and(|v| !v.is_null()) {
                        return Err(de::Error::custom("contradictory result and error"));
                    }
                    ParsedOutcome::Fault {
                        code: e.code,
                        message: e.message,
                    }
                } else if let Some(v) = result {
                    ParsedOutcome::Result(v)
                } else {
                    return Err(de::Error::custom("missing result/error"));
                };
                Ok(WireReply { id, outcome })
            }
        }
        deserializer.deserialize_map(ReplyVisitor)
    }
}

/// The legacy two-call helper, with genesis-block height zero accepted.
impl Client<HttpTransport> {
    pub fn best_block_height(&mut self) -> Result<u64, Error> {
        let hash_value = self.call(ReadCall::GetBestBlockHash)?;
        let hash = hash_value.as_str().ok_or(Error::Malformed)?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Malformed);
        }
        let block = self.call(ReadCall::GetBlock(hash.to_owned()))?;
        let height = block
            .get("height")
            .and_then(Value::as_u64)
            .ok_or(Error::Malformed)?;
        if height > MAX_WIRE_INTEGER {
            return Err(Error::Malformed);
        }
        Ok(height)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoint_policy_and_redaction() {
        let c = || Credentials::new("alice", "pw").unwrap();
        assert!(!format!("{:?}", c()).contains("pw"));
        assert!(Credentials::new("alice:invalid", "pw").is_err());
        assert!(HttpTransport::new("http://localhost:9332", c(), None).is_ok());
        assert!(HttpTransport::new("http://[::1]:9332", c(), None).is_ok());
        assert!(HttpTransport::new("http://127.0.0.1:9332", c(), None).is_ok());
        assert!(HttpTransport::new("http://192.168.1.1:9332", c(), None).is_err());
        assert!(HttpTransport::new("http://example.com:9332", c(), None).is_err());
        assert!(HttpTransport::new("https://example.com", c(), None).is_ok());
        assert!(HttpTransport::new("https://u:p@example.com", c(), None).is_err());
        assert!(HttpTransport::new("https://example.com?redirect=1", c(), None).is_err());
        assert!(HttpTransport::new("file:///etc/passwd", c(), None).is_err());
        assert!(HttpTransport::new("https://localhost", c(), Some(b"invalid")).is_err());
        // Control chars, whitespace smuggling, port 0, private-key PEM, and oversized creds rejected.
        assert!(HttpTransport::new("http://local\r\nhost:9332", c(), None).is_err());
        assert!(HttpTransport::new("http://localhost:9332/\tpath", c(), None).is_err());
        assert!(HttpTransport::new(" http://localhost:9332", c(), None).is_err());
        assert!(HttpTransport::new("http://127.0.0.1:0", c(), None).is_err());
        assert!(HttpTransport::new("https://example.com:0", c(), None).is_err());
        assert!(HttpTransport::new(
            "https://localhost",
            c(),
            Some(b"-----BEGIN PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----")
        )
        .is_err());
        assert!(Credentials::new("alice\0", "pw").is_err());
        assert!(Credentials::new("alice", "pw\x1b").is_err());
        assert!(Credentials::new("a".repeat(MAX_CREDENTIAL_LEN + 1), "pw").is_err());
    }
    #[test]
    fn duplicate_and_ambiguous_wire_replies() {
        for body in [
            r#"{"id":1,"id":1,"result":5}"#,
            r#"{"id":1,"result":1,"result":2}"#,
            r#"{"id":1,"error":null,"error":null,"result":5}"#,
            r#"{"id":1,"result":1,"error":{"code":-1,"message":"x"}}"#,
            r#"{"id":1,"error":{"code":-1,"code":-2,"message":"x"}}"#,
            r#"{"id":9007199254740992,"result":5}"#,
            r#"{"id":1,"error":null}"#,
            r#"{"id":1,"result":{"height":1,"height":2},"error":null}"#,
            r#"{"id":1,"result":[{"a":1,"a":2}],"error":null}"#,
            r#"{"id":1,"extra":1,"extra":2,"result":5}"#,
            r#"{"id":1,"result":null,"error":{"code":-1,"message":"x","data":{"k":1,"k":2}}}"#,
            r#"{"id":1,"result":null,"error":{"code":-1,"message":"x","d":1,"d":2}}"#,
        ] {
            assert!(serde_json::from_str::<WireReply>(body).is_err(), "{body}");
        }
        let reply: WireReply = serde_json::from_str(
            r#"{"id":1,"result":null,"error":{"code":-32601,"message":"missing"}}"#,
        )
        .unwrap();
        assert!(matches!(
            reply.outcome,
            ParsedOutcome::Fault { code: -32601, .. }
        ));
        let reply: WireReply =
            serde_json::from_str(r#"{"id":1,"result":null,"error":null}"#).unwrap();
        assert!(matches!(reply.outcome, ParsedOutcome::Result(Value::Null)));
    }
}
