//! JSON-RPC contract with bounded HTTPS/loopback HTTP transport.
//! `ReadCall` is the read-only set. `NodeCall` adds the three calls a non-custodial
//! wallet needs (`scantxoutset`, `sendrawtransaction`, `estimatesmartfee`); two of them
//! are state-changing or expensive and are gated by the caller. There are no signing or
//! arbitrary-RPC method entrypoints.
#![forbid(unsafe_code)]

use std::fmt;
use std::time::Duration;

pub mod http;

/// Largest integer represented exactly by the legacy JavaScript client.
pub const MAX_WIRE_INTEGER: u64 = 9_007_199_254_740_991;

/// Explicit read-only operations. Arbitrary method names cannot enter this API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadCall {
    GetBestBlockHash,
    GetBlock(String),
    GetBlockCount,
    GetBlockHash(u64),
    GetBlockchainInfo,
    ValidateAddress(String),
}

/// Most descriptors one `scantxoutset` request may carry.
pub const MAX_SCAN_DESCRIPTORS: usize = 64;
/// Longest single descriptor, in bytes.
pub const MAX_DESCRIPTOR_LEN: usize = 512;
/// Longest `sendrawtransaction` hex string, in characters (400 kB of transaction).
pub const MAX_RAW_TX_HEX_LEN: usize = 800_000;
/// Largest `estimatesmartfee` confirmation target accepted by Bitcoin Core.
pub const MAX_CONF_TARGET: u16 = 1008;

/// Node operations a non-custodial wallet needs beyond [`ReadCall`]. These are
/// state-changing or expensive: `SendRawTransaction` broadcasts and `ScanTxOutSet`
/// walks the UTXO set (one scan at a time in Core). Callers must gate them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeCall {
    /// `scantxoutset "start" [descriptors]`. 1..=MAX_SCAN_DESCRIPTORS descriptors, each
    /// 1..=MAX_DESCRIPTOR_LEN printable ASCII bytes (0x20..=0x7e).
    ScanTxOutSet(Vec<String>),
    /// `sendrawtransaction "<hex>"`: even-length lowercase-or-uppercase hex, 2..=MAX_RAW_TX_HEX_LEN chars.
    SendRawTransaction(String),
    /// `estimatesmartfee <conf_target>`, conf_target 1..=1008.
    EstimateSmartFee(u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRequest,
    IdExhausted,
    InvalidLimits,
    Unauthorized,
    MissingId,
    IdMismatch,
    ResponseTooLarge,
    Http(u16),
    Rpc { code: i64, message: String },
    Malformed,
    Transport(TransportError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// A validated, immutable legacy envelope: {id, method, params}.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    id: u64,
    body: Vec<u8>,
}

impl Request {
    pub fn new(id: u64, call: ReadCall) -> Result<Self, Error> {
        check_id(id)?;
        let (method, params) = match call {
            ReadCall::GetBestBlockHash => ("getbestblockhash", String::new()),
            ReadCall::GetBlockCount => ("getblockcount", String::new()),
            ReadCall::GetBlockchainInfo => ("getblockchaininfo", String::new()),
            ReadCall::GetBlock(hash) => {
                if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::InvalidRequest);
                }
                ("getblock", quote(&hash))
            }
            ReadCall::GetBlockHash(height) => {
                if height > MAX_WIRE_INTEGER {
                    return Err(Error::InvalidRequest);
                }
                ("getblockhash", height.to_string())
            }
            ReadCall::ValidateAddress(address) => {
                // The server decides address validity; this is a resource bound.
                if address.is_empty() || address.len() > 128 {
                    return Err(Error::InvalidRequest);
                }
                ("validateaddress", quote(&address))
            }
        };
        Ok(Self::frame(id, method, &params))
    }

    /// Build a request for a [`NodeCall`]. Invalid parameters are `Error::InvalidRequest`.
    pub fn new_node(id: u64, call: NodeCall) -> Result<Self, Error> {
        check_id(id)?;
        let (method, params) = match call {
            NodeCall::ScanTxOutSet(descriptors) => {
                if descriptors.is_empty()
                    || descriptors.len() > MAX_SCAN_DESCRIPTORS
                    || !descriptors.iter().all(|d| valid_descriptor(d))
                {
                    return Err(Error::InvalidRequest);
                }
                let list: Vec<String> = descriptors.iter().map(|d| quote(d)).collect();
                ("scantxoutset", format!("\"start\",[{}]", list.join(",")))
            }
            NodeCall::SendRawTransaction(hex) => {
                if hex.len() < 2
                    || hex.len() > MAX_RAW_TX_HEX_LEN
                    || hex.len() % 2 != 0
                    || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err(Error::InvalidRequest);
                }
                ("sendrawtransaction", quote(&hex))
            }
            NodeCall::EstimateSmartFee(target) => {
                if target == 0 || target > MAX_CONF_TARGET {
                    return Err(Error::InvalidRequest);
                }
                ("estimatesmartfee", target.to_string())
            }
        };
        Ok(Self::frame(id, method, &params))
    }

    fn frame(id: u64, method: &str, params: &str) -> Self {
        let body =
            format!("{{\"id\":{id},\"method\":\"{method}\",\"params\":[{params}]}}").into_bytes();
        Self { id, body }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// HTTP adapters must use this UTF-8 byte length, including for Unicode.
    pub fn content_length(&self) -> usize {
        self.body.len()
    }
}

fn check_id(id: u64) -> Result<(), Error> {
    if id == 0 || id > MAX_WIRE_INTEGER {
        return Err(Error::IdExhausted);
    }
    Ok(())
}

fn valid_descriptor(d: &str) -> bool {
    !d.is_empty() && d.len() <= MAX_DESCRIPTOR_LEN && d.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c <= '\u{1f}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    timeout: Duration,
    max_response_bytes: usize,
}

impl Limits {
    pub fn new(timeout: Duration, max_response_bytes: usize) -> Result<Self, Error> {
        if timeout.is_zero()
            || timeout > Duration::from_secs(120)
            || max_response_bytes == 0
            || max_response_bytes > 16 * 1024 * 1024
        {
            return Err(Error::InvalidLimits);
        }
        Ok(Self {
            timeout,
            max_response_bytes,
        })
    }

    pub fn timeout(self) -> Duration {
        self.timeout
    }

    pub fn max_response_bytes(self) -> usize {
        self.max_response_bytes
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(3),
            max_response_bytes: 1024 * 1024,
        }
    }
}

/// Decoded response supplied by an adapter. JSON null can be Result(None::<T>).
/// The adapter must reject duplicate envelope keys and ambiguous result/error pairs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    Result(T),
    RpcError { code: i64, message: String },
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response<T> {
    pub id: Option<u64>,
    pub status_code: u16,
    pub body_bytes: usize,
    pub outcome: Outcome<T>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Closed,
    ResponseTooLarge,
    MalformedResponse,
    Other(String),
}

/// Adapters own HTTP/TLS and JSON decoding and must apply the deadline and
/// streaming cap before allocating untrusted response bodies.
pub trait Transport {
    type Value;

    fn exchange(
        &mut self,
        request: &Request,
        limits: Limits,
    ) -> Result<Response<Self::Value>, TransportError>;
}

pub struct Client<T> {
    transport: T,
    next_id: u64,
    limits: Limits,
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T, limits: Limits) -> Self {
        Self {
            transport,
            next_id: 1,
            limits,
        }
    }

    /// One exchange, without automatic retries. IDs are scoped to this client.
    pub fn call(&mut self, call: ReadCall) -> Result<T::Value, Error> {
        let request = Request::new(self.next_id, call)?;
        self.dispatch(request)
    }

    /// One exchange for a [`NodeCall`], with the same id sequencing, response checks and
    /// error mapping as [`Client::call`]. State-changing or expensive: callers gate it.
    pub fn call_node(&mut self, call: NodeCall) -> Result<T::Value, Error> {
        let request = Request::new_node(self.next_id, call)?;
        self.dispatch(request)
    }

    fn dispatch(&mut self, request: Request) -> Result<T::Value, Error> {
        self.next_id += 1; // The validated ID is at most 2^53 - 1.
        let response = self
            .transport
            .exchange(&request, self.limits)
            .map_err(|e| match e {
                TransportError::ResponseTooLarge => Error::ResponseTooLarge,
                TransportError::MalformedResponse => Error::Malformed,
                other => Error::Transport(other),
            })?;
        if response.body_bytes > self.limits.max_response_bytes {
            return Err(Error::ResponseTooLarge);
        }
        if response.status_code == 401 {
            return Err(Error::Unauthorized);
        }
        match response.id {
            None => return Err(Error::MissingId),
            Some(id) if id != request.id => return Err(Error::IdMismatch),
            Some(_) => {}
        }
        match response.outcome {
            Outcome::RpcError { code, message } => Err(Error::Rpc { code, message }),
            Outcome::Malformed => Err(Error::Malformed),
            Outcome::Result(value) if (200..300).contains(&response.status_code) => Ok(value),
            Outcome::Result(_) => Err(Error::Http(response.status_code)),
        }
    }

    pub fn into_transport(self) -> T {
        self.transport
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mock {
        response: Result<Response<Option<u64>>, TransportError>,
        seen: Vec<(u64, Limits)>,
    }

    impl Transport for Mock {
        type Value = Option<u64>;

        fn exchange(
            &mut self,
            request: &Request,
            limits: Limits,
        ) -> Result<Response<Self::Value>, TransportError> {
            self.seen.push((request.id(), limits));
            self.response.clone()
        }
    }

    fn response() -> Response<Option<u64>> {
        Response {
            id: Some(1),
            status_code: 200,
            body_bytes: 40,
            outcome: Outcome::Result(Some(0)),
        }
    }

    fn run(r: Response<Option<u64>>) -> Result<Option<u64>, Error> {
        Client::new(
            Mock {
                response: Ok(r),
                seen: vec![],
            },
            Limits::default(),
        )
        .call(ReadCall::GetBlockCount)
    }

    #[test]
    fn zero_height_is_valid() {
        assert_eq!(run(response()), Ok(Some(0)));
    }

    #[test]
    fn explicit_null_is_valid() {
        let mut r = response();
        r.outcome = Outcome::Result(None);
        assert_eq!(run(r), Ok(None));
    }

    #[test]
    fn missing_id_is_rejected() {
        let mut r = response();
        r.id = None;
        assert_eq!(run(r), Err(Error::MissingId));
    }

    #[test]
    fn wrong_id_is_rejected() {
        let mut r = response();
        r.id = Some(2);
        assert_eq!(run(r), Err(Error::IdMismatch));
    }

    #[test]
    fn unauthorized_precedes_body_shape() {
        let mut r = response();
        r.status_code = 401;
        r.id = None;
        assert_eq!(run(r), Err(Error::Unauthorized));
    }

    #[test]
    fn http_error_cannot_be_success() {
        let mut r = response();
        r.status_code = 503;
        assert_eq!(run(r), Err(Error::Http(503)));
    }

    #[test]
    fn rpc_error_code_is_preserved() {
        let mut r = response();
        r.status_code = 500;
        r.outcome = Outcome::RpcError {
            code: -32601,
            message: "unknown method".into(),
        };
        assert_eq!(
            run(r),
            Err(Error::Rpc {
                code: -32601,
                message: "unknown method".into()
            })
        );
    }

    #[test]
    fn oversized_body_is_rejected() {
        let mut r = response();
        r.body_bytes = 1024 * 1024 + 1;
        assert_eq!(run(r), Err(Error::ResponseTooLarge));
    }

    #[test]
    fn malformed_body_is_rejected() {
        let mut r = response();
        r.outcome = Outcome::Malformed;
        assert_eq!(run(r), Err(Error::Malformed));
    }

    #[test]
    fn transport_failure_is_not_retried() {
        let mock = Mock {
            response: Err(TransportError::Timeout),
            seen: vec![],
        };
        let mut client = Client::new(mock, Limits::default());
        assert_eq!(
            client.call(ReadCall::GetBlockCount),
            Err(Error::Transport(TransportError::Timeout))
        );
        assert_eq!(client.into_transport().seen.len(), 1);
    }

    #[test]
    fn ids_advance_after_failure_and_limits_are_forwarded() {
        let limits = Limits::new(Duration::from_secs(1), 100).unwrap();
        let mock = Mock {
            response: Err(TransportError::Closed),
            seen: vec![],
        };
        let mut client = Client::new(mock, limits);
        let _ = client.call(ReadCall::GetBlockCount);
        let _ = client.call(ReadCall::GetBlockCount);
        assert_eq!(client.into_transport().seen, vec![(1, limits), (2, limits)]);
    }

    #[test]
    fn id_exhaustion_never_wraps() {
        let mock = Mock {
            response: Err(TransportError::Closed),
            seen: vec![],
        };
        let mut client = Client::new(mock, Limits::default());
        client.next_id = MAX_WIRE_INTEGER;
        let _ = client.call(ReadCall::GetBlockCount);
        assert_eq!(
            client.call(ReadCall::GetBlockCount),
            Err(Error::IdExhausted)
        );
        assert_eq!(client.into_transport().seen.len(), 1);
    }

    #[test]
    fn invalid_call_never_reaches_transport() {
        let mock = Mock {
            response: Err(TransportError::Closed),
            seen: vec![],
        };
        let mut client = Client::new(mock, Limits::default());
        assert_eq!(
            client.call(ReadCall::GetBlock("wrong".into())),
            Err(Error::InvalidRequest)
        );
        assert!(client.into_transport().seen.is_empty());
    }

    #[test]
    fn wire_integer_boundaries() {
        assert!(Request::new(0, ReadCall::GetBlockCount).is_err());
        assert!(Request::new(MAX_WIRE_INTEGER, ReadCall::GetBlockHash(MAX_WIRE_INTEGER)).is_ok());
        assert!(Request::new(1, ReadCall::GetBlockHash(MAX_WIRE_INTEGER + 1)).is_err());
        assert!(Request::new(MAX_WIRE_INTEGER + 1, ReadCall::GetBlockCount).is_err());
    }

    #[test]
    fn address_boundaries() {
        assert!(Request::new(1, ReadCall::ValidateAddress(String::new())).is_err());
        assert!(Request::new(1, ReadCall::ValidateAddress("a".repeat(128))).is_ok());
        assert!(Request::new(1, ReadCall::ValidateAddress("a".repeat(129))).is_err());
    }

    #[test]
    fn block_hash_boundaries() {
        assert!(Request::new(1, ReadCall::GetBlock("a".repeat(64))).is_ok());
        assert!(Request::new(1, ReadCall::GetBlock("g".repeat(64))).is_err());
        assert!(Request::new(1, ReadCall::GetBlock("a".repeat(63))).is_err());
    }

    #[test]
    fn utf8_content_length_uses_bytes() {
        let r = Request::new(7, ReadCall::ValidateAddress("é中🚀".into())).unwrap();
        assert_eq!(r.content_length(), r.body().len());
        assert!(
            r.content_length()
                > String::from_utf8(r.body().to_vec())
                    .unwrap()
                    .chars()
                    .count()
        );
    }

    #[test]
    fn limits_are_bounded() {
        assert!(Limits::new(Duration::ZERO, 1).is_err());
        assert!(Limits::new(Duration::from_secs(121), 1).is_err());
        assert!(Limits::new(Duration::from_secs(1), 0).is_err());
        assert!(Limits::new(Duration::from_secs(1), 16 * 1024 * 1024 + 1).is_err());
    }

    const ADDR_DESC: &str = "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)";
    const WPKH_DESC: &str = "wpkh([d34db33f/84h/1h/0h]tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)#8fhd9pwu";

    fn node_body(id: u64, call: NodeCall) -> String {
        String::from_utf8(Request::new_node(id, call).unwrap().body().to_vec()).unwrap()
    }

    fn run_node(call: NodeCall, r: Response<Option<u64>>) -> Result<Option<u64>, Error> {
        Client::new(
            Mock {
                response: Ok(r),
                seen: vec![],
            },
            Limits::default(),
        )
        .call_node(call)
    }

    fn rpc_fault(code: i64, message: &str) -> Response<Option<u64>> {
        let mut r = response();
        r.status_code = 500;
        r.outcome = Outcome::RpcError {
            code,
            message: message.into(),
        };
        r
    }

    #[test]
    fn node_call_golden_request_bytes() {
        assert_eq!(
            node_body(3, NodeCall::ScanTxOutSet(vec![ADDR_DESC.into()])),
            r#"{"id":3,"method":"scantxoutset","params":["start",["addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)"]]}"#
        );
        assert_eq!(
            node_body(
                9,
                NodeCall::ScanTxOutSet(vec![ADDR_DESC.into(), WPKH_DESC.into()])
            ),
            r#"{"id":9,"method":"scantxoutset","params":["start",["addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)","wpkh([d34db33f/84h/1h/0h]tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)#8fhd9pwu"]]}"#
        );
        assert_eq!(
            node_body(4, NodeCall::SendRawTransaction("0200aBff".into())),
            r#"{"id":4,"method":"sendrawtransaction","params":["0200aBff"]}"#
        );
        assert_eq!(
            node_body(5, NodeCall::EstimateSmartFee(6)),
            r#"{"id":5,"method":"estimatesmartfee","params":[6]}"#
        );
        assert_eq!(
            node_body(MAX_WIRE_INTEGER, NodeCall::EstimateSmartFee(1008)),
            r#"{"id":9007199254740991,"method":"estimatesmartfee","params":[1008]}"#
        );
    }

    #[test]
    fn read_call_request_bytes_are_unchanged() {
        let body = |c| String::from_utf8(Request::new(7, c).unwrap().body().to_vec()).unwrap();
        assert_eq!(
            body(ReadCall::GetBlockCount),
            r#"{"id":7,"method":"getblockcount","params":[]}"#
        );
        assert_eq!(
            body(ReadCall::GetBlockHash(0)),
            r#"{"id":7,"method":"getblockhash","params":[0]}"#
        );
        assert_eq!(
            body(ReadCall::ValidateAddress("example".into())),
            r#"{"id":7,"method":"validateaddress","params":["example"]}"#
        );
    }

    #[test]
    fn descriptor_json_escaping() {
        // Printable ASCII containing a quote and a backslash is escaped, not rejected.
        assert_eq!(
            node_body(1, NodeCall::ScanTxOutSet(vec![r#"a"b\c"#.into()])),
            r#"{"id":1,"method":"scantxoutset","params":["start",["a\"b\\c"]]}"#
        );
        // A descriptor cannot close the string or inject a second method.
        assert_eq!(
            node_body(
                1,
                NodeCall::ScanTxOutSet(vec![r#"x"]],"method":"sendtoaddress"#.into()])
            ),
            r#"{"id":1,"method":"scantxoutset","params":["start",["x\"]],\"method\":\"sendtoaddress"]]}"#
        );
    }

    #[test]
    fn descriptor_count_bounds() {
        let scan =
            |n: usize| Request::new_node(1, NodeCall::ScanTxOutSet(vec![ADDR_DESC.to_string(); n]));
        assert_eq!(scan(0), Err(Error::InvalidRequest));
        assert!(scan(1).is_ok());
        assert!(scan(MAX_SCAN_DESCRIPTORS).is_ok());
        assert_eq!(scan(MAX_SCAN_DESCRIPTORS + 1), Err(Error::InvalidRequest));
    }

    #[test]
    fn descriptor_length_bounds() {
        let scan = |d: String| Request::new_node(1, NodeCall::ScanTxOutSet(vec![d]));
        assert_eq!(scan(String::new()), Err(Error::InvalidRequest));
        assert!(scan("a".to_string()).is_ok());
        assert!(scan("a".repeat(MAX_DESCRIPTOR_LEN)).is_ok());
        assert_eq!(
            scan("a".repeat(MAX_DESCRIPTOR_LEN + 1)),
            Err(Error::InvalidRequest)
        );
        // One bad descriptor among good ones rejects the whole request.
        assert_eq!(
            Request::new_node(
                1,
                NodeCall::ScanTxOutSet(vec![ADDR_DESC.into(), String::new()])
            ),
            Err(Error::InvalidRequest)
        );
    }

    #[test]
    fn descriptor_charset() {
        let scan = |d: &str| Request::new_node(1, NodeCall::ScanTxOutSet(vec![d.into()]));
        assert!(scan(" ").is_ok()); // 0x20
        assert!(scan("~").is_ok()); // 0x7e
        for bad in [
            "\u{1f}", "\u{7f}", "\0", "\n", "\r", "\t", "é", "中", "🚀", "a\u{85}b",
        ] {
            assert_eq!(scan(bad), Err(Error::InvalidRequest), "{bad:?}");
        }
    }

    #[test]
    fn raw_tx_hex_bounds() {
        let send = |h: String| Request::new_node(1, NodeCall::SendRawTransaction(h));
        assert_eq!(send(String::new()), Err(Error::InvalidRequest));
        assert_eq!(send("0".into()), Err(Error::InvalidRequest));
        assert!(send("00".into()).is_ok());
        assert!(send("aAfF09".into()).is_ok());
        assert_eq!(send("abc".into()), Err(Error::InvalidRequest));
        assert_eq!(send("zz".into()), Err(Error::InvalidRequest));
        assert_eq!(send("0x00".into()), Err(Error::InvalidRequest));
        assert_eq!(send("00 ".into()), Err(Error::InvalidRequest));
        assert_eq!(send("00\"".into()), Err(Error::InvalidRequest));
        assert_eq!(send("é0".into()), Err(Error::InvalidRequest));
        assert!(send("ab".repeat(MAX_RAW_TX_HEX_LEN / 2)).is_ok());
        assert_eq!(
            send("ab".repeat(MAX_RAW_TX_HEX_LEN / 2 + 1)),
            Err(Error::InvalidRequest)
        );
    }

    #[test]
    fn conf_target_bounds() {
        let fee = |n: u16| Request::new_node(1, NodeCall::EstimateSmartFee(n));
        assert_eq!(fee(0), Err(Error::InvalidRequest));
        assert!(fee(1).is_ok());
        assert!(fee(1008).is_ok());
        assert_eq!(fee(1009), Err(Error::InvalidRequest));
        assert_eq!(fee(u16::MAX), Err(Error::InvalidRequest));
    }

    #[test]
    fn node_request_id_bounds() {
        assert_eq!(
            Request::new_node(0, NodeCall::EstimateSmartFee(6)),
            Err(Error::IdExhausted)
        );
        assert_eq!(
            Request::new_node(MAX_WIRE_INTEGER + 1, NodeCall::EstimateSmartFee(6)),
            Err(Error::IdExhausted)
        );
        let r = Request::new_node(42, NodeCall::EstimateSmartFee(6)).unwrap();
        assert_eq!(r.id(), 42);
        assert_eq!(r.content_length(), r.body().len());
    }

    #[test]
    fn node_call_success() {
        assert_eq!(
            run_node(NodeCall::EstimateSmartFee(6), response()),
            Ok(Some(0))
        );
        assert_eq!(
            run_node(NodeCall::SendRawTransaction("00".into()), response()),
            Ok(Some(0))
        );
        assert_eq!(
            run_node(NodeCall::ScanTxOutSet(vec![ADDR_DESC.into()]), response()),
            Ok(Some(0))
        );
    }

    #[test]
    fn node_call_rpc_errors_pass_through() {
        let send = || NodeCall::SendRawTransaction("00".into());
        for (code, msg, call) in [
            (-26, "min relay fee not met", send()),
            (-25, "Missing inputs", send()),
            (-22, "TX decode failed", send()),
            (
                -8,
                "Scan already in progress",
                NodeCall::ScanTxOutSet(vec![ADDR_DESC.into()]),
            ),
            (-8, "Invalid conf_target", NodeCall::EstimateSmartFee(6)),
        ] {
            assert_eq!(
                run_node(call, rpc_fault(code, msg)),
                Err(Error::Rpc {
                    code,
                    message: msg.into()
                })
            );
        }
    }

    #[test]
    fn node_call_shares_response_validation() {
        let call = || NodeCall::EstimateSmartFee(6);
        let mut r = response();
        r.id = None;
        assert_eq!(run_node(call(), r), Err(Error::MissingId));
        let mut r = response();
        r.id = Some(2);
        assert_eq!(run_node(call(), r), Err(Error::IdMismatch));
        let mut r = response();
        r.status_code = 401;
        assert_eq!(run_node(call(), r), Err(Error::Unauthorized));
        let mut r = response();
        r.status_code = 503;
        assert_eq!(run_node(call(), r), Err(Error::Http(503)));
        let mut r = response();
        r.body_bytes = 1024 * 1024 + 1;
        assert_eq!(run_node(call(), r), Err(Error::ResponseTooLarge));
        let mut r = response();
        r.outcome = Outcome::Malformed;
        assert_eq!(run_node(call(), r), Err(Error::Malformed));
    }

    #[test]
    fn node_and_read_calls_share_one_id_sequence() {
        let limits = Limits::default();
        let mock = Mock {
            response: Err(TransportError::Closed),
            seen: vec![],
        };
        let mut client = Client::new(mock, limits);
        let _ = client.call(ReadCall::GetBlockCount);
        let _ = client.call_node(NodeCall::EstimateSmartFee(2));
        // Invalid input never reaches the transport and does not consume an id.
        assert_eq!(
            client.call_node(NodeCall::EstimateSmartFee(0)),
            Err(Error::InvalidRequest)
        );
        let _ = client.call(ReadCall::GetBlockCount);
        assert_eq!(
            client.into_transport().seen,
            vec![(1, limits), (2, limits), (3, limits)]
        );
    }

    #[test]
    fn node_call_id_exhaustion_never_wraps() {
        let mock = Mock {
            response: Err(TransportError::Closed),
            seen: vec![],
        };
        let mut client = Client::new(mock, Limits::default());
        client.next_id = MAX_WIRE_INTEGER;
        let _ = client.call_node(NodeCall::EstimateSmartFee(6));
        assert_eq!(
            client.call_node(NodeCall::EstimateSmartFee(6)),
            Err(Error::IdExhausted)
        );
        assert_eq!(client.into_transport().seen.len(), 1);
    }

    #[test]
    fn node_transport_failure_is_not_retried() {
        let mock = Mock {
            response: Err(TransportError::Timeout),
            seen: vec![],
        };
        let mut client = Client::new(mock, Limits::default());
        assert_eq!(
            client.call_node(NodeCall::SendRawTransaction("00".into())),
            Err(Error::Transport(TransportError::Timeout))
        );
        assert_eq!(client.into_transport().seen.len(), 1);
    }
}
