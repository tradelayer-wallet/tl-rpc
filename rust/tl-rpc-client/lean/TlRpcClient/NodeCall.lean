import TlRpcClient.Quote
import TlRpcClient.Ids

/-!
Model of `NodeCall` and `Request::new_node` in src/lib.rs: the input checks for
`scantxoutset`, `sendrawtransaction` and `estimatesmartfee` and the request framing.
Characters are Unicode scalar values (`Nat`), as in `Quote.lean`. `Request::new_node`
validates the id with `check_id` (modelled by `idOk`), then the call; the descriptor is
JSON-quoted with `quote`. The model abstracts `format!` to list concatenation and the
decimal id/conf rendering to `Nat.repr`.
-/
namespace TlRpcClient

def maxDescriptors : Nat := 64
def maxDescriptorLen : Nat := 512
def maxRawTxHexLen : Nat := 800000
def maxConfTarget : Nat := 1008

/-- ASCII text as code points. -/
def str (s : String) : List Nat := s.toList.map Char.toNat

/-- `check_id`: ids on the wire are in `1..=2^53-1`. -/
def idOk (id : Nat) : Bool := decide (1 ≤ id ∧ id ≤ maxWire)

/-- `valid_descriptor`: 1..=512 bytes, each printable ASCII (0x20..=0x7e). -/
def descriptorOk (d : List Nat) : Bool :=
  decide (1 ≤ d.length ∧ d.length ≤ maxDescriptorLen) && d.all fun c => decide (32 ≤ c ∧ c ≤ 126)

/-- Descriptor-list checks of `NodeCall::ScanTxOutSet`. -/
def scanOk (ds : List (List Nat)) : Bool :=
  decide (1 ≤ ds.length ∧ ds.length ≤ maxDescriptors) && ds.all descriptorOk

def isHex (c : Nat) : Bool :=
  decide ((48 ≤ c ∧ c ≤ 57) ∨ (65 ≤ c ∧ c ≤ 70) ∨ (97 ≤ c ∧ c ≤ 102))

/-- Length rule of `NodeCall::SendRawTransaction`: even, 2..=800000. -/
def rawLenOk (n : Nat) : Bool :=
  decide (2 ≤ n ∧ n ≤ maxRawTxHexLen ∧ n % 2 = 0)

def rawTxOk (h : List Nat) : Bool := rawLenOk h.length && h.all isHex

/-- `NodeCall::EstimateSmartFee`: 1..=1008. -/
def confOk (n : Nat) : Bool := decide (1 ≤ n ∧ n ≤ maxConfTarget)

inductive NodeCall where
  | scan (ds : List (List Nat))
  | send (hex : List Nat)
  | fee (conf : Nat)

def NodeCall.method : NodeCall → String
  | .scan _ => "scantxoutset"
  | .send _ => "sendrawtransaction"
  | .fee _ => "estimatesmartfee"

def NodeCall.valid : NodeCall → Bool
  | .scan ds => scanOk ds
  | .send h => rawTxOk h
  | .fee n => confOk n

def joinComma : List (List Nat) → List Nat
  | [] => []
  | [x] => x
  | x :: xs => x ++ [44] ++ joinComma xs

def NodeCall.params : NodeCall → List Nat
  | .scan ds => str "\"start\",[" ++ joinComma (ds.map quote) ++ str "]"
  | .send h => quote h
  | .fee n => str (toString n)

/-- `{"id":<id>,"method":"<method>","params":[<params>]}`. -/
def frame (id : Nat) (method : String) (params : List Nat) : List Nat :=
  str "{\"id\":" ++ str (toString id) ++ str ",\"method\":\"" ++ str method ++
    str "\",\"params\":[" ++ params ++ str "]}"

/-- `Request::new_node`: `none` is `Error::IdExhausted` or `Error::InvalidRequest`. -/
def encodeNode (id : Nat) (c : NodeCall) : Option (List Nat) :=
  if idOk id && c.valid then some (frame id c.method c.params) else none

theorem scan_count_bounded (ds : List (List Nat)) (h : scanOk ds = true) :
    1 ≤ ds.length ∧ ds.length ≤ maxDescriptors := by
  unfold scanOk at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1

theorem scan_descriptor_bounded (ds : List (List Nat)) (h : scanOk ds = true) :
    ∀ d ∈ ds, 1 ≤ d.length ∧ d.length ≤ maxDescriptorLen ∧ ∀ c ∈ d, 32 ≤ c ∧ c ≤ 126 := by
  intro d hd
  unfold scanOk at h
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  have hd' := h.2 d hd
  unfold descriptorOk at hd'
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hd'
  exact ⟨hd'.1.1, hd'.1.2, hd'.2⟩

theorem conf_target_range (n : Nat) : confOk n = true ↔ 1 ≤ n ∧ n ≤ 1008 := by
  unfold confOk maxConfTarget
  simp only [decide_eq_true_eq]

theorem raw_tx_hex_shape (h : List Nat) (hv : rawTxOk h = true) :
    h.length % 2 = 0 ∧ 2 ≤ h.length ∧ h.length ≤ maxRawTxHexLen ∧ ∀ c ∈ h, isHex c = true := by
  unfold rawTxOk rawLenOk at hv
  simp only [Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at hv
  exact ⟨hv.1.2.2, hv.1.1, hv.1.2.1, hv.2⟩

/-- Escaping a printable descriptor at most doubles it, so one request carries at most
64 descriptors of 1024 escaped bytes. -/
theorem escape_printable_len (d : List Nat) (h : ∀ c ∈ d, 32 ≤ c ∧ c ≤ 126) :
    (escape d).length ≤ 2 * d.length := by
  induction d with
  | nil => simp [escape]
  | cons c r ih =>
    have hc := h c (List.mem_cons_self ..)
    have hr := ih (fun x hx => h x (List.mem_cons_of_mem _ hx))
    have key : ∀ c, c < 127 → 32 ≤ c → (escape1 c).length ≤ 2 := by decide
    have := key c (by omega) hc.1
    simp only [escape, List.flatMap_cons, List.length_append, List.length_cons] at hr ⊢
    omega

/-- A request is produced only for an in-range id and a valid call; every produced
request is the `{id,method,params}` frame with the method fixed by the constructor. -/
theorem encode_some_valid (id : Nat) (c : NodeCall) (b : List Nat)
    (h : encodeNode id c = some b) :
    idOk id = true ∧ c.valid = true ∧ b = frame id c.method c.params := by
  unfold encodeNode at h
  split at h
  · rename_i hv
    simp only [Bool.and_eq_true] at hv
    simp only [Option.some.injEq] at h
    exact ⟨hv.1, hv.2, h.symm⟩
  · simp at h

theorem encode_invalid_rejected (id : Nat) (c : NodeCall) (h : c.valid = false) :
    encodeNode id c = none := by
  simp [encodeNode, h]

theorem encode_bad_id_rejected (id : Nat) (c : NodeCall) (h : idOk id = false) :
    encodeNode id c = none := by
  simp [encodeNode, h]

/-- The three calls use three distinct fixed method names, none of which is a
`ReadCall` name or any other RPC. -/
theorem method_names_distinct :
    NodeCall.method (.scan []) ≠ NodeCall.method (.send []) ∧
    NodeCall.method (.scan []) ≠ NodeCall.method (.fee 1) ∧
    NodeCall.method (.send []) ≠ NodeCall.method (.fee 1) := by
  decide

-- Vectors mirrored from the Rust tests in src/lib.rs.
-- `node_call_golden_request_bytes`
example : encodeNode 5 (.fee 6) = some (str "{\"id\":5,\"method\":\"estimatesmartfee\",\"params\":[6]}") := by
  decide
example : encodeNode 4 (.send (str "0200aBff")) =
    some (str "{\"id\":4,\"method\":\"sendrawtransaction\",\"params\":[\"0200aBff\"]}") := by
  decide
example : encodeNode 3 (.scan [str "addr(bcrt1qw508d6)"]) =
    some (str "{\"id\":3,\"method\":\"scantxoutset\",\"params\":[\"start\",[\"addr(bcrt1qw508d6)\"]]}") := by
  decide
example : encodeNode 9 (.scan [str "a", str "b"]) =
    some (str "{\"id\":9,\"method\":\"scantxoutset\",\"params\":[\"start\",[\"a\",\"b\"]]}") := by
  decide
-- `descriptor_json_escaping`: a"b\c
example : encodeNode 1 (.scan [str "a\"b\\c"]) =
    some (str "{\"id\":1,\"method\":\"scantxoutset\",\"params\":[\"start\",[\"a\\\"b\\\\c\"]]}") := by
  decide
-- `descriptor_count_bounds`
example : scanOk [] = false := by decide
example : scanOk (List.replicate 1 [97]) = true := by decide
example : scanOk (List.replicate 64 [97]) = true := by decide
example : scanOk (List.replicate 65 [97]) = false := by decide
-- `descriptor_length_bounds` and `descriptor_charset`
example : descriptorOk [] = false := by decide
set_option maxRecDepth 4096 in
example : descriptorOk (List.replicate 512 97) = true := by decide
set_option maxRecDepth 4096 in
example : descriptorOk (List.replicate 513 97) = false := by decide
example : descriptorOk [32] = true := by decide
example : descriptorOk [126] = true := by decide
example : descriptorOk [31] = false := by decide
example : descriptorOk [127] = false := by decide
example : descriptorOk [233] = false := by decide
-- `raw_tx_hex_bounds`
example : rawTxOk [] = false := by decide
example : rawTxOk [48] = false := by decide
example : rawTxOk [48, 48] = true := by decide
example : rawTxOk (str "aAfF09") = true := by decide
example : rawTxOk (str "abc") = false := by decide
example : rawTxOk (str "zz") = false := by decide
example : rawLenOk 800000 = true := by decide
example : rawLenOk 800001 = false := by decide
example : rawLenOk 800002 = false := by decide
-- `conf_target_bounds`
example : confOk 0 = false := by decide
example : confOk 1 = true := by decide
example : confOk 1008 = true := by decide
example : confOk 1009 = false := by decide
-- `node_request_id_bounds`
example : encodeNode 0 (.fee 6) = none := by decide
example : encodeNode (maxWire + 1) (.fee 6) = none := by decide

end TlRpcClient
