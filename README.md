# ninomae

An ASN.1 toolkit in Rust: a library that encodes and decodes BER/DER
directly from ASN.1 schemas at run time, and a cargo-like command line tool
built on it.

```console
$ ninomae new hello && cd hello
$ ninomae compile -bd                    # src/*.asn1 -> target/encode/
$ ninomae decode hello -aj               # -> target/decode/ as value notation and JSON
$ ninomae view target/encode/hello/hello.der
    0: SEQUENCE (18 bytes)
    2:   [0] (13 bytes) 48656C6C6F2C20776F726C6421
   17:   [1] (1 bytes) 03
```

No code is generated: a schema is loaded, and values are encoded or decoded
against it. That makes it suited to inspecting, producing and testing
encodings, not to being the hot path of a protocol stack.

## Install

```console
$ cargo install --path .
```

Rust 1.88 or later.

## Command line

A project is a directory with ASN.1 modules in `src/`. Value assignments in
those modules are what gets encoded.

```asn1
-- src/hello.asn1
Hello DEFINITIONS AUTOMATIC TAGS ::= BEGIN

Greeting ::= SEQUENCE {
  message  UTF8String,
  count    INTEGER (1..10) DEFAULT 1,
  urgent   BOOLEAN OPTIONAL
}

hello Greeting ::= { message "Hello, world!", count 3 }

END
```

| Command | What it does |
|---|---|
| `ninomae new NAME` | Create a project with an example module. |
| `ninomae compile [-b] [-d]` | Encode every value assignment of `src/*.asn1` to `target/encode/<module file>/<value>.der` (`-d`, the default) and/or `.ber` (`-b`). |
| `ninomae compile FILE -o OUT` | Encode the one value of `FILE` to `OUT`. `ninomae FILE -o OUT` is the same. `--value NAME` picks one of several. |
| `ninomae decode NAME [-a] [-j]` | Decode everything in `target/encode/NAME/` to `target/decode/NAME/` as value notation (`-a`, `.asn1`, the default) and/or JSON (`-j`, `.jer`). |
| `ninomae decode FILE [-t TYPE]` | Decode one binary or PEM file. Without `-t` the type is found by trying every type of the schema. |
| `ninomae view FILE` | Show the tag-length-value structure of a file. Needs no schema. |
| `ninomae check [FILES]` | Parse the modules and evaluate every value, writing nothing. |

Useful options: `decode --strict` rejects anything that is not canonical
DER; `decode --stdout` prints instead of writing files; `-s FILE` names
schema files instead of using `src/`; `compile --all` also encodes constants
(values of type `INTEGER`, `BOOLEAN` or `OBJECT IDENTIFIER`, which are
otherwise treated as building blocks).

The output of `decode` is itself valid input for `compile`; when what was
decoded was DER, it compiles back to the same bytes.

Errors point at the source or the byte that caused them:

```console
$ ninomae compile
error: value bad: src/v.asn1:3:18: 11 is outside the permitted range (1..10) (in count)
$ ninomae decode precompiled/loose.ber -t Greeting --strict
error: precompiled/loose.ber: indefinite length is not allowed in DER (at byte 0)
```

Exit status: `0` success; `1` a value could not be encoded or decoded;
`2` usage error; `3` invalid ASN.1 schema; `4` a file could not be read or
written.

### A real example: X.509

```console
$ ninomae decode tests/data/certs/root-ecPublicKey-256.pem \
    -s tests/data/schemas/rfc5280.asn1 -t Certificate --strict --stdout
root-ecPublicKey-256 Certificate ::= {
  tbsCertificate {
    version v3,
    serialNumber 143266986699090766294700635381230934788665930,
    ...
```

`cargo run --example build_x509` goes the other way: it writes a certificate
in value notation, encodes it, has `openssl` sign it, and prints a
self-signed certificate that `openssl verify` accepts.

## Library

```rust
use ninomae::{Rules, Schema, Value};

let schema = Schema::parse(
    "Demo DEFINITIONS ::= BEGIN
     Point ::= SEQUENCE { x INTEGER, y INTEGER }
     END",
)?;
let point = schema.find_type("Point")?;

let value = ninomae::notation::parse_value(&schema, &point, "Demo", "{ x 1, y -1 }")?;
let der = schema.encode(&point, &value)?;
assert_eq!(der, [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0xFF]);

let decoded = schema.decode(&point, &der, Rules::Der)?;
assert_eq!(decoded.field("y"), Some(&Value::integer(-1)));
# Ok::<(), ninomae::Error>(())
```

`cargo doc --open` has the full API.

## What is supported

**Encoding rules.** DER for encoding. For decoding, either strict DER
(`Rules::Der`: every departure from the canonical form is an error) or all of
BER (`Rules::Ber`: indefinite lengths, constructed strings, non-minimal
lengths and integers, unordered SETs, explicitly encoded defaults). The
`.ber` files `compile -b` writes contain the DER encoding, which is valid
BER.

**Types.** BOOLEAN, INTEGER of any size (with named numbers), ENUMERATED,
REAL, BIT STRING (with named bits), OCTET STRING, NULL, OBJECT IDENTIFIER,
UTF8String, PrintableString, IA5String, NumericString, VisibleString,
BMPString, UniversalString, TeletexString, VideotexString, GraphicString,
GeneralString, UTCTime, GeneralizedTime, SEQUENCE, SET, SEQUENCE OF, SET OF,
CHOICE, `ANY` and open types.

**Schema features.** Several modules with `IMPORTS`; EXPLICIT, IMPLICIT and
AUTOMATIC tagging; tags of any class and number; OPTIONAL and DEFAULT;
extension markers; value-range and SIZE constraints, which are enforced when
encoding and decoding; value assignments, including references to other
values.

**Safety.** Decoding untrusted bytes cannot panic, recurse without bound
(nesting is limited to 64 levels) or use memory out of proportion to the
input. The crate contains no `unsafe` code.

## What is not supported

- **PER, OER, XER**, and reading JER (JSON is output only).
- **Information object classes and parameterized types** (X.681 to X.683).
  A type that uses them is reported as unusable; the rest of the module
  works. As a result `ANY DEFINED BY` and open-type fields are not resolved
  through their object sets: such a value is shown as the hex string of its
  encoding. In value notation it can be written that way (`'0500'H`) or as
  `Type : value`.
- **RELATIVE-OID, TIME and the other X.680 time types, EMBEDDED PDV,
  EXTERNAL, CHARACTER STRING, selection types, `COMPONENTS OF`**, and more
  than one tag written directly on a type (`[0] EXPLICIT [1] INTEGER`; put
  the inner tag on a named type instead).
- **Constraints other than value ranges and SIZE** (permitted alphabets,
  `WITH COMPONENTS`, patterns, extensible constraints) are parsed and not
  enforced.
- **Unknown extension additions** in an extensible type are skipped when
  decoding, not preserved, so re-encoding such a value drops them. Unknown
  values of an extensible ENUMERATED are an error.
- **REAL** values are held as `f64`. Base-10 encodings are read under BER
  only, and a binary encoding whose mantissa exceeds 53 bits is rejected
  rather than rounded.
- **TeletexString, VideotexString, GraphicString and GeneralString** are
  read as ISO 8859-1, which is how they are used in practice but not what
  their standards say.
- **Schemas are trusted input.** Module syntax is parsed by the
  [`rasn-compiler`](https://crates.io/crates/rasn-compiler) crate, which
  reports syntax errors only by the definition they occur in, and which has
  not been hardened against hostile schemas here.
- **No cryptography**: signatures are neither produced nor checked.

## How it is tested

- Unit tests of every primitive against hand-checked encodings.
- Property tests (`tests/roundtrip.rs`) that generate random values from the
  schema model itself and check that encode-then-decode is the identity,
  that value notation round-trips, and that mangled encodings are never
  accepted as DER unless they are exactly the canonical encoding of what
  they decode to.
- The modules of ten RFCs (`tests/data/schemas`) as a schema corpus.
- Real certificates, decoded strictly and re-encoded byte for byte: nine
  vendored in `tests/data/certs`, plus the system trust store when present.
- Cross-checks against the `openssl` command, when present: the TLV
  structure of every certificate matches `openssl asn1parse`, values this
  crate encodes are read back identically by OpenSSL, and the generated
  certificate verifies.
- Every command in this README, run through the real binary
  (`tests/cli.rs`).
- Miri on the unit tests.
- Two [`cargo fuzz`](https://github.com/rust-fuzz/cargo-fuzz) targets in
  `fuzz/`, which assert the same properties on arbitrary input. CI runs
  them for a few minutes per push; longer runs are up to you:

  ```console
  $ cargo +nightly fuzz run decode fuzz/corpus/decode fuzz/seeds/decode
  $ cargo +nightly fuzz run notation fuzz/corpus/notation fuzz/seeds/notation
  ```

## References

The ITU-T Recommendations this implements are in `references/ITU T-REC`:
X.680 (the notation) and X.690 (BER, CER and DER) are the ones that matter
here. JSON output follows X.697.

## Licence

MIT; see [LICENSE](LICENSE). The test schemas are from IETF RFCs under their
own terms; see `tests/data/schemas/README.md`.
