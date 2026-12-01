//! Runs the `ninomae` binary through every command shown in the README.

use std::path::Path;
use std::process::{Command, Output};

fn ninomae(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ninomae"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("the binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Run and require the given exit status.
fn run(dir: &Path, args: &[&str], status: i32) -> Output {
    let output = ninomae(dir, args);
    assert_eq!(
        output.status.code(),
        Some(status),
        "ninomae {}\nstdout: {}\nstderr: {}",
        args.join(" "),
        stdout(&output),
        stderr(&output)
    );
    output
}

fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path.as_ref())
        .unwrap_or_else(|e| panic!("{}: {e}", path.as_ref().display()))
}

/// A fresh project made by `ninomae new hello`.
fn new_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    run(dir.path(), &["new", "hello"], 0);
    let project = dir.path().join("hello");
    (dir, project)
}

const HELLO_DER: [u8; 20] = [
    0x30, 0x12, 0x80, 0x0D, b'H', b'e', b'l', b'l', b'o', b',', b' ', b'w', b'o', b'r', b'l', b'd',
    b'!', 0x81, 0x01, 0x03,
];

#[test]
fn new_creates_a_project_that_compiles() {
    let (dir, project) = new_project();
    assert!(project.join("src/hello.asn1").is_file());
    assert!(project.join("precompiled").is_dir());
    assert_eq!(read(project.join(".gitignore")), "/target\n");
    run(&project, &["check"], 0);
    // refusing to overwrite is an I/O failure
    run(dir.path(), &["new", "hello"], 4);
    run(dir.path(), &["new", "9lives"], 2);
}

#[test]
fn compile_writes_ber_and_der() {
    let (_dir, project) = new_project();
    let output = run(&project, &["compile", "-bd"], 0);
    assert!(stderr(&output).contains("Encoded target/encode/hello/hello.der (20 bytes)"));
    assert_eq!(
        std::fs::read(project.join("target/encode/hello/hello.der")).unwrap(),
        HELLO_DER
    );
    assert_eq!(
        std::fs::read(project.join("target/encode/hello/hello.ber")).unwrap(),
        HELLO_DER
    );

    // the default is DER only
    std::fs::remove_dir_all(project.join("target")).unwrap();
    run(&project, &["compile"], 0);
    assert!(project.join("target/encode/hello/hello.der").is_file());
    assert!(!project.join("target/encode/hello/hello.ber").exists());
}

#[test]
fn decode_a_compiled_module_to_asn1_and_jer() {
    let (_dir, project) = new_project();
    run(&project, &["compile", "-bd"], 0);
    run(&project, &["decode", "hello", "-aj"], 0);
    assert_eq!(
        read(project.join("target/decode/hello/hello.asn1")),
        "hello Greeting ::= { message \"Hello, world!\", count 3 }\n"
    );
    let jer: serde_json::Value =
        serde_json::from_str(&read(project.join("target/decode/hello/hello.jer"))).unwrap();
    assert_eq!(
        jer,
        serde_json::json!({ "message": "Hello, world!", "count": 3 })
    );

    // default output is value notation only, and --stdout writes no files
    std::fs::remove_dir_all(project.join("target/decode")).unwrap();
    let output = run(&project, &["decode", "hello", "--stdout"], 0);
    assert_eq!(
        stdout(&output),
        "hello Greeting ::= { message \"Hello, world!\", count 3 }\n"
    );
    assert!(!project.join("target/decode").exists());
}

#[test]
fn decode_a_precompiled_file_guessing_its_type() {
    let (_dir, project) = new_project();
    std::fs::write(project.join("precompiled/some.ber"), HELLO_DER).unwrap();
    run(&project, &["decode", "precompiled/some.ber", "-aj"], 0);
    assert_eq!(
        read(project.join("target/decode/precompiled/some.asn1")),
        "some Greeting ::= { message \"Hello, world!\", count 3 }\n"
    );
    assert!(project.join("target/decode/precompiled/some.jer").is_file());

    // explicit type, PEM input, strict DER
    let pem = "-----BEGIN GREETING-----\nMBKADUhlbGxvLCB3b3JsZCGBAQM=\n-----END GREETING-----\n";
    std::fs::write(project.join("precompiled/some.pem"), pem).unwrap();
    let output = run(
        &project,
        &[
            "decode",
            "precompiled/some.pem",
            "-t",
            "Hello.Greeting",
            "--strict",
            "--stdout",
            "-j",
        ],
        0,
    );
    assert!(stdout(&output).contains("\"count\": 3"));
}

#[test]
fn decoded_notation_compiles_back_to_the_same_bytes() {
    let (_dir, project) = new_project();
    run(&project, &["compile"], 0);
    let decoded = stdout(&run(&project, &["decode", "hello", "--stdout"], 0));
    let module =
        format!("Again DEFINITIONS ::= BEGIN\nIMPORTS Greeting FROM Hello;\n{decoded}END\n");
    std::fs::write(project.join("src/again.asn1"), module).unwrap();
    run(&project, &["compile"], 0);
    assert_eq!(
        std::fs::read(project.join("target/encode/again/hello.der")).unwrap(),
        HELLO_DER
    );
}

#[test]
fn ber_input_is_accepted_unless_strict() {
    let (_dir, project) = new_project();
    // the same value with an indefinite-length SEQUENCE
    let mut ber = vec![0x30, 0x80];
    ber.extend_from_slice(&HELLO_DER[2..]);
    ber.extend_from_slice(&[0x00, 0x00]);
    std::fs::write(project.join("precompiled/loose.ber"), &ber).unwrap();
    let output = run(
        &project,
        &["decode", "precompiled/loose.ber", "--stdout"],
        0,
    );
    assert!(stdout(&output).contains("count 3"));
    let output = run(
        &project,
        &[
            "decode",
            "precompiled/loose.ber",
            "-t",
            "Greeting",
            "--strict",
            "--stdout",
        ],
        1,
    );
    assert!(
        stderr(&output)
            .contains("precompiled/loose.ber: indefinite length is not allowed in DER (at byte 0)"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn single_file_mode_with_and_without_the_command() {
    let (_dir, project) = new_project();
    run(&project, &["src/hello.asn1", "-o", "hello.ber"], 0);
    assert_eq!(std::fs::read(project.join("hello.ber")).unwrap(), HELLO_DER);
    run(
        &project,
        &["compile", "src/hello.asn1", "-o", "out/nested/hello.der"],
        0,
    );
    assert_eq!(
        std::fs::read(project.join("out/nested/hello.der")).unwrap(),
        HELLO_DER
    );

    // several values: one must be chosen
    let source = read(project.join("src/hello.asn1")).replace(
        "END",
        "bye Greeting ::= { message \"Bye\" }\nlimit INTEGER ::= 10\nEND",
    );
    std::fs::write(project.join("src/hello.asn1"), source).unwrap();
    let output = run(&project, &["src/hello.asn1", "-o", "x.der"], 1);
    assert!(stderr(&output).contains("several values (hello, bye); choose one with --value"));
    run(
        &project,
        &["src/hello.asn1", "-o", "bye.der", "--value", "bye"],
        0,
    );
    assert_eq!(
        std::fs::read(project.join("bye.der")).unwrap(),
        [0x30, 0x05, 0x80, 0x03, b'B', b'y', b'e']
    );
    // constants are only encoded on request
    run(&project, &["compile"], 0);
    assert!(!project.join("target/encode/hello/limit.der").exists());
    run(&project, &["compile", "--all"], 0);
    assert_eq!(
        std::fs::read(project.join("target/encode/hello/limit.der")).unwrap(),
        [0x02, 0x01, 0x0A]
    );
}

#[test]
fn view_shows_structure_without_a_schema() {
    let (_dir, project) = new_project();
    run(&project, &["compile"], 0);
    let output = run(&project, &["view", "target/encode/hello/hello.der"], 0);
    assert_eq!(
        stdout(&output),
        "    0: SEQUENCE (18 bytes)\n    2:   [0] (13 bytes) 48656C6C6F2C20776F726C6421\n   17:   [1] (1 bytes) 03\n"
    );
    std::fs::write(project.join("broken.der"), [0x30, 0x05, 0x02]).unwrap();
    let output = run(&project, &["view", "broken.der"], 1);
    assert!(
        stderr(&output).starts_with("error: broken.der: "),
        "{}",
        stderr(&output)
    );
    run(&project, &["view", "missing.der"], 4);
}

#[test]
fn errors_name_the_file_line_and_column() {
    let (_dir, project) = new_project();
    let source = "V DEFINITIONS ::= BEGIN\nIMPORTS Greeting FROM Hello;\n\
                  bad Greeting ::= { message \"x\", count 11 }\n\
                  worse Greeting ::= { mesage \"x\" }\nEND\n";
    std::fs::write(project.join("src/v.asn1"), source).unwrap();
    let output = run(&project, &["compile"], 1);
    let text = stderr(&output);
    assert!(
        text.contains("src/v.asn1:3:18: 11 is outside the permitted range (1..10) (in count)"),
        "{text}"
    );
    assert!(
        text.contains("src/v.asn1:4:22: no component named `mesage`"),
        "{text}"
    );
    // the valid module is still compiled
    assert!(project.join("target/encode/hello/hello.der").is_file());
    assert!(
        text.contains("2 value(s) could not be encoded (1 succeeded)"),
        "{text}"
    );
    run(&project, &["check"], 1);

    std::fs::write(
        project.join("src/v.asn1"),
        "V DEFINITIONS ::= BEGIN\n  A ::= SEQUENCE { a INTEGER,, }\nEND\n",
    )
    .unwrap();
    let output = run(&project, &["compile"], 3);
    assert!(
        stderr(&output).contains("src/v.asn1:2:3: ASN.1 syntax error"),
        "{}",
        stderr(&output)
    );

    std::fs::write(
        project.join("src/v.asn1"),
        "V DEFINITIONS ::= BEGIN\nA ::= SEQUENCE { a Missing }\nEND\n",
    )
    .unwrap();
    let output = run(&project, &["check"], 3);
    assert!(stderr(&output).contains("type V.A cannot be used: a: type Missing is not defined"));
}

#[test]
fn exit_statuses() {
    let (dir, project) = new_project();
    // usage errors
    run(&project, &[], 2);
    run(&project, &["frobnicate", "--now"], 2);
    run(&project, &["compile", "-o", "x.der"], 2);
    // not in a project
    run(dir.path(), &["compile"], 4);
    run(dir.path(), &["check"], 4);
    // nothing compiled yet
    let output = run(&project, &["decode", "hello"], 4);
    assert!(stderr(&output).contains("run `ninomae compile` first"));
    run(&project, &["decode", "nonexistent"], 4);
    // data that fits no type, and an unknown type
    std::fs::write(project.join("precompiled/int.der"), [0x02, 0x01, 0x05]).unwrap();
    run(&project, &["decode", "precompiled/int.der"], 1);
    run(
        &project,
        &["decode", "precompiled/int.der", "-t", "Nope"],
        3,
    );
    run(&project, &["--version"], 0);
    run(&project, &["--help"], 0);
}

#[test]
fn ambiguous_type_guess_asks_for_a_type() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/m.asn1"),
        "M DEFINITIONS ::= BEGIN\nA ::= INTEGER\nB ::= INTEGER (0..10)\nC ::= BOOLEAN\nEND\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("five.der"), [0x02, 0x01, 0x05]).unwrap();
    let output = run(dir.path(), &["decode", "five.der", "--stdout"], 1);
    assert!(
        stderr(&output).contains("decodes as 2 types (M.A, M.B); choose one with -t TYPE"),
        "{}",
        stderr(&output)
    );
    let output = run(
        dir.path(),
        &["decode", "five.der", "--stdout", "-t", "B"],
        0,
    );
    assert_eq!(stdout(&output), "five B ::= 5\n");
    // schemas can be named instead of found in src/
    let output = run(
        dir.path(),
        &[
            "decode",
            "five.der",
            "--stdout",
            "-t",
            "A",
            "-s",
            "src/m.asn1",
        ],
        0,
    );
    assert_eq!(stdout(&output), "five A ::= 5\n");
}

#[test]
fn certificate_decodes_from_pem_with_the_rfc_schema() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = run(
        root,
        &[
            "decode",
            "tests/data/certs/root-ecPublicKey-256.pem",
            "-s",
            "tests/data/schemas/rfc5280.asn1",
            "-t",
            "Certificate",
            "--strict",
            "--stdout",
            "-aj",
        ],
        0,
    );
    let text = stdout(&output);
    assert!(
        text.starts_with(
            "root-ecPublicKey-256 Certificate ::= {\n  tbsCertificate {\n    version v3,"
        ),
        "{text}"
    );
    assert!(
        text.contains("\"notBefore\": {\n        \"utcTime\": \"150526000000Z\""),
        "{text}"
    );
    let view = run(
        root,
        &["view", "tests/data/certs/root-ecPublicKey-256.pem"],
        0,
    );
    assert!(stdout(&view).contains("OBJECT IDENTIFIER (8 bytes) 1.2.840.10045.4.3.2"));
    assert!(stdout(&view).contains("encapsulates"));
}
