//! The `ninomae` command line tool.

use clap::{Args, Parser, Subcommand};
use ninomae::schema::Kind;
use ninomae::source::ValueAssignment;
use ninomae::{Error, ErrorKind, Rules, Schema, Type, Value};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Exit status: a value could not be encoded or decoded.
const EXIT_DATA: u8 = 1;
/// Exit status: an ASN.1 schema is invalid. (Usage errors exit with 2.)
const EXIT_SCHEMA: u8 = 3;
/// Exit status: a file could not be read or written.
const EXIT_IO: u8 = 4;

#[derive(Parser)]
#[command(
    name = "ninomae",
    version,
    about = "ASN.1 toolkit: compile value notation to DER/BER and decode it back",
    args_conflicts_with_subcommands = true,
    arg_required_else_help = true,
    after_help = "With a FILE and no command, `ninomae FILE -o OUT` is `ninomae compile FILE -o OUT`.\n\n\
                  Exit status: 0 success, 1 a value could not be encoded or decoded,\n\
                  2 usage error, 3 invalid ASN.1 schema, 4 file could not be read or written."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    compile: CompileArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new project directory with an example module
    New {
        /// Name of the project directory to create
        name: String,
    },
    /// Encode the value assignments of ASN.1 modules
    Compile(CompileArgs),
    /// Decode BER/DER files to ASN.1 value notation or JSON (JER)
    Decode(DecodeArgs),
    /// Show the structure of a BER/DER file without a schema
    View {
        /// File to show (binary or PEM)
        file: PathBuf,
    },
    /// Check ASN.1 modules and their value assignments without writing anything
    Check {
        /// Modules to check; defaults to src/*.asn1
        files: Vec<PathBuf>,
    },
}

#[derive(Args, Default)]
struct CompileArgs {
    /// Module to compile; without it, every src/*.asn1 of the project
    file: Option<PathBuf>,
    /// Write BER output (.ber). The BER written is the DER encoding
    #[arg(short, long)]
    ber: bool,
    /// Write DER output (.der); the default when neither -b nor -d is given
    #[arg(short, long)]
    der: bool,
    /// Write the encoding of a single value to this file (requires FILE)
    #[arg(short, long, requires = "file")]
    output: Option<PathBuf>,
    /// Name of the value to encode with -o, if the module has several
    #[arg(long, requires = "output")]
    value: Option<String>,
    /// Also encode constants (values of type INTEGER, BOOLEAN, OBJECT IDENTIFIER)
    #[arg(long)]
    all: bool,
    /// Additional modules that FILE imports from
    #[arg(short, long = "schema", value_name = "FILE")]
    schemas: Vec<PathBuf>,
}

#[derive(Args)]
struct DecodeArgs {
    /// A BER/DER file (binary or PEM), or the name of a module in src/ whose
    /// compiled values in target/encode/ are decoded
    target: String,
    /// Write ASN.1 value notation (.asn1); the default when neither -a nor -j is given
    #[arg(short, long)]
    asn1: bool,
    /// Write JSON following the JSON Encoding Rules (.jer)
    #[arg(short, long)]
    jer: bool,
    /// Type of the encoded value, as Type or Module.Type; guessed if omitted
    #[arg(short = 't', long = "type", value_name = "TYPE")]
    ty: Option<String>,
    /// Modules defining the type; defaults to src/*.asn1
    #[arg(short, long = "schema", value_name = "FILE")]
    schemas: Vec<PathBuf>,
    /// Reject input that is not canonical DER (by default all BER is accepted)
    #[arg(long)]
    strict: bool,
    /// Print to standard output instead of writing files under target/decode/
    #[arg(long)]
    stdout: bool,
}

/// A failure with the exit status it maps to.
struct Failure {
    code: u8,
    message: String,
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match e.kind {
            ErrorKind::Io => EXIT_IO,
            ErrorKind::Schema => EXIT_SCHEMA,
            _ => EXIT_DATA,
        };
        Failure {
            code,
            message: e.to_string(),
        }
    }
}

fn io_failure(action: &str, path: &Path, e: std::io::Error) -> Failure {
    Failure {
        code: EXIT_IO,
        message: format!("cannot {action} {}: {e}", path.display()),
    }
}

fn failure(code: u8, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::New { name }) => new_project(&name),
        Some(Command::Compile(args)) => compile(&args),
        Some(Command::Decode(args)) => decode(&args),
        Some(Command::View { file }) => view(&file),
        Some(Command::Check { files }) => check(&files),
        None => compile(&cli.compile),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("error: {}", f.message);
            ExitCode::from(f.code)
        }
    }
}

fn status(verb: &str, rest: impl std::fmt::Display) {
    eprintln!("{verb:>12} {rest}");
}

fn write_file(path: &Path, contents: &[u8]) -> Result<(), Failure> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| io_failure("create", parent, e))?;
    }
    std::fs::write(path, contents).map_err(|e| io_failure("write", path, e))
}

/// The `.asn1` files of the project in the current directory, sorted.
fn project_sources() -> Result<Vec<PathBuf>, Failure> {
    let src = Path::new("src");
    let entries = std::fs::read_dir(src).map_err(|_| {
        failure(
            EXIT_IO,
            "no src/ directory here; run this inside a project (see `ninomae new`) or name the files",
        )
    })?;
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "asn1" || x == "asn"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(failure(EXIT_IO, "src/ contains no .asn1 files"));
    }
    Ok(files)
}

fn load(files: &[PathBuf]) -> Result<Schema, Failure> {
    let schema = Schema::load_files(files).map_err(|e| {
        // Anything that stops a schema from loading is a schema problem,
        // except not being able to read the file at all.
        let code = if e.kind == ErrorKind::Io {
            EXIT_IO
        } else {
            EXIT_SCHEMA
        };
        failure(code, e.to_string())
    })?;
    for warning in &schema.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(schema)
}

fn new_project(name: &str) -> Result<(), Failure> {
    let root = Path::new(name);
    let stem = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| n.chars().next().is_some_and(|c| c.is_ascii_alphabetic()))
        .ok_or_else(|| failure(2, "the project name must start with a letter"))?;
    if root.exists() {
        return Err(failure(EXIT_IO, format!("{name} already exists")));
    }
    // A module reference starts with an uppercase letter and uses only
    // letters, digits and single hyphens.
    let mut module = String::new();
    for c in stem.chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if !(c == '-' && module.ends_with('-')) {
            module.push(c);
        }
    }
    let module = module.trim_end_matches('-');
    let module = format!("{}{}", module[..1].to_ascii_uppercase(), &module[1..]);
    let source = format!(
        "{module} DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n\n\
         Greeting ::= SEQUENCE {{\n  \
           message  UTF8String,\n  \
           count    INTEGER (1..10) DEFAULT 1,\n  \
           urgent   BOOLEAN OPTIONAL\n\
         }}\n\n\
         hello Greeting ::= {{ message \"Hello, world!\", count 3 }}\n\n\
         END\n"
    );
    write_file(
        &root.join("src").join(format!("{stem}.asn1")),
        source.as_bytes(),
    )?;
    write_file(&root.join(".gitignore"), b"/target\n")?;
    std::fs::create_dir_all(root.join("precompiled"))
        .map_err(|e| io_failure("create", &root.join("precompiled"), e))?;
    status("Created", format!("project `{name}`"));
    Ok(())
}

/// Constants are values of the built-in types kept visible to the schema
/// parser; they are not encoded unless asked for.
fn is_constant(assignment: &ValueAssignment) -> bool {
    assignment.hidden_type.is_none()
}

fn compile(args: &CompileArgs) -> Result<(), Failure> {
    let (files, single) = match &args.file {
        Some(file) => {
            let mut files = vec![file.clone()];
            files.extend(args.schemas.iter().cloned());
            (files, true)
        }
        None => (project_sources()?, false),
    };
    let schema = load(&files)?;

    if let Some(output) = &args.output {
        let main_file = files[0].display().to_string();
        let candidates: Vec<&ValueAssignment> = schema
            .values()
            .iter()
            .filter(|v| v.file.as_deref() == Some(main_file.as_str()))
            .filter(|v| match &args.value {
                Some(name) => &v.name == name,
                None => args.all || !is_constant(v),
            })
            .collect();
        let assignment = match candidates[..] {
            [one] => one,
            [] => {
                return Err(failure(
                    EXIT_DATA,
                    match &args.value {
                        Some(name) => format!("{main_file} has no value named {name}"),
                        None => format!("{main_file} has no value assignment to encode"),
                    },
                ))
            }
            _ => {
                return Err(failure(
                    EXIT_DATA,
                    format!(
                        "{main_file} has several values ({}); choose one with --value",
                        candidates
                            .iter()
                            .map(|v| v.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ))
            }
        };
        let (ty, value) = schema.evaluate(assignment)?;
        let encoded = schema
            .encode(&ty, &value)
            .map_err(|e| locate(e, assignment))?;
        write_file(output, &encoded)?;
        status(
            "Encoded",
            format!("{} ({} bytes)", output.display(), encoded.len()),
        );
        return Ok(());
    }

    let mut formats = Vec::new();
    if args.ber {
        formats.push("ber");
    }
    if args.der || !args.ber {
        formats.push("der");
    }
    let mut encoded_count = 0;
    let mut failures = 0;
    let sources: &[PathBuf] = if single { &files[..1] } else { &files };
    for file in sources {
        let name = file.display().to_string();
        let stem = file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module");
        status("Compiling", format!("{stem} ({name})"));
        for assignment in schema
            .values()
            .iter()
            .filter(|v| v.file.as_deref() == Some(name.as_str()))
        {
            if is_constant(assignment) && !args.all {
                continue;
            }
            let result = schema.evaluate(assignment).and_then(|(ty, value)| {
                schema
                    .encode(&ty, &value)
                    .map_err(|e| locate(e, assignment))
            });
            match result {
                Ok(encoded) => {
                    for format in &formats {
                        let path = Path::new("target")
                            .join("encode")
                            .join(stem)
                            .join(format!("{}.{format}", assignment.name));
                        write_file(&path, &encoded)?;
                        status(
                            "Encoded",
                            format!("{} ({} bytes)", path.display(), encoded.len()),
                        );
                    }
                    encoded_count += 1;
                }
                Err(e) => {
                    eprintln!("error: value {}: {e}", assignment.name);
                    failures += 1;
                }
            }
        }
    }
    if failures > 0 {
        return Err(failure(
            EXIT_DATA,
            format!("{failures} value(s) could not be encoded ({encoded_count} succeeded)"),
        ));
    }
    status("Finished", format!("{encoded_count} value(s)"));
    Ok(())
}

/// Point an encoding error at the value assignment it came from.
fn locate(e: Error, assignment: &ValueAssignment) -> Error {
    let e = e.at_position(assignment.line, assignment.column);
    match &assignment.file {
        Some(file) => e.in_file(file.clone()),
        None => e,
    }
}

fn read_encoded(path: &Path) -> Result<Vec<u8>, Failure> {
    let raw = std::fs::read(path).map_err(|e| io_failure("read", path, e))?;
    Ok(ninomae::pem::decode_pem_or_binary(&raw)?)
}

/// Find the type of `bytes` by trying every type of the schema.
fn guess_type(schema: &Schema, bytes: &[u8], rules: Rules) -> Result<(String, Type), Failure> {
    let mut matches = Vec::new();
    for (module, name) in schema.type_names() {
        let ty = Type::reference(module, name);
        // An open type accepts anything and so says nothing.
        let informative = schema
            .resolve(&ty)
            .is_ok_and(|r| !matches!(r.base.kind, Kind::Any) || !r.layers.is_empty());
        if informative && schema.decode(&ty, bytes, rules).is_ok() {
            matches.push((format!("{module}.{name}"), ty));
        }
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
        0 => Err(failure(
            EXIT_DATA,
            "the input does not decode as any type of the schema; use -t TYPE to see why a specific type fails",
        )),
        n => {
            let mut names: Vec<&str> = matches.iter().map(|(name, _)| name.as_str()).take(8).collect();
            if n > names.len() {
                names.push("...");
            }
            Err(failure(
                EXIT_DATA,
                format!("the input decodes as {n} types ({}); choose one with -t TYPE", names.join(", ")),
            ))
        }
    }
}

/// A valid value reference derived from a file stem.
fn value_name(stem: &str) -> String {
    let mut name = String::new();
    for c in stem.chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if !(c == '-' && (name.is_empty() || name.ends_with('-'))) {
            name.push(c);
        }
    }
    let name = name.trim_end_matches('-');
    match name.chars().next() {
        Some(c) if c.is_ascii_alphabetic() => format!("{}{}", c.to_ascii_lowercase(), &name[1..]),
        Some(_) => format!("value-{name}"),
        None => "value".to_string(),
    }
}

struct Rendered {
    asn1: Option<String>,
    jer: Option<String>,
}

fn render(
    schema: &Schema,
    type_name: &str,
    ty: &Type,
    value: &Value,
    name: &str,
    args: &DecodeArgs,
) -> Result<Rendered, Failure> {
    let asn1 = if args.asn1 || !args.jer {
        let notation = ninomae::notation::to_notation(schema, ty, value)?;
        Some(format!("{name} {type_name} ::= {notation}\n"))
    } else {
        None
    };
    let jer = if args.jer {
        let json = ninomae::jer::to_jer(schema, ty, value)?;
        let text =
            serde_json::to_string_pretty(&json).map_err(|e| failure(EXIT_DATA, e.to_string()))?;
        Some(format!("{text}\n"))
    } else {
        None
    };
    Ok(Rendered { asn1, jer })
}

fn emit(rendered: Rendered, out_dir: Option<&Path>, stem: &str) -> Result<(), Failure> {
    for (text, extension) in [(rendered.asn1, "asn1"), (rendered.jer, "jer")] {
        let Some(text) = text else { continue };
        match out_dir {
            Some(dir) => {
                let path = dir.join(format!("{stem}.{extension}"));
                write_file(&path, text.as_bytes())?;
                status("Decoded", path.display());
            }
            None => print!("{text}"),
        }
    }
    Ok(())
}

fn decode(args: &DecodeArgs) -> Result<(), Failure> {
    let rules = if args.strict { Rules::Der } else { Rules::Ber };
    let schema_files = if args.schemas.is_empty() {
        project_sources()?
    } else {
        args.schemas.clone()
    };
    let target_path = Path::new(&args.target);

    if target_path.is_file() {
        let schema = load(&schema_files)?;
        let bytes = read_encoded(target_path)?;
        let (type_name, ty) = match &args.ty {
            Some(name) => (
                name.clone(),
                schema
                    .find_type(name)
                    .map_err(|e| failure(EXIT_SCHEMA, e.to_string()))?,
            ),
            None => guess_type(&schema, &bytes, rules)?,
        };
        let value = schema
            .decode(&ty, &bytes, rules)
            .map_err(|e| e.in_file(args.target.clone()))?;
        let stem = target_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("value");
        let short_name = type_name
            .rsplit('.')
            .next()
            .unwrap_or(&type_name)
            .to_string();
        let display_name = if args.ty.is_some() {
            type_name
        } else {
            short_name
        };
        let rendered = render(&schema, &display_name, &ty, &value, &value_name(stem), args)?;
        // Inside a project the result goes under target/decode/<directory>/.
        let out_dir = (!args.stdout && Path::new("src").is_dir()).then(|| {
            let parent = target_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("files");
            Path::new("target").join("decode").join(parent)
        });
        return emit(rendered, out_dir.as_deref(), stem);
    }

    // Otherwise the target names a module file in src/.
    let module_file = schema_files
        .iter()
        .find(|f| f.file_stem().and_then(|s| s.to_str()) == Some(args.target.as_str()))
        .ok_or_else(|| {
            failure(
                EXIT_IO,
                format!(
                    "{} is neither a file nor the name of a module in src/",
                    args.target
                ),
            )
        })?
        .clone();
    let schema = load(&schema_files)?;
    let encoded_dir = Path::new("target").join("encode").join(&args.target);
    let entries = std::fs::read_dir(&encoded_dir).map_err(|_| {
        failure(
            EXIT_IO,
            format!(
                "{} does not exist; run `ninomae compile` first",
                encoded_dir.display()
            ),
        )
    })?;
    let mut inputs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "der" || x == "ber"))
        .collect();
    inputs.sort();
    // A value compiled to both formats is decoded once.
    inputs.dedup_by_key(|p| p.file_stem().map(|s| s.to_os_string()));
    let module_file_name = module_file.display().to_string();
    let out_dir = (!args.stdout).then(|| Path::new("target").join("decode").join(&args.target));
    let mut failures = 0;
    for input in &inputs {
        let stem = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("value");
        let result = (|| -> Result<(), Failure> {
            let bytes = read_encoded(input)?;
            let assignment = schema
                .values()
                .iter()
                .find(|v| v.file.as_deref() == Some(module_file_name.as_str()) && v.name == stem);
            let (type_name, ty) = match (&args.ty, assignment) {
                (Some(name), _) => (
                    name.clone(),
                    schema
                        .find_type(name)
                        .map_err(|e| failure(EXIT_SCHEMA, e.to_string()))?,
                ),
                (None, Some(assignment)) => {
                    (assignment.type_text.clone(), schema.value_type(assignment)?)
                }
                (None, None) => {
                    let (name, ty) = guess_type(&schema, &bytes, rules)?;
                    (name.rsplit('.').next().unwrap_or(&name).to_string(), ty)
                }
            };
            let value = schema
                .decode(&ty, &bytes, rules)
                .map_err(|e| e.in_file(input.display().to_string()))?;
            let rendered = render(&schema, &type_name, &ty, &value, &value_name(stem), args)?;
            emit(rendered, out_dir.as_deref(), stem)
        })();
        if let Err(f) = result {
            eprintln!("error: {}: {}", input.display(), f.message);
            failures += 1;
        }
    }
    if failures > 0 {
        return Err(failure(
            EXIT_DATA,
            format!("{failures} file(s) could not be decoded"),
        ));
    }
    if inputs.is_empty() {
        return Err(failure(
            EXIT_IO,
            format!("{} contains no .der or .ber files", encoded_dir.display()),
        ));
    }
    Ok(())
}

fn view(file: &Path) -> Result<(), Failure> {
    let bytes = read_encoded(file)?;
    let text = ninomae::view::dump(&bytes).map_err(|e| e.in_file(file.display().to_string()))?;
    print!("{text}");
    Ok(())
}

fn check(files: &[PathBuf]) -> Result<(), Failure> {
    let files = if files.is_empty() {
        project_sources()?
    } else {
        files.to_vec()
    };
    let schema = load(&files)?;
    let mut failures = 0;
    let unusable_types = schema.unusable_types();
    for (module, name, reason) in &unusable_types {
        eprintln!("error: type {module}.{name} cannot be used: {reason}");
    }
    let unusable = unusable_types.len();
    for assignment in schema.values() {
        let result = schema.evaluate(assignment).and_then(|(ty, value)| {
            schema
                .encode(&ty, &value)
                .map_err(|e| locate(e, assignment))
        });
        if let Err(e) = result {
            eprintln!("error: value {}: {e}", assignment.name);
            failures += 1;
        }
    }
    let types = schema.type_names().count();
    println!(
        "{} module(s), {types} type(s) ({unusable} unusable), {} value(s) ({failures} invalid)",
        schema.modules.len(),
        schema.values().len()
    );
    if unusable > 0 {
        return Err(failure(
            EXIT_SCHEMA,
            format!("{unusable} type(s) cannot be used"),
        ));
    }
    if failures > 0 {
        return Err(failure(
            EXIT_DATA,
            format!("{failures} value(s) are invalid"),
        ));
    }
    Ok(())
}
