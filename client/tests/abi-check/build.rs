//! Generates a C file that lists every constant, struct layout and function of the SDK's
//! headers and compiles it with the target's C compiler, and compiles the headers once
//! more as C++, which is how most games include them.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const HEADERS: [&str; 2] = ["carthago_sentinel.h", "carthago_gameserver.h"];

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        out.push(' ');
        rest = match rest[i..].find("*/") {
            Some(j) => &rest[i + j + 2..],
            None => "",
        };
    }
    out.push_str(rest);
    out
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The last identifier of a declaration such as `const char* name` or `char id[N]`.
fn last_ident(decl: &str) -> Option<&str> {
    let decl = decl.split('[').next()?.trim_end();
    let start = decl.rfind(|c: char| !is_ident(c)).map_or(0, |i| i + 1);
    let id = &decl[start..];
    (!id.is_empty()).then_some(id)
}

#[derive(Default)]
struct Parsed {
    constants: Vec<String>,
    structs: Vec<(String, Vec<String>)>,
    functions: Vec<(String, usize)>,
}

fn parse(src: &str, out: &mut Parsed) {
    let src = strip_comments(src);
    let mut code = String::new();
    for line in src.lines() {
        let t = line.trim();
        if let Some(def) = t.strip_prefix("#define ") {
            let mut parts = def.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or_default();
            let has_value = parts.next().is_some_and(|v| !v.trim().is_empty());
            if has_value && !name.contains('(') {
                out.constants.push(name.to_owned());
            }
        } else if !t.starts_with('#') && t != "extern \"C\" {" {
            code.push_str(line);
            code.push('\n');
        }
    }
    // Statements at brace depth 0, with `{ ... }` bodies kept inside them.
    let mut depth = 0usize;
    let mut stmt = String::new();
    for c in code.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if c == ';' && depth == 0 {
            statement(stmt.trim(), out);
            stmt.clear();
        } else {
            stmt.push(c);
        }
    }
}

fn statement(s: &str, out: &mut Parsed) {
    // The brace that closes `extern "C" {` is left over in front of what follows it.
    let s = s.trim_start_matches('}').trim();
    if let Some(rest) = s.strip_prefix("typedef enum") {
        if let (Some(a), Some(b)) = (rest.find('{'), rest.rfind('}')) {
            for item in rest[a + 1..b].split(',') {
                if let Some(name) = item.split('=').next().map(str::trim) {
                    if !name.is_empty() {
                        out.constants.push(name.to_owned());
                    }
                }
            }
        }
    } else if let Some(rest) = s.strip_prefix("typedef struct") {
        if let (Some(a), Some(b)) = (rest.find('{'), rest.rfind('}')) {
            let name = rest[b + 1..].trim().to_owned();
            let fields = rest[a + 1..b]
                .split(';')
                .filter_map(last_ident)
                .map(str::to_owned)
                .collect();
            out.structs.push((name, fields));
        }
    } else if !s.starts_with("typedef") {
        if let (Some(a), Some(b)) = (s.find('('), s.rfind(')')) {
            if let Some(name) = last_ident(&s[..a]) {
                let args = s[a + 1..b].trim();
                let n = if args.is_empty() || args == "void" {
                    0
                } else {
                    args.split(',').count()
                };
                out.functions.push((name.to_owned(), n));
            }
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let include = manifest.join("../../../sdk/native/include");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("out dir"));
    let mut parsed = Parsed::default();
    let mut c = String::from("#include <stddef.h>\n#define CARTHAGO_DEV_HOOKS 1\n");
    for h in HEADERS {
        let path = include.join(h);
        println!("cargo:rerun-if-changed={}", path.display());
        let src =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        parse(&src, &mut parsed);
        let _ = writeln!(c, "#include \"{h}\"");
    }
    c.push_str("typedef struct { const char* name; long long value; } Entry;\nstatic const Entry ENTRIES[] = {\n");
    for name in &parsed.constants {
        let _ = writeln!(c, "  {{\"{name}\", (long long)({name})}},");
    }
    for (name, fields) in &parsed.structs {
        let _ = writeln!(c, "  {{\"sizeof {name}\", (long long)sizeof({name})}},");
        for f in fields {
            let _ = writeln!(c, "  {{\"{name}.{f}\", (long long)offsetof({name}, {f})}},");
        }
    }
    for (name, args) in &parsed.functions {
        let _ = writeln!(c, "  {{\"fn {name}\", {args}}},");
    }
    c.push_str(
        "};\nconst Entry* carthago_abi_check_entries(size_t* n) {\n  *n = sizeof ENTRIES / sizeof ENTRIES[0];\n  return ENTRIES;\n}\n",
    );
    let probe = out_dir.join("probe.c");
    std::fs::write(&probe, c).expect("write probe.c");
    compile(&include, &probe, false, "carthago_abi_probe");

    // The same headers as C++: they must compile, nothing more.
    let cpp = out_dir.join("probe_cpp.cpp");
    let mut src = String::from("#define CARTHAGO_DEV_HOOKS 1\n");
    for h in HEADERS {
        let _ = writeln!(src, "#include \"{h}\"");
    }
    src.push_str("extern \"C\" int carthago_abi_check_cpp(void) { return (int)sizeof(CarthagoConfig) + (int)sizeof(CarthagoGsConfig); }\n");
    std::fs::write(&cpp, src).expect("write probe_cpp.cpp");
    compile(&include, &cpp, true, "carthago_abi_probe_cpp");
}

fn compile(include: &Path, file: &Path, cpp: bool, name: &str) {
    let mut b = cc::Build::new();
    b.include(include).file(file).warnings(true).cpp(cpp);
    if cpp {
        // Nothing of the C++ library is used; do not make the test binary depend on it.
        b.cpp_link_stdlib(None);
    }
    if !b.get_compiler().is_like_msvc() {
        b.flag("-Werror").flag("-pedantic");
        b.flag(if cpp { "-std=c++11" } else { "-std=c99" });
    }
    b.compile(name);
}
