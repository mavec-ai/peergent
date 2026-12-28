use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "json" | "map" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "webmanifest" => "application/manifest+json",
        _ => "application/octet-stream",
    }
}

fn collect(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        println!("cargo:rerun-if-changed={}", path.display());
        if path.is_dir() {
            collect(&path, root, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            let rel = rel
                .components()
                .map(|component| component.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=PEERGENT_WEB_ALLOW_FALLBACK");
    println!("cargo:rerun-if-env-changed=PEERGENT_WEB_FORCE_FALLBACK");
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let dist = manifest.join("../../web/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    let force_fallback = env::var("PEERGENT_WEB_FORCE_FALLBACK").as_deref() == Ok("1");
    let allow_fallback =
        force_fallback || env::var("PEERGENT_WEB_ALLOW_FALLBACK").as_deref() == Ok("1");
    let has_real = !force_fallback && dist.join("index.html").is_file();
    if !has_real && !allow_fallback {
        panic!(
            "web/dist/index.html is missing; run `bun install --frozen-lockfile && bun run build` in web/ before building peergent-web (or set PEERGENT_WEB_ALLOW_FALLBACK=1 for Rust-only tests)"
        );
    }

    let mut entries: Vec<(String, &'static str)> = Vec::new();
    if has_real {
        let mut files = Vec::new();
        collect(&dist, &dist, &mut files).expect("collect web/dist");
        for (rel, path) in files {
            entries.push((rel, mime_for(&path.to_string_lossy())));
        }
        assert!(
            entries.iter().any(|(rel, _)| rel == "index.html"),
            "web/dist/index.html missing after collection"
        );
    } else {
        entries.push(("index.html".to_string(), "text/html; charset=utf-8"));
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut generated = String::new();
    generated.push_str(&format!(
        "pub const HAS_REAL_ASSETS: bool = {};\n",
        if has_real { "true" } else { "false" }
    ));
    generated.push_str("pub static ASSETS: &[(&str, &str, &[u8])] = &[\n");
    for (rel, mime) in &entries {
        let asset_path = if has_real {
            let abs = fs::canonicalize(dist.join(rel)).expect("canonical asset path");
            abs.to_string_lossy().into_owned()
        } else {
            String::new()
        };
        if has_real {
            generated.push_str(&format!(
                "    ({:?}, {:?}, include_bytes!({:?})),\n",
                rel, mime, asset_path
            ));
        } else {
            generated.push_str(&format!("    ({:?}, {:?}, FALLBACK_INDEX),\n", rel, mime));
        }
    }
    generated.push_str("];\n");
    if !has_real {
        generated.push_str(&format!(
            "static FALLBACK_INDEX: &[u8] = include_bytes!({:?});\n",
            manifest.join("src/fallback.html").to_string_lossy()
        ));
    }
    fs::write(out_dir.join("assets.rs"), generated).expect("write generated assets");
}
