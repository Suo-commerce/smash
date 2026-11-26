use crate::Options;
use serde::Serialize;
use smash_engine::catalog::{load, render_index, CatalogFailure, CatalogIndex, Counts, EntryIndex};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize)]
struct CheckFailure {
    file: String,
    rule: String,
    message: String,
}

impl From<CatalogFailure> for CheckFailure {
    fn from(failure: CatalogFailure) -> Self {
        Self {
            file: failure.file,
            rule: failure.rule.as_str().to_owned(),
            message: failure.message,
        }
    }
}

#[derive(Serialize)]
struct CheckReport {
    schema_version: u64,
    valid: bool,
    index_current: bool,
    catalog_digest: Option<String>,
    counts: Option<Counts>,
    entries: Vec<EntryIndex>,
    failures: Vec<CheckFailure>,
}

pub(super) fn command(name: &str, options: Options) -> Result<(i32, String), String> {
    validate_options(name, &options)?;
    let directory = options
        .catalog
        .ok_or_else(|| "--catalog is required".to_owned())?;
    match name {
        "catalog-check" => check(&directory, options.json),
        "catalog-build" => build(&directory),
        _ => Err("unknown catalog subcommand".to_owned()),
    }
}

fn validate_options(name: &str, options: &Options) -> Result<(), String> {
    if !options.unnamed.is_empty()
        || options.target.is_some()
        || options.repo.is_some()
        || options.script.is_some()
        || options.policy.is_some()
        || options.out.is_some()
        || options.bundle.is_some()
        || options.recon_bundle.is_some()
        || options.run_id.is_some()
        || options.max_experiments.is_some()
        || options.max_queries.is_some()
        || options.execute_fixture_mutations
        || options.execute_fixture_workflow
        || options.effect_required
        || options.fixture_effects
        || options.demo_effects
        || options.gate_class.is_some()
    {
        return Err(
            "catalog commands accept only --catalog DIRECTORY and, for catalog-check, --json"
                .to_owned(),
        );
    }
    if name == "catalog-build" && options.json {
        return Err("catalog-build requires exactly --catalog DIRECTORY".to_owned());
    }
    Ok(())
}

fn check(directory: &Path, json: bool) -> Result<(i32, String), String> {
    let (index, mut failures) = match load(directory) {
        Ok(catalog) => (Some(catalog.index()), Vec::new()),
        Err(failures) => (None, failures.into_iter().map(CheckFailure::from).collect()),
    };

    let mut index_current = false;
    if let Some(index) = &index {
        let path = directory.join("catalog.json");
        match fs::read(&path) {
            Ok(contents) => index_current = contents == render_index(index).as_bytes(),
            Err(error) => failures.push(CheckFailure {
                file: "catalog.json".to_owned(),
                rule: "IO".to_owned(),
                message: format!("cannot read {}: {error}", path.display()),
            }),
        }
    }

    let valid = index.is_some();
    let code = if valid && index_current { 0 } else { 2 };
    let output = if json {
        json_report(index, valid, index_current, failures)?
    } else {
        text_report(index, valid, index_current, &failures)
    };
    Ok((code, output))
}

fn split_index(index: Option<CatalogIndex>) -> (Option<String>, Option<Counts>, Vec<EntryIndex>) {
    match index {
        Some(index) => (
            Some(index.catalog_digest),
            Some(index.counts),
            index.entries,
        ),
        None => (None, None, Vec::new()),
    }
}

fn json_report(
    index: Option<CatalogIndex>,
    valid: bool,
    index_current: bool,
    failures: Vec<CheckFailure>,
) -> Result<String, String> {
    let (catalog_digest, counts, entries) = split_index(index);
    let report = CheckReport {
        schema_version: 1,
        valid,
        index_current,
        catalog_digest,
        counts,
        entries,
        failures,
    };
    let mut output = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
    output.push('\n');
    Ok(output)
}

fn text_report(
    index: Option<CatalogIndex>,
    valid: bool,
    index_current: bool,
    failures: &[CheckFailure],
) -> String {
    let mut output = String::new();
    if let Some(index) = &index {
        for entry in &index.entries {
            output.push_str(&format!(
                "ok: {} {} {}\n",
                entry.id, entry.version, entry.maturity
            ));
        }
    }
    for failure in failures {
        output.push_str(&format!(
            "FAIL: {}: {}: {}\n",
            failure.file, failure.rule, failure.message
        ));
    }
    if let Some(index) = index {
        let counts = index.counts;
        output.push_str(&format!(
            "counts: total={} specified={} implemented={} verified={}\n",
            counts.total, counts.specified, counts.implemented, counts.verified
        ));
        output.push_str(&format!("catalog_digest: {}\n", index.catalog_digest));
    } else {
        output.push_str("counts: unavailable\ncatalog_digest: unavailable\n");
    }
    output.push_str(&format!("index_current: {index_current}\nvalid: {valid}\n"));
    output
}

fn build(directory: &Path) -> Result<(i32, String), String> {
    let catalog = match load(directory) {
        Ok(catalog) => catalog,
        Err(failures) => {
            let mut output = String::new();
            for failure in failures {
                output.push_str(&format!(
                    "FAIL: {}: {}: {}\n",
                    failure.file, failure.rule, failure.message
                ));
            }
            return Ok((2, output));
        }
    };
    let index = catalog.index();
    write_atomic(
        &directory.join("catalog.json"),
        render_index(&index).as_bytes(),
    )?;
    Ok((0, format!("catalog_digest: {}\n", index.catalog_digest)))
}

fn write_atomic(destination: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = destination
        .parent()
        .ok_or_else(|| "catalog index path must have a parent directory".to_owned())?;
    let (temporary, mut file) = create_temporary(parent)?;
    let result = (|| {
        file.write_all(contents)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        file.sync_all()
            .map_err(|error| format!("cannot sync {}: {error}", temporary.display()))?;
        fs::rename(&temporary, destination).map_err(|error| {
            format!(
                "cannot rename {} over {}: {error}",
                temporary.display(),
                destination.display()
            )
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn create_temporary(parent: &Path) -> Result<(PathBuf, fs::File), String> {
    for _ in 0..128 {
        let sequence = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            ".catalog.json.{}.{sequence}.tmp",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(format!("cannot create {}: {error}", path.display()));
            }
        }
    }
    Err("cannot allocate a temporary catalog index file".to_owned())
}
