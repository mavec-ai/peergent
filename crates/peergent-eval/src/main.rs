use std::{env, ffi::OsString, process::ExitCode};

use peergent_eval::{DEFAULT_SEED, EvalError, EvalReport, run_eval, to_markdown};

const USAGE: &str = "usage: peergent-eval [--format markdown|json] [--seed <u64>] [--help]";

enum Format {
    Markdown,
    Json,
}

fn collect_args() -> Result<Vec<String>, EvalError> {
    env::args_os()
        .skip(1)
        .map(|arg: OsString| {
            arg.into_string()
                .map_err(|_| EvalError::Usage("arguments must be valid UTF-8".to_string()))
        })
        .collect()
}

fn parse_args(args: Vec<String>) -> Result<(Format, u64), EvalError> {
    let mut format = Format::Markdown;
    let mut seed = DEFAULT_SEED;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--format" => {
                let value = args
                    .next()
                    .ok_or_else(|| EvalError::Usage("--format requires markdown|json".into()))?;
                format = match value.as_str() {
                    "markdown" => Format::Markdown,
                    "json" => Format::Json,
                    other => {
                        return Err(EvalError::Usage(format!(
                            "unknown format '{other}' (expected markdown|json)"
                        )));
                    }
                };
            }
            "--seed" => {
                let value = args.next().ok_or_else(|| {
                    EvalError::Usage("--seed requires a u64 decimal value".into())
                })?;
                seed = value
                    .parse::<u64>()
                    .map_err(|_| EvalError::Usage(format!("invalid --seed value '{value}'")))?;
            }
            other => {
                return Err(EvalError::Usage(format!("unknown argument '{other}'")));
            }
        }
    }
    Ok((format, seed))
}

fn exit_code_for(report: &EvalReport) -> u8 {
    if report.invariants_ok { 0 } else { 1 }
}

fn main() -> ExitCode {
    let args = match collect_args() {
        Ok(args) => args,
        Err(EvalError::Usage(message)) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("peergent-eval: {err}");
            return ExitCode::from(2);
        }
    };
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let (format, seed) = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(EvalError::Usage(message)) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("peergent-eval: {err}");
            return ExitCode::from(2);
        }
    };
    let report = match run_eval(seed) {
        Ok(report) => report,
        Err(err) => {
            eprintln!("peergent-eval: {err}");
            return ExitCode::from(2);
        }
    };
    match format {
        Format::Markdown => print!("{}", to_markdown(&report)),
        Format::Json => match serde_json::to_string_pretty(&report) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("peergent-eval: {err}");
                return ExitCode::from(2);
            }
        },
    }
    if exit_code_for(&report) == 0 {
        ExitCode::SUCCESS
    } else {
        eprintln!("peergent-eval: invariant gate failed (policy false-allow/mismatch)");
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_helper_reflects_invariant_gate() {
        let mut report = run_eval(DEFAULT_SEED).unwrap();
        assert_eq!(exit_code_for(&report), 0);
        report.invariants_ok = false;
        assert_eq!(exit_code_for(&report), 1);
    }
}
