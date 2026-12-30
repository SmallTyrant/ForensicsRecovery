#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    match forensic_cli::run_from_os_args(std::env::args_os()) {
        Ok(report_output) => {
            print!("{report_output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::from(1)
        }
    }
}
