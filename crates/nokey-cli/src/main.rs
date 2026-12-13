use nokey_cli::{RuntimeDeps, run_cli};

fn main() {
    let mut deps = RuntimeDeps::production();
    let code = run_cli(std::env::args_os(), &mut deps);
    std::process::exit(code);
}
