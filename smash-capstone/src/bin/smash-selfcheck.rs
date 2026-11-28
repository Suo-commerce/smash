fn main() {
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let code =
        smash_capstone::selfcheck::run(std::env::args_os().skip(1), &mut stdout, &mut stderr);
    std::process::exit(code);
}
