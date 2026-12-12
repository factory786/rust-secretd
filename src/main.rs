use clap::Parser;
use secretd::cli::{run, Cli};

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli).await {
        eprintln!("secretd: {error}");
        std::process::exit(1);
    }
}
