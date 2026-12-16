use anyhow::{Context, Result, bail};
use axum::serve::ListenerExt;
use clap::{Parser, Subcommand};
use funnel::{
    crypto::{self, Cipher},
    db::Db,
    proxy::{self, AppState},
    state,
};
use std::io::{BufRead, IsTerminal};

const UPSTREAM_KEY_ENV: &str = "FUNNEL_UPSTREAM_KEY";

#[derive(Parser)]
#[command(name = "funnel", version, about = "A fast AI gateway")]
struct Cli {
    /// Path to the SQLite database.
    #[arg(long, env = "FUNNEL_DB", default_value = "funnel.db", global = true)]
    db: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the gateway.
    Serve {
        #[arg(long, env = "FUNNEL_LISTEN", default_value = "127.0.0.1:8080")]
        listen: String,
    },
    /// Print a new random master key for FUNNEL_MASTER_KEY.
    MasterKey,
    /// Manage upstream providers.
    #[command(subcommand)]
    Upstream(UpstreamCmd),
    /// Manage gateway API keys.
    #[command(subcommand)]
    Key(KeyCmd),
}

#[derive(Subcommand)]
enum UpstreamCmd {
    /// Add or update an upstream. Its API key is read from
    /// FUNNEL_UPSTREAM_KEY, or from stdin if that is not set.
    Add {
        name: String,
        /// Base URL including the version path, e.g. https://openrouter.ai/api/v1
        #[arg(long)]
        base_url: String,
        /// Make this the upstream served at /v1.
        #[arg(long)]
        default: bool,
    },
    List,
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
enum KeyCmd {
    /// Create a gateway key. It is printed once and cannot be recovered.
    Create {
        name: String,
    },
    List,
    Revoke {
        id: i64,
    },
}

fn read_upstream_key() -> Result<String> {
    if let Ok(k) = std::env::var(UPSTREAM_KEY_ENV)
        && !k.trim().is_empty()
    {
        return Ok(k.trim().to_string());
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("Paste the upstream API key and press Enter:");
    }
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    let key = line.trim().to_string();
    if key.is_empty() {
        bail!("no upstream API key given (set {UPSTREAM_KEY_ENV} or pipe it on stdin)");
    }
    Ok(key)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Serve { listen } => serve(&cli.db, &listen),
        Cmd::MasterKey => {
            println!("{}", hex::encode(crypto::random_bytes::<32>()));
            Ok(())
        }
        Cmd::Upstream(cmd) => upstream(&cli.db, cmd),
        Cmd::Key(cmd) => key(&cli.db, cmd),
    }
}

fn upstream(db_path: &str, cmd: UpstreamCmd) -> Result<()> {
    let mut db = Db::open(db_path)?;
    match cmd {
        UpstreamCmd::Add {
            name,
            base_url,
            default,
        } => {
            if !base_url.starts_with("https://") && !base_url.starts_with("http://") {
                bail!("--base-url must start with https:// or http://");
            }
            let cipher = Cipher::from_env()?;
            let api_key = read_upstream_key()?;
            // Validates the URL and key the same way the server will.
            let up = state::Upstream::new(&base_url, &api_key)?;
            db.put_upstream(
                &name,
                &up.base_url,
                &cipher.encrypt(api_key.as_bytes())?,
                default,
            )?;
            println!("upstream '{name}' saved -> {}", up.base_url);
        }
        UpstreamCmd::List => {
            for u in db.list_upstreams()? {
                let mark = if u.is_default { " (default)" } else { "" };
                println!("{}\t{}{}", u.name, u.base_url, mark);
            }
        }
        UpstreamCmd::Remove { name } => {
            if !db.remove_upstream(&name)? {
                bail!("no upstream named '{name}'");
            }
            println!("upstream '{name}' removed");
        }
    }
    Ok(())
}

fn key(db_path: &str, cmd: KeyCmd) -> Result<()> {
    let db = Db::open(db_path)?;
    match cmd {
        KeyCmd::Create { name } => {
            let (key, prefix) = state::generate_key();
            let id = db.create_key(&name, &state::hash_key(key.as_bytes()), &prefix)?;
            eprintln!("key {id} ('{name}') created. Store it now, it is not shown again:");
            println!("{key}");
        }
        KeyCmd::List => {
            for k in db.list_keys()? {
                let status = if k.revoked_at.is_some() {
                    "revoked"
                } else {
                    "active"
                };
                println!("{}\t{}…\t{}\t{}", k.id, k.prefix, status, k.name);
            }
        }
        KeyCmd::Revoke { id } => {
            if !db.revoke_key(id)? {
                bail!("no active key with id {id}");
            }
            println!("key {id} revoked");
        }
    }
    Ok(())
}

fn serve(db_path: &str, listen: &str) -> Result<()> {
    let snap = state::load_and_watch(db_path, Cipher::from_env()?)?;
    {
        let s = snap.load();
        eprintln!(
            "funnel: {} upstream(s), {} active key(s){}",
            s.upstreams.len(),
            s.keys.len(),
            if s.default.is_none() {
                ", no default upstream"
            } else {
                ""
            }
        );
    }
    let app = proxy::router(AppState {
        snap,
        client: proxy::http_client()?,
    });
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .with_context(|| format!("cannot listen on {listen}"))?;
            eprintln!("funnel: listening on http://{listen}");
            // Without this, Nagle's algorithm can hold small stream chunks ~40 ms.
            let listener = listener.tap_io(|tcp| {
                let _ = tcp.set_nodelay(true);
            });
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await?;
            Ok(())
        })
}
