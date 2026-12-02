//! Entry point: parse the few flags, load configuration, install logging,
//! validate the signing identity, then serve.
//!
//! A misconfigured deploy must fail in the logs rather than 500 on the first
//! POST, so the signing identity is validated before the listener binds.

use std::net::SocketAddr;
use std::process::ExitCode;

use collateral_provider::cli::{self, Invocation};
use collateral_provider::{config, config::Config, logging, routes, state::AppState, VERSION};

#[tokio::main]
async fn main() -> ExitCode {
    let env_file = match cli::parse(std::env::args().skip(1)) {
        Ok(Invocation::Run { env_file }) => env_file,
        Ok(Invocation::Print(text)) => {
            println!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("{err}\n\n{}", cli::USAGE);
            return ExitCode::FAILURE;
        }
    };

    // The env file has to be in the environment before the configuration is
    // read from it, and both happen before logging exists — so a failure here
    // has nowhere to go but stderr, and the outcome is logged further down
    // once there is somewhere to log it.
    let loaded_env_file = match config::load_env_file(env_file.as_deref()) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("CRITICAL: {err}");
            return ExitCode::FAILURE;
        }
    };

    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("CRITICAL: {err}");
            return ExitCode::FAILURE;
        }
    };

    let _logging = match logging::init(&config) {
        Ok(guard) => guard,
        Err(err) => {
            eprintln!("CRITICAL: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Which env file, if any, is the first thing to establish when a running
    // service disagrees with the file an operator just edited. Discovery walks
    // up from the working directory, which under systemd is `/`, so "none"
    // is a normal answer there and a surprising one anywhere else.
    match &loaded_env_file {
        Some(path) => {
            tracing::info!(target: "api", "Loaded environment file {}", path.display())
        }
        None => tracing::info!(
            target: "api",
            "No environment file loaded; using the process environment"
        ),
    }

    let bind_address = config.bind_address;
    let state = match AppState::new(config) {
        Ok(state) => state,
        Err(err) => {
            tracing::error!(target: "api", "CRITICAL: {}", err);
            return ExitCode::FAILURE;
        }
    };

    // The equivalent of `ApiConfig.ready()`: refuse to start rather than
    // discover a broken signing identity on the first POST. Reuses the state's
    // key cache so the check also warms it.
    if let Err(err) = collateral_provider::config::validate_startup(&state.config, &state.keys) {
        tracing::error!(target: "api", "CRITICAL: {}", err);
        return ExitCode::FAILURE;
    }

    // The built-in list of places answered 451. Parsed here rather than on the
    // first request; the tests already refuse a list that doesn't parse.
    let places = collateral_provider::geo::Places::bundled();
    tracing::info!(target: "api", "Geo list {}: {} ranges", places.version(), places.len());

    // Presentation data, not a signing dependency, so an absent registry is not
    // fatal — but serving an empty `/known_hosts/` silently is how a container
    // ends up publishing `{}` without anyone noticing. The image does not carry
    // the file: the Docker build context is `rs/` and the registry lives at the
    // repo root, so `KNOWN_HOSTS_PATH` has to point at a mounted copy.
    match state.known_hosts.get().as_object().map(|hosts| hosts.len()) {
        Some(count) if count > 0 => tracing::info!(
            target: "api",
            "Known-hosts registry loaded: {} host(s) from {}",
            count,
            state.config.known_hosts_path.display()
        ),
        _ => tracing::warn!(
            target: "api",
            "Known-hosts registry is empty; /known_hosts/ will serve an empty object (looked in {})",
            state.config.known_hosts_path.display()
        ),
    }

    // Same reasoning for the ban list, which has no per-request diagnostic at
    // all: `ReloadingJson` treats a file that has never existed as a supported
    // configuration and stays quiet about it. An operator who writes a bans
    // file the service is not looking at would otherwise see every banned
    // address and IP served normally, with nothing in the log to say why.
    let bans_path = state.config.bans_path.display().to_string();
    match state.bans.banned_addresses().len() {
        0 if !state.config.bans_path.exists() => tracing::warn!(
            target: "api",
            "No ban list at {}; bans are inactive until one exists",
            bans_path
        ),
        count => {
            tracing::info!(target: "api", "Ban list loaded: {} address(es) from {}", count, bans_path)
        }
    }

    let listener = match tokio::net::TcpListener::bind(bind_address).await {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(target: "api", "CRITICAL: cannot bind {}: {}", bind_address, err);
            return ExitCode::FAILURE;
        }
    };
    // The resolved address, not the requested one: port 0 binds an ephemeral
    // port and an operator needs to see which.
    let bound = listener
        .local_addr()
        .map_or_else(|_| bind_address.to_string(), |address| address.to_string());
    tracing::info!(target: "api", "Collateral provider {} listening on {}", VERSION, bound);

    // `into_make_service_with_connect_info` is what puts the peer address in
    // request extensions; without it every caller shares one throttle bucket.
    let service = routes::app(state).into_make_service_with_connect_info::<SocketAddr>();
    if let Err(err) = axum::serve(listener, service)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!(target: "api", "Server terminated: {}", err);
        return ExitCode::FAILURE;
    }

    tracing::info!(target: "api", "Collateral provider stopped");
    ExitCode::SUCCESS
}

/// Resolve on SIGINT or SIGTERM so an orchestrator's stop signal drains
/// in-flight signing requests instead of dropping them mid-witness.
async fn shutdown_signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            // Without a working signal handler the only safe behaviour is to
            // never trigger shutdown; the orchestrator's SIGKILL still ends us.
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = interrupt => tracing::info!(target: "api", "SIGINT received, draining"),
        () = terminate => tracing::info!(target: "api", "SIGTERM received, draining"),
    }
}
