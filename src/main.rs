use std::{
    env,
    fs::{self, OpenOptions},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use model_portal::{
    App, router,
    store::{self, Store},
};

#[tokio::main]
async fn main() -> store::Result<()> {
    let directory = env::var("PORTAL_DATA_DIR").unwrap_or_else(|_| "data".into());
    let path = Path::new(&directory);
    if !path.exists() {
        fs::create_dir_all(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    if fs::symlink_metadata(path)?.file_type().is_symlink()
        || fs::metadata(path)?.permissions().mode() & 0o077 != 0
    {
        return Err("database directory must be private (mode 0700), not a symlink".into());
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path.join("portal.lock"))?;
    lock.try_lock()?;
    let db_path = path.join("portal.db");
    let database = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&db_path)?;
    database.set_permissions(fs::Permissions::from_mode(0o600))?;
    let store = Store::open(db_path.to_str().ok_or("invalid database path")?).await?;
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "bootstrap-admin") {
        if args.len() != 2 || !store.users().await?.is_empty() {
            return Err(
                "bootstrap-admin EMAIL requires an empty database and a stopped server".into(),
            );
        }
        let password = rpassword::prompt_password("Administrator password (16+ bytes): ")?;
        let confirmation = rpassword::prompt_password("Confirm password: ")?;
        if password != confirmation {
            return Err("passwords do not match".into());
        }
        let hash = store::password_hash(&password)?;
        store.create_user(&args[1], &hash, true).await?;
        println!("Administrator created.");
        return Ok(());
    }
    if !args.is_empty() {
        return Err("usage: model-portal [bootstrap-admin EMAIL]".into());
    }
    if store.users().await?.is_empty() {
        return Err("create the first administrator with bootstrap-admin EMAIL".into());
    }
    let address: SocketAddr = env::var("PORTAL_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:8084".into())
        .parse()?;
    if !address.ip().is_loopback() {
        return Err("listen address must be loopback; use a TLS reverse proxy".into());
    }
    let models = env::var("PORTAL_MODELS")?
        .split(',')
        .map(|s| s.trim().to_owned())
        .collect();
    let mut app = App::new(
        store,
        env::var("PORTAL_GATEWAY_KEY")?,
        env::var("PORTAL_ORIGIN")?,
        env::var("PORTAL_GATEWAY_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into()),
        models,
    )?;
    App::configure_metrics(&mut app, db_path.to_str().ok_or("invalid database path")?).await?;
    if let Ok(key) = env::var("PORTAL_RESTRICTED_GATEWAY_KEY") {
        App::configure_restricted(
            &mut app,
            key,
            env::var("PORTAL_RESTRICTED_LABEL").unwrap_or_else(|_| "Restricted".into()),
        )?;
    }
    let mail_region = env::var("PORTAL_MAILGUN_REGION").unwrap_or_else(|_| "us".into());
    if !matches!(mail_region.as_str(), "us" | "eu") {
        return Err("mail region must be us or eu".into());
    }
    let mailer = match env::var("PORTAL_MAILGUN_KEY") {
        Ok(key) => Some(std::sync::Arc::new(model_portal::security::Mailgun::new(
            key,
            env::var("PORTAL_MAILGUN_DOMAIN")?,
            env::var("PORTAL_MAIL_FROM")?,
            mail_region == "eu",
        )?)
            as std::sync::Arc<dyn model_portal::security::ResetMailer>),
        Err(_) => None,
    };
    App::configure_security(
        &mut app,
        model_portal::security::Branding {
            name: env::var("PORTAL_BRAND_NAME").unwrap_or_else(|_| "Model Portal".into()),
            tagline: env::var("PORTAL_BRAND_TAGLINE")
                .unwrap_or_else(|_| "One workspace for your models.".into()),
        },
        mailer,
    )?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    eprintln!("Model Portal is ready on its loopback listener.");
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
    })
    .await?;
    drop(lock);
    Ok(())
}
