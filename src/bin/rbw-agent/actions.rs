use anyhow::Context as _;

// one authentication dialog at a time
static PROMPT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn register(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let client_id = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_secret from pinentry")?;
            let apikey = rbw::locked::ApiKey::new(client_id, client_secret);
            match rbw::actions::register(&email, apikey.clone()).await {
                Ok(()) => {
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    let logs_in = db.needs_login();
    if logs_in {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;
        // said before the password is typed: nothing else running as the
        // user can keep this prompt from showing it
        let mut desc = format!("Log in to {host}");
        if crate::gate::unverified_ssh_limits(&gate_index_file().await?)
            .is_none()
        {
            desc.push_str(
                "\n\nThe agent has no record of this vault and starts a \
                 new one. Limits that were set for ssh keys and logins \
                 are not kept.",
            );
        }

        let mut err_msg = None;
        'attempts: for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &desc,
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::login(&email, password.clone(), None, None)
                .await
            {
                Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                )) => {
                    login_success(
                        state.clone(),
                        access_token,
                        refresh_token,
                        kdf,
                        iterations,
                        memory,
                        parallelism,
                        protected_key,
                        password,
                        db,
                        email,
                    )
                    .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::TwoFactorRequired {
                    providers,
                    sso_email_2fa_session_token,
                }) => {
                    let supported_types = vec![
                        rbw::api::TwoFactorProviderType::Authenticator,
                        rbw::api::TwoFactorProviderType::Yubikey,
                        rbw::api::TwoFactorProviderType::Email,
                    ];

                    for provider in supported_types {
                        if providers.contains(&provider) {
                            if provider
                                == rbw::api::TwoFactorProviderType::Email
                            {
                                if let Some(sso_email_2fa_session_token) =
                                    sso_email_2fa_session_token
                                {
                                    rbw::actions::send_two_factor_email(
                                        &email,
                                        &sso_email_2fa_session_token,
                                    )
                                    .await?;
                                }
                            }
                            let (
                                access_token,
                                refresh_token,
                                kdf,
                                iterations,
                                memory,
                                parallelism,
                                protected_key,
                            ) = two_factor(
                                environment,
                                &email,
                                password.clone(),
                                provider,
                            )
                            .await?;
                            login_success(
                                state.clone(),
                                access_token,
                                refresh_token,
                                kdf,
                                iterations,
                                memory,
                                parallelism,
                                protected_key,
                                password,
                                db,
                                email,
                            )
                            .await?;
                            break 'attempts;
                        }
                    }
                    return Err(anyhow::anyhow!(
                        "unsupported two factor methods: {providers:?}"
                    ));
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }
    if logs_in {
        // the prompt could not know this: only the key shows whether a
        // record is genuine
        if state.lock().await.gate.take_replaced()
            == Some(crate::gate::Replaced::Invalid)
        {
            let message = "rbw: the agent's record of this vault could not \
                           be checked with the key of this login and was \
                           replaced. the limits for ssh keys and logins \
                           (ssh_keys, ssh_confirm_keys, ssh_confirm_logins, ssh_hosts) are back \
                           at their defaults: set them again if you use \
                           them";
            log::warn!("{message}");
            notify(Some(&mut *sock), message.to_string()).await;
        }
        let _prompt = PROMPT.lock().await;
        set_up_yubikey(&state, environment, Some(&mut *sock)).await;
    }

    respond_ack(sock).await?;

    Ok(())
}

async fn two_factor(
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    provider: rbw::api::TwoFactorProviderType,
) -> anyhow::Result<(
    String,
    String,
    rbw::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let mut err_msg = None;
    for i in 1_u8..=3 {
        let err = if i > 1 {
            // this unwrap is safe because we only ever continue the loop if
            // we have set err_msg
            Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
        } else {
            None
        };
        let code = rbw::pinentry::getpin(
            &config_pinentry().await?,
            provider.header(),
            provider.message(),
            err.as_deref(),
            environment,
            provider.grab(),
        )
        .await
        .context("failed to read code from pinentry")?;
        let code = std::str::from_utf8(code.password())
            .context("code was not valid utf8")?;
        match rbw::actions::login(
            email,
            password.clone(),
            Some(code),
            Some(provider),
        )
        .await
        {
            Ok((
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            )) => {
                return Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                ))
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            // can get this if the user passes an empty string
            Err(rbw::error::Error::TwoFactorRequired { .. }) => {
                let message = "TOTP code is not a number".to_string();
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }

    unreachable!()
}

async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    access_token: String,
    refresh_token: String,
    kdf: rbw::api::KdfType,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
    protected_key: String,
    password: rbw::locked::Password,
    mut db: rbw::db::Db,
    email: String,
) -> anyhow::Result<()> {
    db.access_token = Some(access_token.clone());
    db.refresh_token = Some(refresh_token.clone());
    db.kdf = Some(kdf);
    db.iterations = Some(iterations);
    db.memory = memory;
    db.parallelism = parallelism;
    db.protected_key = Some(protected_key.clone());
    save_db(&db).await?;

    // the master password was just given: the sync that follows may start
    // the agent's record of the vault
    state.lock().await.gate.logged_in();
    sync(None, state.clone()).await?;
    let db = load_db().await?;

    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let res = rbw::actions::unlock(
        &email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
        &protected_key,
        &protected_private_key,
        &db.protected_org_keys,
    );

    match res {
        Ok((keys, org_keys)) => {
            let index_file = gate_index_file().await?;
            store_touch_id(&keys).await;
            let mut state = state.lock().await;
            let state = &mut *state;
            state.gate.ensure(&keys, &index_file)?;
            state.priv_key = Some(keys);
            state.org_keys = Some(org_keys);
        }
        Err(e) => return Err(e).context("failed to unlock database"),
    }

    Ok(())
}

// whether the user unlocked it for this request with a fingerprint, a yubikey
// or the master password. an approval on the phone doesn't count: the app
// can't show what it is for
pub async fn unlock_state(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
    purpose: Option<&str>,
    mut sock: Option<&mut crate::sock::Sock>,
) -> anyhow::Result<bool> {
    if state.lock().await.needs_unlock() {
        let db = load_db().await?;

        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };

        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };

        let memory = db.memory;
        let parallelism = db.parallelism;

        let Some(protected_key) = db.protected_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let Some(protected_private_key) = db.protected_private_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected private key in db"
            ));
        };

        let email = config_email().await?;
        let requester = Requester::of(peer);
        let mut desc =
            unlock_desc(&rbw::dirs::profile(), &requester, purpose);
        let phone_unlock =
            rbw::config::Config::load_async().await?.phone_unlock;
        // nobody is there to touch the sensor or the yubikey, and the dialog
        // would keep the phone from being asked
        let (mut touch_id_file, yubikey_file) =
            if phone_unlock && crate::process::is_remote(&requester.chain) {
                (None, None)
            } else {
                (touch_id_file().await?, yubikey_file().await?)
            };

        // only the master password sets it up, and a fingerprint would always
        // come first
        if let Some(file) = &yubikey_file {
            if touch_id_file.is_some() && yubikey_needs_setup(file).await {
                touch_id_file = None;
            }
        }

        // one request on the phone at a time, too
        let _prompt = if phone_unlock
            || touch_id_file.is_some()
            || yubikey_file.is_some()
        {
            let guard = PROMPT.lock().await;
            // the dialog we waited behind may have unlocked it
            if !state.lock().await.needs_unlock() {
                return Ok(false);
            }
            Some(guard)
        } else {
            None
        };

        if let Some(file) = touch_id_file {
            match touch_id_unlock(
                file,
                &desc,
                &protected_private_key,
                &db.protected_org_keys,
            )
            .await
            {
                // not noted as unlocked_by: a fingerprint doesn't stand in
                // for the master password of an entry with reprompt
                Ok(Some((keys, org_keys))) => {
                    unlock_success(state, keys, org_keys).await?;
                    return Ok(true);
                }
                Ok(None) => {}
                // changed fingerprints, closed lid, a new vault key: the
                // master password works for all of them
                Err(e) => {
                    let e = unless_cancelled(e)?;
                    log::warn!("failed to unlock with touch id: {e:#}");
                }
            }
        }

        let mut yubikey_err = None;
        if let Some(file) = yubikey_file {
            match yubikey_unlock(
                &file,
                &desc,
                environment,
                sock.as_deref_mut(),
                &protected_private_key,
                &db.protected_org_keys,
            )
            .await
            {
                // not noted as unlocked_by, like a fingerprint
                Ok(Some((keys, org_keys))) => {
                    unlock_success(state, keys, org_keys).await?;
                    return Ok(true);
                }
                Ok(None) => {}
                // never tried again with the same dialog: the yubikey locks
                // itself after a few wrong PINs
                Err(e) => {
                    let e = unless_cancelled(e)?;
                    log::warn!("failed to unlock with the yubikey: {e:#}");
                    yubikey_err = Some(format!("YubiKey: {e:#}"));
                }
            }
        }

        let mut approval = None;
        if phone_unlock {
            match rbw::auth_request::AuthRequest::send(&email).await {
                Ok(request) => {
                    let hint = phone_hint(request.phrase());
                    desc.push_str("\n\nOr ");
                    desc.push_str(&hint);
                    // for when the dialog is on a screen that the user is
                    // not looking at. the unlock doesn't depend on it
                    notify(
                        sock.as_deref_mut(),
                        format!(
                            "rbw is locked: type the master password, or \
                             {hint}"
                        ),
                    )
                    .await;
                    approval = Some(Box::pin(phone_unlock_keys(
                        request,
                        &protected_private_key,
                        &db.protected_org_keys,
                    )));
                }
                Err(e) => log::warn!("failed to ask the phone: {e}"),
            }
        }

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                yubikey_err.take()
            };
            let answer = rbw::pinentry::getpin_unless(
                &config_pinentry().await?,
                "Master Password",
                &desc,
                err.as_deref(),
                environment,
                true,
                // only done when the phone unlocked it: after anything else,
                // the password still works
                async {
                    if let Some(pending) = approval.as_mut() {
                        let res = pending.await;
                        approval = None;
                        match res {
                            Ok(unlocked) => return unlocked,
                            Err(e) => log::warn!(
                                "failed to unlock with the phone: {e:#}"
                            ),
                        }
                    }
                    std::future::pending().await
                },
            )
            .await;
            let answer = match (answer, approval.as_mut()) {
                (Ok(answer), _) => answer,
                // there may be no screen or terminal for the dialog
                (Err(e), Some(pending))
                    if !matches!(e, rbw::error::Error::PinentryCancelled) =>
                {
                    log::warn!("only the phone can unlock: {e:#}");
                    rbw::pinentry::Answer::Other(
                        pending
                            .await
                            .context("failed to unlock with the phone")?,
                    )
                }
                (Err(e), _) => {
                    return Err(e)
                        .context("failed to read password from pinentry")
                }
            };
            let password = match answer {
                rbw::pinentry::Answer::Password(password) => password,
                // like a fingerprint, this doesn't stand in for the master
                // password of an entry with reprompt
                rbw::pinentry::Answer::Other((keys, org_keys)) => {
                    unlock_success(state, keys, org_keys).await?;
                    return Ok(false);
                }
            };
            match rbw::actions::unlock(
                &email,
                &password,
                kdf,
                iterations,
                memory,
                parallelism,
                &protected_key,
                &protected_private_key,
                &db.protected_org_keys,
            ) {
                Ok((keys, org_keys)) => {
                    store_touch_id(&keys).await;
                    unlock_success(state.clone(), keys, org_keys).await?;
                    // before unlocked_by, which only counts for a moment
                    set_up_yubikey(&state, environment, sock).await;
                    // the master password was just typed for this
                    // process: don't ask for it again for the one entry
                    // it goes on to read
                    if let Some(peer) = peer {
                        state.lock().await.gate.unlocked_by(peer);
                    }
                    return Ok(true);
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to unlock database");
                    }
                    err_msg = Some(message);
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }
    }

    Ok(false)
}

fn phone_hint(phrase: &str) -> String {
    format!(
        "approve the login request in the Bitwarden app on your phone, \
         but only if it shows this phrase: {phrase}"
    )
}

async fn phone_unlock_keys(
    request: rbw::auth_request::AuthRequest,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String>,
) -> anyhow::Result<(
    rbw::locked::Keys,
    std::collections::HashMap<String, rbw::locked::Keys>,
)> {
    let keys = request.key().await?;
    // the server could answer with a key of its own and a vault that fits
    crate::gate::check_key(&gate_index_file().await?, &keys)
        .context("the key from the phone doesn't fit the vault")?;
    let org_keys = rbw::actions::unlock_org_keys(
        &keys,
        protected_private_key,
        protected_org_keys,
    )
    .context("the key from the phone doesn't fit the vault")?;
    Ok((keys, org_keys))
}

async fn touch_id_unlock(
    file: std::path::PathBuf,
    desc: &str,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String>,
) -> anyhow::Result<
    Option<(
        rbw::locked::Keys,
        std::collections::HashMap<String, rbw::locked::Keys>,
    )>,
> {
    let reason = touch_id_reason(desc);
    let Some(keys) = tokio::task::spawn_blocking(move || {
        crate::touch_id::load(&file, &reason)
    })
    .await??
    else {
        return Ok(None);
    };
    let org_keys = rbw::actions::unlock_org_keys(
        &keys,
        protected_private_key,
        protected_org_keys,
    )
    .context("the stored key doesn't fit the vault")?;
    Ok(Some((keys, org_keys)))
}

// whoever cancels doesn't want this to happen at all, so nothing else is asked
fn unless_cancelled(e: anyhow::Error) -> anyhow::Result<anyhow::Error> {
    if matches!(e.downcast_ref(), Some(rbw::error::Error::RequestCancelled)) {
        Err(e)
    } else {
        Ok(e)
    }
}

// macos puts '"rbw-agent" is trying to' in front
fn touch_id_reason(desc: &str) -> String {
    let mut reason = desc.to_string();
    if let Some(first) = reason.get_mut(..1) {
        first.make_ascii_lowercase();
    }
    reason
}

// call this only with keys that the master password just unlocked. a failure
// is no reason to refuse the unlock
async fn store_touch_id(keys: &rbw::locked::Keys) {
    let keys = keys.clone();
    let res = async {
        let Some(file) = touch_id_file().await? else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || {
            crate::touch_id::store(&file, &keys)
        })
        .await?
    }
    .await;
    if let Err(e) = res {
        log::warn!("failed to set up touch id: {e:#}");
    }
}

async fn yubikey_unlock(
    file: &std::path::Path,
    desc: &str,
    environment: &rbw::protocol::Environment,
    sock: Option<&mut crate::sock::Sock>,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String>,
) -> anyhow::Result<
    Option<(
        rbw::locked::Keys,
        std::collections::HashMap<String, rbw::locked::Keys>,
    )>,
> {
    let Some(keys) = yubikey_keys(file, desc, environment, sock).await?
    else {
        return Ok(None);
    };
    let org_keys = rbw::actions::unlock_org_keys(
        &keys,
        protected_private_key,
        protected_org_keys,
    )
    .context("the stored key doesn't fit the vault")?;
    Ok(Some((keys, org_keys)))
}

// None when it was not set up or is not plugged in
async fn yubikey_keys(
    file: &std::path::Path,
    desc: &str,
    environment: &rbw::protocol::Environment,
    sock: Option<&mut crate::sock::Sock>,
) -> anyhow::Result<Option<rbw::locked::Keys>> {
    let Some((key, sealed)) = crate::yubikey::find(file).await? else {
        return Ok(None);
    };
    let pin = yubikey_pin(
        &format!("{desc}\n\nType the PIN of your YubiKey"),
        environment,
    )
    .await?
    .ok_or(rbw::error::Error::RequestCancelled)?;
    key.check_pin(&pin).await?;
    let keys =
        yubikey_touch(desc, environment, sock, key.load(&sealed, &pin))
            .await?
            .ok_or(rbw::error::Error::RequestCancelled)?;
    Ok(Some(keys))
}

pub async fn yubikey_needs_setup(file: &std::path::Path) -> bool {
    !file.exists() && matches!(crate::yubikey::find_new().await, Ok(Some(_)))
}

// call this only right after the master password unlocked the agent. a
// failure is no reason to refuse the unlock
async fn set_up_yubikey(
    state: &tokio::sync::Mutex<crate::state::State>,
    environment: &rbw::protocol::Environment,
    mut sock: Option<&mut crate::sock::Sock>,
) {
    let keys = state.lock().await.priv_key.clone();
    let Some(keys) = keys else {
        return;
    };
    if let Err(e) =
        store_yubikey(&keys, environment, sock.as_deref_mut()).await
    {
        log::warn!("failed to set up the yubikey: {e:#}");
        notify(sock, format!("failed to set up the YubiKey: {e:#}")).await;
    }
}

async fn store_yubikey(
    keys: &rbw::locked::Keys,
    environment: &rbw::protocol::Environment,
    mut sock: Option<&mut crate::sock::Sock>,
) -> anyhow::Result<()> {
    let Some(file) = yubikey_file().await? else {
        return Ok(());
    };
    // unlike with touch id, this takes a PIN and two touches: only once. a
    // file that can't be read is replaced
    if crate::yubikey::is_stored(&file, keys).unwrap_or(false) {
        return Ok(());
    }
    let Some(key) = crate::yubikey::find_new().await? else {
        return Err(anyhow::anyhow!("it is not plugged in"));
    };
    let desc = format!(
        "Set up unlocking the vault '{}' with your YubiKey",
        rbw::dirs::profile()
    );
    let pin = yubikey_pin(
        &format!(
            "{desc}\n\nType the PIN of your YubiKey. After that, it has to \
             be touched twice"
        ),
        environment,
    )
    .await?
    .context("cancelled")?;
    key.check_pin(&pin).await?;
    let credential = yubikey_touch(
        &desc,
        environment,
        sock.as_deref_mut(),
        key.create(&pin),
    )
    .await?
    .context("cancelled")?;
    yubikey_touch(
        &format!("{desc}\n\nOnce more"),
        environment,
        sock,
        key.store(&file, credential, &pin, keys),
    )
    .await?
    .context("cancelled")
}

// None when cancelled
async fn yubikey_pin(
    desc: &str,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<Option<rbw::locked::Password>> {
    match rbw::pinentry::getpin(
        &config_pinentry().await?,
        "YubiKey PIN",
        desc,
        None,
        environment,
        true,
    )
    .await
    {
        Ok(pin) => Ok(Some(pin)),
        Err(rbw::error::Error::PinentryCancelled) => Ok(None),
        Err(e) => Err(e).context("failed to read the PIN from pinentry"),
    }
}

// the key only blinks, so this says what it waits for. None when cancelled
async fn yubikey_touch<T>(
    desc: &str,
    environment: &rbw::protocol::Environment,
    sock: Option<&mut crate::sock::Sock>,
    touched: impl std::future::Future<Output = anyhow::Result<T>> + Send,
) -> anyhow::Result<Option<T>> {
    notify(sock, "touch your YubiKey, which is blinking".to_string()).await;
    rbw::pinentry::message_until(
        &config_pinentry().await?,
        &format!("{desc}\n\nTouch your YubiKey, which is blinking"),
        "Cancel",
        environment,
        touched,
    )
    .await
    .transpose()
}

// for the terminal of whoever asked. nothing depends on it
async fn notify(sock: Option<&mut crate::sock::Sock>, message: String) {
    if let Some(sock) = sock {
        let _ = sock
            .send(&rbw::protocol::Response::Notice { message })
            .await;
    }
}

// enough for an approval of many machines. what comes from a client is cut
// shorter than this
const MAX_PURPOSE: usize = 1000;

// a hint for the user about where the prompt comes from. it proves nothing:
// anything can show a window like this, and the purpose is only what the
// client says
fn unlock_desc(
    profile: &str,
    requester: &Requester,
    purpose: Option<&str>,
) -> String {
    let mut desc = format!("Unlock the vault '{profile}'");
    if let Some(purpose) = purpose {
        desc.push_str(" to ");
        desc.push_str(&printable(purpose, MAX_PURPOSE));
    }
    desc.push_str("\n\nAsked for by: ");
    desc.push_str(&requester.name);
    desc.push_str(&requester.started_by());
    desc
}

pub async fn unlock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    purpose: Option<&str>,
) -> anyhow::Result<()> {
    let peer = sock.peer();
    // also when already unlocked: the prompts for this process's requests
    // show it
    if let (Some(peer), Some(purpose)) = (peer, purpose) {
        state.lock().await.gate.note_purpose(peer, purpose);
    }
    let purpose = purpose.map(|purpose| printable(purpose, 120));
    unlock_state(state, environment, peer, purpose.as_deref(), Some(sock))
        .await?;

    respond_ack(sock).await?;

    Ok(())
}

async fn unlock_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    keys: rbw::locked::Keys,
    org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
) -> anyhow::Result<()> {
    let index_file = gate_index_file().await?;
    let mut state = state.lock().await;
    let state = &mut *state;
    // without its record of the vault the agent can't tell a name from a
    // password: better to say so now than on every request
    state.gate.ensure(&keys, &index_file)?;
    state.priv_key = Some(keys);
    state.org_keys = Some(org_keys);
    Ok(())
}

pub async fn lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    state.lock().await.clear();

    respond_ack(sock).await?;

    Ok(())
}

pub async fn check_lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock() {
        return Err(anyhow::anyhow!("agent is locked"));
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn sync(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let mut db = load_db().await?;

    let access_token = if let Some(access_token) = &db.access_token {
        access_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let refresh_token = if let Some(refresh_token) = &db.refresh_token {
        refresh_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find refresh token in db"));
    };
    let (
        access_token,
        (protected_key, protected_private_key, protected_org_keys, entries),
    ) = rbw::actions::sync(&access_token, &refresh_token)
        .await
        .context("failed to sync database from server")?;
    state.lock().await.gate.saw(&entries);
    if let Some(access_token) = access_token {
        db.access_token = Some(access_token);
    }
    db.protected_key = Some(protected_key);
    db.protected_private_key = Some(protected_private_key);
    db.protected_org_keys = protected_org_keys;
    db.entries = entries;
    save_db(&db).await?;

    if let Err(e) = subscribe_to_notifications(state.clone()).await {
        eprintln!("failed to subscribe to notifications: {e}");
    }

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

// what has to be asked before a secret is released
struct Prompt {
    entry: Option<String>,
    reason: String,
}

pub async fn decrypt_cipher(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    usage: crate::gate::Use,
) -> anyhow::Result<String> {
    let cipherstring = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;
    let index_file = gate_index_file().await?;

    let mut prompt =
        needed_prompt(&state, &index_file, peer, &cipherstring, usage)
            .await?;
    if matches!(prompt, Some(Prompt { entry: None, .. }))
        && state.lock().await.gate.may_resync()
    {
        if let Err(e) = sync(None, state.clone()).await {
            log::warn!("failed to sync for an unknown value: {e:#}");
        }
        prompt =
            needed_prompt(&state, &index_file, peer, &cipherstring, usage)
                .await?;
    }
    if prompt.is_some() {
        let _prompt = PROMPT.lock().await;
        // look again: the dialog we waited behind may have covered this
        // entry, and the agent may have been locked in the meantime
        if let Some(prompt) =
            needed_prompt(&state, &index_file, peer, &cipherstring, usage)
                .await?
        {
            let res = authenticate(&state, environment, &prompt).await;
            if let Some(peer) = peer {
                state.lock().await.gate.remember(
                    prompt.entry.as_deref(),
                    peer,
                    res.is_ok(),
                );
            }
            res?;
        }
    }

    // not held while asking: the lock timer needs the state too, and the
    // agent may have been locked by the time the user answers
    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = decrypt_entry_key(keys, entry_key)?;
    let plaintext = String::from_utf8(
        cipherstring
            .decrypt_symmetric(keys, entry_key.as_ref())
            .context("failed to decrypt encrypted secret")?,
    )
    .context("failed to parse decrypted secret")?;

    Ok(plaintext)
}

fn decrypt_entry_key(
    keys: &rbw::locked::Keys,
    entry_key: Option<&str>,
) -> anyhow::Result<Option<rbw::locked::Keys>> {
    let Some(entry_key) = entry_key else {
        return Ok(None);
    };
    let key_cipherstring = rbw::cipherstring::CipherString::new(entry_key)
        .context("failed to parse individual item encryption key")?;
    Ok(Some(rbw::locked::Keys::new(
        key_cipherstring
            .decrypt_locked_symmetric(keys)
            .context("failed to decrypt individual item encryption key")?,
    )))
}

// None when the value can be used as things stand: it is not a secret of an
// entry with master password reprompt, it only signs, or the user just approved
// the same entry for the same process
async fn needed_prompt(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    index_file: &std::path::Path,
    peer: Option<crate::sock::Peer>,
    cipherstring: &rbw::cipherstring::CipherString,
    usage: crate::gate::Use,
) -> anyhow::Result<Option<Prompt>> {
    let mut state = state.lock().await;
    let state = &mut *state;
    let Some(user_keys) = state.priv_key.as_ref() else {
        return Err(anyhow::anyhow!("agent is locked"));
    };
    let index = state.gate.ensure(user_keys, index_file)?;
    let entry = match index.classify(cipherstring).for_use(usage) {
        crate::gate::Verdict::Silent => return Ok(None),
        crate::gate::Verdict::Ask { entry } => entry,
    };
    let name = entry
        .as_deref()
        .and_then(|entry| index.name(entry))
        .cloned();

    // also for values without an entry: the prompt can't tell them apart,
    // so one answer is as good for the next as for the first, and `rbw
    // list` would otherwise ask once for every new entry
    match peer.and_then(|peer| state.gate.answer(entry.as_deref(), peer)) {
        Some(true) => return Ok(None),
        Some(false) => {
            return Err(anyhow::anyhow!(
                "not authorized to release {}",
                if entry.is_some() {
                    "secrets of this entry"
                } else {
                    "values that are not in the synced vault"
                }
            ))
        }
        None => {}
    }
    if let Some(entry) = &entry {
        if let Some(peer) = peer {
            if state.gate.take_unlock(peer) {
                state.gate.remember(Some(entry), peer, true);
                return Ok(None);
            }
        }
    }

    let requester = Requester::of(peer);
    let what = match (&entry, name) {
        (Some(_), Some(name)) => {
            let plaintext = state
                .key(name.org_id.as_deref())
                .and_then(|keys| {
                    let entry_key =
                        decrypt_entry_key(keys, name.key.as_deref()).ok()?;
                    rbw::cipherstring::CipherString::new(&name.name)
                        .ok()?
                        .decrypt_symmetric(keys, entry_key.as_ref())
                        .ok()
                })
                .and_then(|name| String::from_utf8(name).ok());
            plaintext.map_or_else(
                || "an entry whose name can't be read".to_string(),
                |name| format!("\"{}\"", printable(&name, 60)),
            )
        }
        (Some(_), None) => "an entry whose name is not known".to_string(),
        (None, _) => "something that is not in the synced vault".to_string(),
    };
    let reason = format!(
        "release a secret of {what} to {}{}{}",
        requester.name,
        peer.and_then(|peer| state.gate.purpose(peer)).map_or_else(
            || "\n".to_string(),
            |purpose| format!("\n\nRequested: {}", printable(purpose, 120)),
        ),
        requester.started_by()
    );
    Ok(Some(Prompt { entry, reason }))
}

// names come from the vault, which other people may be able to write to
fn printable(s: &str, max: usize) -> String {
    // line separators and bidi controls could make the text look like
    // another part of the prompt
    let mut out: String = s
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
        .take(max)
        .collect();
    if s.chars().count() > max {
        out.push_str("...");
    }
    out
}

// the program that asked and those that started it, outermost first
struct Requester {
    name: String,
    chain: Vec<String>,
}

impl Requester {
    fn of(peer: Option<crate::sock::Peer>) -> Self {
        let Some(crate::sock::Peer { pid, .. }) = peer else {
            return Self {
                // the system didn't say who is on the other end
                name: "a process that could not be identified".to_string(),
                chain: vec![],
            };
        };
        let mut chain = crate::process::chain(pid);
        let name = if chain.is_empty() {
            format!("pid {pid}")
        } else {
            format!("{} (pid {pid})", printable(&chain.remove(0), 40))
        };
        chain.reverse();
        Self { name, chain }
    }

    // for the end of a prompt
    fn started_by(&self) -> String {
        // the terminal or app and what is closest to the request say the
        // most, so leave out the middle
        const SHOWN: usize = 5;

        let mut names: Vec<_> =
            self.chain.iter().map(|name| printable(name, 40)).collect();
        names.dedup();
        if names.len() > SHOWN {
            names.splice(1..names.len() + 2 - SHOWN, ["...".to_string()]);
        }
        if names.is_empty() {
            return String::new();
        }
        format!("\nStarted by: {}", names.join(" > "))
    }
}

// the master password is the one answer that something else running as
// the user can't give
async fn authenticate(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    prompt: &Prompt,
) -> anyhow::Result<()> {
    master_password_reprompt(
        state,
        environment,
        &format!("Type the master password to {}", prompt.reason),
        None,
    )
    .await
}

// Asks for every signature, so there is nothing to remember. A plain yes or no
// could be answered by something else running as the user.
pub async fn confirm_signature(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
    what: &str,
) -> anyhow::Result<()> {
    let _prompt = PROMPT.lock().await;
    let requester = Requester::of(peer);
    let reason = format!(
        "{what}\n\nAsked for by: {}{}",
        requester.name,
        requester.started_by()
    );
    let mut yubikey_err = None;
    // nobody is there to touch the sensor or the yubikey of a remote machine
    if !crate::process::is_remote(&requester.chain) {
        match touch_id_confirm(state, &reason).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => {
                let e = unless_cancelled(e)?;
                log::warn!("failed to confirm with touch id: {e:#}");
            }
        }
        match yubikey_confirm(state, environment, &reason).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) => {
                let e = unless_cancelled(e)?;
                log::warn!("failed to confirm with the yubikey: {e:#}");
                yubikey_err = Some(format!("YubiKey: {e:#}"));
            }
        }
    }
    master_password_reprompt(
        state,
        environment,
        &format!("Type the master password to {reason}"),
        yubikey_err,
    )
    .await
}

// false when touch id is not set up
async fn touch_id_confirm(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    reason: &str,
) -> anyhow::Result<bool> {
    let Some(file) = touch_id_file().await? else {
        return Ok(false);
    };
    let reason = reason.to_string();
    let Some(keys) = tokio::task::spawn_blocking(move || {
        crate::touch_id::load(&file, &reason)
    })
    .await??
    else {
        return Ok(false);
    };
    // the user can write to the file, and an enclave key that needs no
    // fingerprint is easy to make. only the real file has the vault key
    check_vault_key(state, &keys).await?;
    Ok(true)
}

// false when it can't be used
async fn yubikey_confirm(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    reason: &str,
) -> anyhow::Result<bool> {
    let Some(file) = yubikey_file().await? else {
        return Ok(false);
    };
    let desc = format!("Confirm to {reason}");
    let Some(keys) = yubikey_keys(&file, &desc, environment, None).await?
    else {
        return Ok(false);
    };
    // the user can write to the file, and could make one for another yubikey
    check_vault_key(state, &keys).await?;
    Ok(true)
}

async fn check_vault_key(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(ours) = state.priv_key.as_ref() else {
        return Err(anyhow::anyhow!("agent is locked"));
    };
    if ours.enc_key() != keys.enc_key() || ours.mac_key() != keys.mac_key() {
        return Err(anyhow::anyhow!("this did not give the vault key"));
    }
    Ok(())
}

async fn master_password_reprompt(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    desc: &str,
    // from what was tried before this
    mut first_err: Option<String>,
) -> anyhow::Result<()> {
    let db = load_db().await?;

    let Some(kdf) = db.kdf else {
        return Err(anyhow::anyhow!("failed to find kdf type in db"));
    };
    let Some(iterations) = db.iterations else {
        return Err(anyhow::anyhow!(
            "failed to find number of iterations in db"
        ));
    };
    let memory = db.memory;
    let parallelism = db.parallelism;
    let Some(protected_key) = db.protected_key else {
        return Err(anyhow::anyhow!("failed to find protected key in db"));
    };
    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let email = config_email().await?;

    let mut err_msg = None;
    for i in 1_u8..=3 {
        let err = if i > 1 {
            // this unwrap is safe because we only ever continue the loop
            // if we have set err_msg
            Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
        } else {
            first_err.take()
        };
        let password = rbw::pinentry::getpin(
            &config_pinentry().await?,
            "Master Password",
            desc,
            err.as_deref(),
            environment,
            true,
        )
        .await
        .context("failed to read password from pinentry")?;
        match rbw::actions::unlock(
            &email,
            &password,
            kdf,
            iterations,
            memory,
            parallelism,
            &protected_key,
            &protected_private_key,
            &db.protected_org_keys,
        ) {
            // the user can write to the local copy of the vault, where a
            // different password could be made to work
            Ok((keys, _)) => return check_vault_key(state, &keys).await,
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to unlock database");
                }
                err_msg = Some(message);
            }
            Err(e) => return Err(e).context("failed to unlock database"),
        }
    }

    Ok(())
}

pub async fn decrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let plaintext = decrypt_cipher(
        state,
        environment,
        sock.peer(),
        cipherstring,
        entry_key,
        org_id,
        crate::gate::Use::Release,
    )
    .await?;
    respond_decrypt(sock, plaintext).await?;

    Ok(())
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let cipherstring = encrypt_value(keys, entry_key, plaintext)?;

    respond_encrypt(sock, cipherstring.to_string()).await?;

    Ok(())
}

fn encrypt_value(
    keys: &rbw::locked::Keys,
    entry_key: Option<&str>,
    plaintext: &str,
) -> anyhow::Result<rbw::cipherstring::CipherString> {
    let entry_key = decrypt_entry_key(keys, entry_key)?;
    rbw::cipherstring::CipherString::encrypt_symmetric(
        entry_key.as_ref().unwrap_or(keys),
        plaintext.as_bytes(),
    )
    .context("failed to encrypt plaintext secret")
}

#[cfg(feature = "clipboard")]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
) -> anyhow::Result<()> {
    let mut state = state.lock().await;
    if let Some(clipboard) = &mut state.clipboard {
        clipboard.set_text(text).map_err(|e| {
            anyhow::anyhow!("couldn't store value to clipboard: {e}")
        })?;
    }

    respond_ack(sock).await?;

    Ok(())
}

#[cfg(not(feature = "clipboard"))]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    _state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    _text: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Error {
        error: "clipboard not supported".to_string(),
    })
    .await?;

    Ok(())
}

pub async fn version(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Version {
        version: rbw::protocol::VERSION,
    })
    .await?;

    Ok(())
}

async fn respond_ack(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Ack).await?;

    Ok(())
}

async fn respond_decrypt(
    sock: &mut crate::sock::Sock,
    plaintext: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Decrypt { plaintext })
        .await?;

    Ok(())
}

async fn respond_encrypt(
    sock: &mut crate::sock::Sock,
    cipherstring: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Encrypt { cipherstring })
        .await?;

    Ok(())
}

async fn config_email() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    config.email.map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        Ok,
    )
}

async fn load_db() -> anyhow::Result<rbw::db::Db> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        rbw::db::Db::load_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn save_db(db: &rbw::db::Db) -> anyhow::Result<()> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        db.save_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn gate_index_file() -> anyhow::Result<std::path::PathBuf> {
    let config = rbw::config::Config::load_async().await?;
    let Some(email) = &config.email else {
        return Err(anyhow::anyhow!(
            "failed to find email address in config"
        ));
    };
    Ok(rbw::dirs::gate_index_file(&config.server_name(), email))
}

// None when touch id is turned off
async fn touch_id_file() -> anyhow::Result<Option<std::path::PathBuf>> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config
        .email
        .as_ref()
        .filter(|_| config.touch_id)
        .map(|email| rbw::dirs::touch_id_file(&config.server_name(), email)))
}

// None when unlocking with a yubikey is turned off
async fn yubikey_file() -> anyhow::Result<Option<std::path::PathBuf>> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config
        .email
        .as_ref()
        .filter(|_| config.yubikey)
        .map(|email| rbw::dirs::yubikey_file(&config.server_name(), email)))
}

async fn config_base_url() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.base_url())
}

async fn config_pinentry() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.pinentry)
}

pub async fn subscribe_to_notifications(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.notifications_handler.is_connected() {
        return Ok(());
    }

    let config = rbw::config::Config::load_async()
        .await
        .context("Config is missing")?;
    let email = config.email.clone().context("Config is missing email")?;
    let db = rbw::db::Db::load_async(config.server_name().as_str(), &email)
        .await?;
    let access_token =
        db.access_token.context("Error getting access token")?;

    let websocket_url = format!(
        "{}/hub?access_token={}",
        config.notifications_url(),
        access_token
    )
    .replace("https://", "wss://");

    let mut state = state.lock().await;
    state
        .notifications_handler
        .connect(websocket_url)
        .await
        .err()
        .map_or_else(|| Ok(()), |err| Err(anyhow::anyhow!(err.to_string())))
}

fn ssh_fingerprint(key: &ssh_agent_lib::ssh_key::PublicKey) -> String {
    key.fingerprint(ssh_agent_lib::ssh_key::HashAlg::Sha256)
        .to_string()
}

pub async fn get_ssh_public_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    peer: Option<crate::sock::Peer>,
) -> anyhow::Result<Vec<ssh_agent_lib::ssh_key::PublicKey>> {
    let environment = {
        let state = state.lock().await;
        if state.gate.ssh_limits().is_some_and(|limits| {
            limits.ssh_keys.as_ref().is_some_and(Vec::is_empty)
        }) {
            return Ok(vec![]);
        }
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(
        state.clone(),
        &environment,
        peer,
        Some("list the ssh keys"),
        None,
    )
    .await?;

    let limits = ssh_limits(&state).await?;
    let mut keys = vault_ssh_keys(&state, &environment, peer).await?;
    for (setting, listed) in [
        ("ssh_keys", &limits.ssh_keys),
        ("ssh_confirm_keys", &limits.ssh_confirm_keys),
    ] {
        for fingerprint in listed.iter().flatten() {
            if !keys.iter().any(|key| key.fingerprint == *fingerprint) {
                log::warn!(
                    "no ssh key in the vault matches {fingerprint} in \
                     {setting}"
                );
            }
        }
    }
    keys.retain(|key| limits.allows(&key.fingerprint));

    Ok(keys.into_iter().map(|key| key.public).collect())
}

// None for a key that cannot be read, for example of a type that is newer than
// this version. one such entry must not take the other keys away
fn vault_public_key(
    entry_id: &str,
    public_key: &str,
) -> Option<ssh_agent_lib::ssh_key::PublicKey> {
    public_key
        .parse()
        .inspect_err(|e| {
            log::warn!("skipping the ssh key entry {entry_id}: {e}");
        })
        .ok()
}

struct VaultSshKey {
    name: String,
    fingerprint: String,
    public: ssh_agent_lib::ssh_key::PublicKey,
}

async fn vault_ssh_keys(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
) -> anyhow::Result<Vec<VaultSshKey>> {
    let db = load_db().await?;
    let mut keys = Vec::new();
    for entry in db.entries {
        let rbw::db::EntryData::SshKey {
            public_key: Some(public_key),
            ..
        } = &entry.data
        else {
            continue;
        };
        let mut plaintexts = Vec::new();
        for encrypted in [&entry.name, public_key] {
            plaintexts.push(
                decrypt_cipher(
                    state.clone(),
                    environment,
                    peer,
                    encrypted,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    crate::gate::Use::Release,
                )
                .await?,
            );
        }
        let Some(public) = vault_public_key(&entry.id, &plaintexts[1]) else {
            continue;
        };
        keys.push(VaultSshKey {
            name: plaintexts.swap_remove(0),
            fingerprint: ssh_fingerprint(&public),
            public,
        });
    }
    Ok(keys)
}

// only while unlocked, see Gate::ssh_limits
async fn ssh_limits(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<rbw::protocol::SshLimits> {
    let index_file = gate_index_file().await?;
    let mut state = state.lock().await;
    let state = &mut *state;
    let Some(keys) = state.priv_key.as_ref() else {
        return Err(anyhow::anyhow!("agent is locked"));
    };
    state.gate.ensure(keys, &index_file)?;
    state
        .gate
        .ssh_limits()
        .cloned()
        .context("the agent has no trusted record of the vault")
}

pub async fn get_ssh_limits(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let limits = ssh_limits(&state).await?;
    sock.send(&rbw::protocol::Response::SshLimits { limits })
        .await
}

pub async fn set_ssh_keys(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    list: rbw::protocol::SshList,
    keys: Option<Vec<String>>,
) -> anyhow::Result<()> {
    change_ssh_keys(&state, environment, sock.peer(), list, keys).await?;
    respond_ack(sock).await
}

// Always asks for the master password, also right after unlocking: that
// prompt could not say what the new list is.
pub async fn change_ssh_keys(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
    list: rbw::protocol::SshList,
    keys: Option<Vec<String>>,
) -> anyhow::Result<()> {
    unlock_state(
        state.clone(),
        environment,
        peer,
        Some("change how ssh keys are used"),
        None,
    )
    .await?;
    if *ssh_limits(state).await?.get_mut(list) == keys {
        return Ok(());
    }

    let in_vault = vault_ssh_keys(state, environment, peer).await?;
    let mut shown = Vec::new();
    for fingerprint in keys.iter().flatten() {
        let key = in_vault
            .iter()
            .find(|key| key.fingerprint == *fingerprint)
            .with_context(|| {
                format!(
                    "no ssh key in the vault matches {}. if it is new, run \
                     `rbw sync` first",
                    printable(fingerprint, 60)
                )
            })?;
        shown.push(format!(
            "\n\"{}\" {fingerprint}",
            printable(&key.name, 60)
        ));
    }

    let what = format!(
        "{}{}",
        ssh_list_change(list, keys.as_deref()),
        shown.concat()
    );
    save_ssh_limits(state, environment, peer, &[what], |limits| {
        *limits.get_mut(list) = keys;
    })
    .await
}

// `what` is the same text in versions that get shorter, for pinentry
async fn save_ssh_limits(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
    what: &[String],
    change: impl FnOnce(&mut rbw::protocol::SshLimits) + Send,
) -> anyhow::Result<()> {
    let requester = Requester::of(peer);
    let desc = what
        .iter()
        .map(|what| {
            format!(
                "Type the master password to {what}\n\nAsked for by: {}{}",
                requester.name,
                requester.started_by()
            )
        })
        .find(|desc| rbw::pinentry::fits(desc))
        .context(
            "this is too much to show in one prompt. make the change in \
             smaller steps",
        )?;
    let _prompt = PROMPT.lock().await;
    master_password_reprompt(state, environment, &desc, None).await?;

    let index_file = gate_index_file().await?;
    // read again: another change may have been made while asking
    let mut limits = ssh_limits(state).await?;
    change(&mut limits);
    let mut state = state.lock().await;
    let state = &mut *state;
    let Some(user_keys) = state.priv_key.as_ref() else {
        return Err(anyhow::anyhow!("agent is locked"));
    };
    state.gate.set_ssh_limits(user_keys, &index_file, limits)?;
    // they were for the machines that these names stood for before
    state.ssh_approvals.clear();
    Ok(())
}

fn ssh_list_change(
    list: rbw::protocol::SshList,
    keys: Option<&[String]>,
) -> &'static str {
    use rbw::protocol::SshList::{Allowed, Confirmed};

    match (list, keys) {
        (Allowed, None) => "let the ssh agent use every key in the vault",
        (Allowed, Some([])) => "let the ssh agent use no key",
        (Allowed, Some(_)) => "let the ssh agent use only these keys:",
        (Confirmed, None | Some([])) => {
            "let the ssh agent sign with every key without asking"
        }
        (Confirmed, Some(_)) => {
            "let the ssh agent ask before signing only with these keys:"
        }
    }
}

pub async fn set_ssh_logins(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    change: rbw::protocol::SshLogins,
) -> anyhow::Result<()> {
    change_ssh_logins(&state, environment, sock.peer(), change).await?;
    respond_ack(sock).await
}

pub async fn change_ssh_logins(
    state: &std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    peer: Option<crate::sock::Peer>,
    change: rbw::protocol::SshLogins,
) -> anyhow::Result<()> {
    use rbw::protocol::SshLogins::{Confirm, Hosts};

    unlock_state(
        state.clone(),
        environment,
        peer,
        Some("change how ssh logins are confirmed"),
        None,
    )
    .await?;
    let limits = ssh_limits(state).await?;
    let what = match &change {
        Confirm(confirm) if *confirm == limits.ssh_confirm_logins => {
            return Ok(())
        }
        Confirm(false) => {
            vec!["let the ssh agent log in without asking".to_string()]
        }
        Confirm(true) => {
            let what = "let the ssh agent ask before every login that is \
                        not exempt. Known machines:";
            if limits.ssh_hosts.is_empty() {
                vec![format!("{what} none")]
            } else {
                let hosts: Vec<_> = limits.ssh_hosts.iter().collect();
                vec![
                    format!("{what}{}", host_lines("", &hosts)),
                    format!("{what} {}", host_names(&hosts)),
                ]
            }
        }
        Hosts(hosts) if *hosts == limits.ssh_hosts => return Ok(()),
        Hosts(hosts) => {
            // the name is what the user goes by in the prompt
            for host in hosts {
                let name =
                    rbw::ssh_host::name(hosts, &host.fingerprint).unwrap();
                if name != host.name {
                    return Err(anyhow::anyhow!(
                        "{} is listed as both {name} and {}",
                        host.fingerprint,
                        host.name
                    ));
                }
            }
            ssh_hosts_change(&limits.ssh_hosts, hosts)
        }
    };
    save_ssh_limits(state, environment, peer, &what, |limits| match change {
        Confirm(confirm) => limits.ssh_confirm_logins = confirm,
        Hosts(hosts) => limits.ssh_hosts = hosts,
    })
    .await
}

// In full, and shorter for when that is too much for a prompt.
fn ssh_hosts_change(
    old: &[rbw::ssh_host::SshHost],
    new: &[rbw::ssh_host::SshHost],
) -> Vec<String> {
    let what = "change the machines that the ssh agent knows.";
    let added = only_in(new, old);
    let removed = only_in(old, new);
    if added.is_empty() && removed.is_empty() {
        return vec![format!("{what} Only their order is different")];
    }
    let mut short = what.to_string();
    for (verb, hosts) in [("\nAdd: ", &added), ("\nRemove: ", &removed)] {
        if !hosts.is_empty() {
            short.push_str(verb);
            short.push_str(&host_names(hosts));
        }
    }
    vec![
        format!(
            "{what}{}{}",
            host_lines("Add ", &added),
            host_lines("Remove ", &removed)
        ),
        short,
    ]
}

fn only_in<'a>(
    these: &'a [rbw::ssh_host::SshHost],
    others: &[rbw::ssh_host::SshHost],
) -> Vec<&'a rbw::ssh_host::SshHost> {
    these.iter().filter(|host| !others.contains(host)).collect()
}

fn host_lines(verb: &str, hosts: &[&rbw::ssh_host::SshHost]) -> String {
    let lines: Vec<_> =
        hosts.iter().map(|host| format!("\n{verb}{host}")).collect();
    lines.concat()
}

// Without the host keys, but with how many there are. Those that never ask
// come first, because they matter the most.
fn host_names(hosts: &[&rbw::ssh_host::SshHost]) -> String {
    let mut machines = std::collections::BTreeMap::new();
    for host in hosts {
        let entry = host.to_string();
        let machine = entry
            .split_once('=')
            .map_or(entry.as_str(), |(machine, _)| machine);
        *machines
            .entry((!host.exempt, machine.to_string()))
            .or_insert(0) += 1;
    }
    let machines: Vec<_> = machines
        .into_iter()
        .map(|((_, machine), keys)| {
            format!(
                "{machine} ({keys} key{})",
                if keys == 1 { "" } else { "s" }
            )
        })
        .collect();
    machines.join(", ")
}

// Asks once, and then lets the processes that the client starts log in for as
// long as it stays connected.
pub async fn ssh_approve(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: rbw::protocol::Environment,
    request: rbw::protocol::SshApproval,
) -> anyhow::Result<()> {
    let wrapper = sock.peer().context("can't tell which process asked")?;
    {
        let mut state = state.lock().await;
        state.set_last_environment(environment.clone());
        state.set_timeout();
    }
    let limit = std::time::Duration::from_secs(
        request.max_seconds.min(rbw::protocol::MAX_APPROVAL),
    );
    let what = approval_text(&request, limit);
    let confirmed = unlock_state(
        state.clone(),
        &environment,
        Some(wrapper),
        Some(&what),
        Some(sock),
    )
    .await?;

    let limits = ssh_limits(&state).await?;
    if !limits.ssh_confirm_logins {
        // no login asks, so there is nothing to approve
        return respond_ack(sock).await;
    }
    for host in &request.hosts {
        let (_, name) = rbw::ssh_host::split_user(host).map_err(|why| {
            anyhow::anyhow!("{why}: {}", printable(host, 60))
        })?;
        if !limits.ssh_hosts.iter().any(|host| host.name == *name) {
            return Err(anyhow::anyhow!(
                "{} is not in ssh_hosts",
                printable(name, 60)
            ));
        }
    }
    if !confirmed || printable(&what, MAX_PURPOSE) != what {
        confirm_signature(&state, &environment, Some(wrapper), &what)
            .await
            .context("the logins were not approved")?;
    }

    let connected = std::sync::Arc::new(());
    {
        let mut state = state.lock().await;
        if state.needs_unlock() {
            return Err(anyhow::anyhow!("agent is locked"));
        }
        state.ssh_approvals.push(crate::approval::Approval {
            wrapper,
            connected: std::sync::Arc::downgrade(&connected),
            start: std::time::SystemTime::now(),
            limit,
            hosts: request.hosts,
        });
    }
    let res = respond_ack(sock).await;
    if res.is_ok() {
        // the wrapper sends nothing more, so this waits for it to exit
        tokio::select! {
            () = sock.closed() => {}
            () = crate::timeout::sleep_wall_clock(limit) => {}
        }
    }
    drop(connected);
    let mut state = state.lock().await;
    state
        .ssh_approvals
        .retain(crate::approval::Approval::is_active);
    if !state.needs_unlock() {
        state.set_timeout();
    }
    // nothing is left to tell the wrapper
    Ok(())
}

fn approval_text(
    request: &rbw::protocol::SshApproval,
    limit: std::time::Duration,
) -> String {
    let machines: Vec<_> = request
        .hosts
        .iter()
        // a user and a name of 40 characters each
        .map(|host| format!("\"{}\"", printable(host, 81)))
        .collect();
    format!(
        "log in to {} without asking again while this runs: {} (for at most \
         {})",
        machines.join(", "),
        printable(&request.command, 200),
        humantime::format_duration(limit)
    )
}

// What to ask before a login, to finish "Type the master password to ...".
// None if it needs no confirmation.
fn login_to_confirm(
    limits: &rbw::protocol::SshLimits,
    login: Option<&crate::ssh_agent::Login>,
) -> Option<String> {
    let login = login.filter(|_| limits.ssh_confirm_logins)?;
    let hosts = &limits.ssh_hosts;
    let machine = match (&login.host_key, &login.user) {
        (Some(host_key), Some(user))
            if rbw::ssh_host::is_exempt(hosts, host_key, user) =>
        {
            return None
        }
        (Some(host_key), _) => rbw::ssh_host::name(hosts, host_key)
            .map_or_else(
                || format!("the unlisted machine {host_key}"),
                |name| format!("\"{name}\""),
            ),
        (None, _) => "an unknown machine".to_string(),
    };
    let user = login.user.as_ref().map_or_else(String::new, |user| {
        format!(" as \"{}\"", printable(user, 40))
    });
    Some(format!("log in to {machine}{user}"))
}

fn check_ssh_key_allowed(
    limits: &rbw::protocol::SshLimits,
    fingerprint: &str,
) -> anyhow::Result<()> {
    if limits.allows(fingerprint) {
        return Ok(());
    }
    log::warn!(
        "refused to sign with {fingerprint}, which is not in ssh_keys"
    );
    Err(anyhow::anyhow!(
        "the ssh key {fingerprint} is not in ssh_keys"
    ))
}

pub async fn find_ssh_private_key(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    peer: Option<crate::sock::Peer>,
    request_public_key: ssh_agent_lib::ssh_key::PublicKey,
    // what the signature is for, to finish "sign with the key ..."
    used_for: &str,
    // None if it is certainly not for a login
    login: Option<&crate::ssh_agent::Login>,
    // the process that an approval has to cover, if one can
    started: Option<crate::sock::Peer>,
) -> anyhow::Result<ssh_agent_lib::ssh_key::PrivateKey> {
    let fingerprint = ssh_fingerprint(&request_public_key);
    let index_file = gate_index_file().await?;
    let (environment, shown_login) = {
        let state = state.lock().await;
        // before the first unlock, this has to wait until after it
        if let Some(limits) = state.gate.ssh_limits() {
            check_ssh_key_allowed(limits, &fingerprint)?;
        }
        state.set_timeout();
        (
            state.last_environment().clone(),
            state.gate.ssh_limits().map_or_else(
                || {
                    crate::gate::unverified_ssh_limits(&index_file)
                        .and_then(|limits| login_to_confirm(&limits, login))
                },
                |limits| login_to_confirm(limits, login),
            ),
        )
    };
    let purpose = shown_login.as_ref().map_or_else(
        || format!("sign with the ssh key {fingerprint} {used_for}"),
        |login| format!("{login} with the ssh key {fingerprint}"),
    );
    // room for a machine, a user and a key, which are fingerprints of 50
    // characters and a name of 40
    let shown = printable(&purpose, 240);
    // the unlock only stands in for a confirmation if its prompt said
    // everything, the key included
    let confirmed =
        unlock_state(state.clone(), &environment, peer, Some(&shown), None)
            .await?
            && shown == purpose;
    // clients can ask for a signature with a key that was not listed
    let limits = ssh_limits(&state).await?;
    check_ssh_key_allowed(&limits, &fingerprint)?;
    let confirm_key = limits.confirms(&fingerprint);
    let approved = match (started, login) {
        (Some(peer), Some(login)) => {
            state.lock().await.ssh_approvals.iter().any(|approval| {
                approval.covers(peer, login, &limits.ssh_hosts)
            })
        }
        _ => false,
    };
    let login = login_to_confirm(&limits, login);
    // before the first unlock, the prompt showed a list that could not be
    // checked. that only counts if the real one says the same
    let ask = (confirm_key && !confirmed)
        || (login.is_some()
            && !approved
            && !(confirmed && login == shown_login));

    let request_bytes = request_public_key.to_bytes();

    let db = load_db().await?;

    for entry in db.entries {
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            ..
        } = &entry.data
        {
            let Some(public_key_enc) = public_key else {
                continue;
            };
            let public_key_plaintext = decrypt_cipher(
                state.clone(),
                &environment,
                peer,
                public_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                crate::gate::Use::Release,
            )
            .await?;
            let Some(public_key) =
                vault_public_key(&entry.id, &public_key_plaintext)
            else {
                continue;
            };

            if public_key.to_bytes() == request_bytes {
                let private_key_enc =
                    private_key.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("Matching entry has no private key")
                    })?;

                if ask {
                    let name = decrypt_cipher(
                        state.clone(),
                        &environment,
                        peer,
                        &entry.name,
                        entry.key.as_deref(),
                        entry.org_id.as_deref(),
                        crate::gate::Use::Release,
                    )
                    .await?;
                    let what = match login {
                        Some(login) if !confirm_key => login,
                        login => format!(
                            "sign with the ssh key \"{}\" {}",
                            printable(&name, 60),
                            login.map_or_else(
                                || printable(used_for, 60),
                                |login| format!("to {login}")
                            )
                        ),
                    };
                    confirm_signature(&state, &environment, peer, &what)
                        .await
                        .context("the signature was not confirmed")?;
                }

                let private_key_plaintext = decrypt_cipher(
                    state.clone(),
                    &environment,
                    peer,
                    private_key_enc,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    crate::gate::Use::Sign,
                )
                .await?;

                return ssh_agent_lib::ssh_key::PrivateKey::from_openssh(
                    private_key_plaintext,
                )
                .map_err(anyhow::Error::new);
            }
        }
    }

    Err(anyhow::anyhow!("No matching private key found"))
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn printable_drops_what_could_fake_the_prompt() {
        assert_eq!(printable("a\nb\u{2028}c\u{202e}d\u{2066}", 10), "abcd");
        assert_eq!(printable("abc", 3), "abc");
        assert_eq!(printable("abcd", 3), "abc...");
    }

    fn hosts(entries: &[(&str, u8)]) -> Vec<rbw::ssh_host::SshHost> {
        entries
            .iter()
            .map(|(machine, key)| {
                let key = rbw::base64::encode([*key; 32]);
                let key = key.trim_end_matches('=');
                format!("{machine}=SHA256:{key}").parse().unwrap()
            })
            .collect()
    }

    #[test]
    fn small_change_of_the_ssh_hosts_is_shown_in_full() {
        let old = hosts(&[("a", 1), ("b", 2)]);
        let new = hosts(&[("a", 1), ("exempt:root@c", 3)]);
        let what = ssh_hosts_change(&old, &new);
        assert!(rbw::pinentry::fits(&what[0]));
        assert_eq!(
            what[0],
            format!(
                "change the machines that the ssh agent knows.\n\
                 Add {}\nRemove {}",
                new[1], old[1]
            )
        );
        assert_eq!(
            what[1],
            "change the machines that the ssh agent knows.\n\
             Add: exempt:root@c (1 key)\nRemove: b (1 key)"
        );
        let swapped = [old[1].clone(), old[0].clone()];
        assert!(ssh_hosts_change(&old, &swapped)[0].contains("order"));
    }

    #[test]
    fn many_ssh_hosts_still_fit_in_the_prompt() {
        let mut entries: Vec<_> = (0..20)
            .flat_map(|n| {
                [
                    (format!("machine-{n}"), n),
                    (format!("machine-{n}"), n + 100),
                ]
            })
            .collect();
        entries.push(("exempt:agent@machine-0".to_string(), 0));
        entries.push(("exempt:agent@machine-0".to_string(), 100));
        let entries: Vec<_> = entries
            .iter()
            .map(|(name, key)| (name.as_str(), *key))
            .collect();
        let what = ssh_hosts_change(&[], &hosts(&entries));
        assert!(!rbw::pinentry::fits(&what[0]));
        assert!(rbw::pinentry::fits(&what[1]));
        assert!(what[1].contains(
            "Add: exempt:agent@machine-0 (2 keys), machine-0 (2 keys), "
        ));
        assert_eq!(what[1].matches("(2 keys)").count(), 21);
    }

    fn requester(chain: &[&str]) -> Requester {
        Requester {
            name: "rbw (pid 1)".to_string(),
            chain: chain.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn unlock_desc_says_what_for_and_who_asked() {
        assert_eq!(
            unlock_desc("rbw", &requester(&[]), None),
            "Unlock the vault 'rbw'\n\n\
             Asked for by: rbw (pid 1)"
        );
        assert_eq!(
            unlock_desc(
                "rbw",
                &requester(&["iTerm2", "zsh", "git\n"]),
                Some("get \"a\nb\"")
            ),
            "Unlock the vault 'rbw' to get \"ab\"\n\n\
             Asked for by: rbw (pid 1)\nStarted by: iTerm2 > zsh > git"
        );
    }

    #[test]
    fn started_by_keeps_both_ends_of_a_long_chain() {
        for (chain, expected) in [
            (&["a", "b", "b", "c"][..], "a > b > c"),
            (&["a", "b", "c", "d", "e"], "a > b > c > d > e"),
            (&["a", "b", "c", "d", "e", "f"], "a > ... > d > e > f"),
            (&["a", "b", "c", "d", "e", "f", "g"], "a > ... > e > f > g"),
        ] {
            assert_eq!(
                requester(chain).started_by(),
                format!("\nStarted by: {expected}")
            );
        }
    }

    #[test]
    fn only_cancelling_ends_the_request() {
        assert!(unless_cancelled(rbw::error::Error::RequestCancelled.into())
            .is_err());
        assert!(unless_cancelled(anyhow::anyhow!("closed lid")).is_ok());
    }

    #[test]
    fn touch_id_reason_continues_a_sentence() {
        assert_eq!(
            touch_id_reason("Unlock the vault 'rbw'"),
            "unlock the vault 'rbw'"
        );
    }

    fn keys(byte: u8) -> rbw::locked::Keys {
        let mut data = rbw::locked::Vec::new();
        data.extend(std::iter::repeat_n(byte, 64));
        rbw::locked::Keys::new(data)
    }

    #[test]
    fn encrypts_with_the_key_of_the_entry() {
        let user_keys = keys(1);
        let entry_key = rbw::cipherstring::CipherString::encrypt_symmetric(
            &user_keys, &[2; 64],
        )
        .unwrap()
        .to_string();

        for (entry_key, expected) in
            [(Some(entry_key.as_str()), keys(2)), (None, keys(1))]
        {
            let value =
                encrypt_value(&user_keys, entry_key, "secret").unwrap();
            assert_eq!(
                value.decrypt_symmetric(&expected, None).unwrap(),
                b"secret"
            );
        }
    }
}
