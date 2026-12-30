use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex, RwLock};
use totp_rs::{Algorithm, Secret, TOTP};
use tracing::warn;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

use crate::api::AppState;
use crate::db::Database;
use crate::models::{Session, User, UserPublic};

pub const SESSION_COOKIE_NAME: &str = "servebeat_session";
const CHALLENGE_TTL: Duration = Duration::from_secs(300);

struct PendingReg {
    user_id: i64,
    name: String,
    state: PasskeyRegistration,
    created_at: Instant,
}

struct PendingAuth {
    user_id: i64,
    passkey_rows: Vec<(i64, Passkey)>,
    state: PasskeyAuthentication,
    created_at: Instant,
}

#[derive(Clone)]
pub struct AuthService {
    webauthn: Arc<RwLock<Webauthn>>,
    rp_id: Arc<RwLock<String>>,
    rp_origin: Arc<RwLock<String>>,
    pending_reg: Arc<Mutex<HashMap<String, PendingReg>>>,
    pending_auth: Arc<Mutex<HashMap<String, PendingAuth>>>,
}

impl AuthService {
    pub fn new(rp_id: &str, rp_origin: &str) -> Result<Self> {
        let origin = Url::parse(rp_origin)
            .map_err(|e| anyhow!("Invalid WEBAUTHN_RP_ORIGIN '{rp_origin}': {e}"))?;
        let webauthn = WebauthnBuilder::new(rp_id, &origin)?
            .rp_name("ServeBeat")
            .build()?;

        Ok(Self {
            webauthn: Arc::new(RwLock::new(webauthn)),
            rp_id: Arc::new(RwLock::new(rp_id.to_string())),
            rp_origin: Arc::new(RwLock::new(rp_origin.to_string())),
            pending_reg: Arc::new(Mutex::new(HashMap::new())),
            pending_auth: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub async fn reconfigure_webauthn(&self, rp_id: &str, rp_origin: &str) -> Result<()> {
        let clean_id = rp_id.trim();
        let clean_origin = rp_origin.trim().trim_end_matches('/');
        if clean_id.is_empty() || clean_id.contains("://") || clean_id.contains('/') {
            return Err(anyhow!(
                "WEBAUTHN_RP_ID must be a plain hostname (e.g. monitor.jogjacloud.com)"
            ));
        }
        let origin = Url::parse(clean_origin)
            .map_err(|e| anyhow!("Invalid WEBAUTHN_RP_ORIGIN '{clean_origin}': {e}"))?;
        let rebuilt = WebauthnBuilder::new(clean_id, &origin)?
            .rp_name("ServeBeat")
            .build()?;

        *self.webauthn.write().await = rebuilt;
        *self.rp_id.write().await = clean_id.to_string();
        *self.rp_origin.write().await = clean_origin.to_string();
        Ok(())
    }

    pub async fn current_webauthn_settings(&self) -> (String, String) {
        (
            self.rp_id.read().await.clone(),
            self.rp_origin.read().await.clone(),
        )
    }

    pub fn hash_password(password: &str) -> Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow!("Password hashing failed: {e}"))?
            .to_string();
        Ok(hash)
    }

    pub fn verify_password(password: &str, password_hash: &str) -> bool {
        let Ok(parsed) = PasswordHash::new(password_hash) else {
            return false;
        };
        Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok()
    }

    pub fn build_totp(username: &str, secret_base32: &str) -> Result<TOTP> {
        let secret = Secret::Encoded(secret_base32.to_string());
        let bytes = secret
            .to_bytes()
            .map_err(|e| anyhow!("Invalid TOTP secret: {e}"))?;
        TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            bytes,
            Some("ServeBeat".to_string()),
            username.to_string(),
        )
        .map_err(|e| anyhow!("Failed to construct TOTP: {e}"))
    }
}

pub fn extract_session_token(headers: &HeaderMap) -> Option<String> {
    let cookie_header = headers.get(COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix(&format!("{SESSION_COOKIE_NAME}=")) {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn session_cookie_header(token: &str, max_age_secs: i64) -> HeaderValue {
    let val = format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}"
    );
    HeaderValue::from_str(&val).expect("valid cookie header")
}

fn clear_cookie_header() -> HeaderValue {
    HeaderValue::from_static("servebeat_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

pub async fn resolve_session(db: &Database, headers: &HeaderMap) -> Option<(Session, User)> {
    let token = extract_session_token(headers)?;
    let session = db.get_valid_session(&token).await.ok().flatten()?;
    let user = db.get_user_by_id(session.user_id).await.ok().flatten()?;
    Some((session, user))
}

/// Extractor that requires a fully authenticated (MFA-verified) session.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user: User,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> std::result::Result<Self, Self::Rejection> {
        let Some((session, user)) = resolve_session(&state.db, &parts.headers).await else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Authentication required" })),
            )
                .into_response());
        };

        if !session.mfa_verified {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "MFA verification required", "mfa_required": true })),
            )
                .into_response());
        }

        Ok(AuthUser { user })
    }
}

// ── Auth Handlers ─────────────────────────────────────────────────────────

pub async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let user_count = state.db.user_count().await.unwrap_or(0);
    let setup_required = user_count == 0;

    if let Some((session, user)) = resolve_session(&state.db, &headers).await {
        let passkeys = state
            .db
            .list_passkeys_for_user(user.id)
            .await
            .unwrap_or_default();
        let mut mfa_methods = Vec::new();
        if user.totp_enabled {
            mfa_methods.push("totp");
        }
        if !passkeys.is_empty() {
            mfa_methods.push("passkey");
        }

        if session.mfa_verified {
            let public = UserPublic {
                id: user.id,
                username: user.username,
                totp_enabled: user.totp_enabled,
                passkeys_count: passkeys.len(),
                created_at: user.created_at,
            };
            return Json(json!({
                "setup_required": setup_required,
                "authenticated": true,
                "mfa_pending": false,
                "user": public,
            }))
            .into_response();
        } else {
            return Json(json!({
                "setup_required": setup_required,
                "authenticated": false,
                "mfa_pending": true,
                "mfa_methods": mfa_methods,
                "username": user.username,
            }))
            .into_response();
        }
    }

    Json(json!({
        "setup_required": setup_required,
        "authenticated": false,
        "mfa_pending": false,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct CredentialsRequest {
    pub username: String,
    pub password: String,
}

pub async fn setup_admin(
    State(state): State<AppState>,
    Json(req): Json<CredentialsRequest>,
) -> impl IntoResponse {
    let count = match state.db.user_count().await {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    if count > 0 {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "Initial admin account already exists" })),
        )
            .into_response();
    }

    let username = req.username.trim();
    if username.len() < 3 || req.password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Username must be >= 3 chars and password >= 8 chars" })),
        )
            .into_response();
    }

    let hash = match AuthService::hash_password(&req.password) {
        Ok(h) => h,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let user_uuid = Uuid::new_v4().to_string();
    let user = match state.db.create_user(&user_uuid, username, &hash).await {
        Ok(u) => u,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let token = Uuid::new_v4().to_string();
    if let Err(err) = state.db.create_session(&token, user.id, true, 168).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let mut resp = (
        StatusCode::CREATED,
        Json(json!({ "ok": true, "username": user.username })),
    )
        .into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, session_cookie_header(&token, 7 * 86400));
    resp
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<CredentialsRequest>,
) -> impl IntoResponse {
    let username = req.username.trim();
    let Some(user) = state.db.get_user_by_username(username).await.ok().flatten() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid username or password" })),
        )
            .into_response();
    };

    if !AuthService::verify_password(&req.password, &user.password_hash) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid username or password" })),
        )
            .into_response();
    }

    let passkeys = state
        .db
        .list_passkeys_for_user(user.id)
        .await
        .unwrap_or_default();

    let mut mfa_methods = Vec::new();
    if user.totp_enabled {
        mfa_methods.push("totp");
    }
    if !passkeys.is_empty() {
        mfa_methods.push("passkey");
    }

    let mfa_required = !mfa_methods.is_empty();
    let token = Uuid::new_v4().to_string();
    if let Err(err) = state
        .db
        .create_session(&token, user.id, !mfa_required, if mfa_required { 1 } else { 168 })
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "mfa_required": mfa_required,
            "mfa_methods": mfa_methods,
            "username": user.username,
        })),
    )
        .into_response();
    resp.headers_mut().insert(
        SET_COOKIE,
        session_cookie_header(&token, if mfa_required { 3600 } else { 7 * 86400 }),
    );
    resp
}

#[derive(Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

pub async fn verify_mfa_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TotpCodeRequest>,
) -> impl IntoResponse {
    let Some((session, user)) = resolve_session(&state.db, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "No active login session" })),
        )
            .into_response();
    };

    if !user.totp_enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "TOTP is not enabled on this account" })),
        )
            .into_response();
    }

    let Some(secret) = user.totp_secret.as_deref() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "TOTP secret missing" })),
        )
            .into_response();
    };

    let Ok(totp) = AuthService::build_totp(&user.username, secret) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Invalid TOTP configuration" })),
        )
            .into_response();
    };

    if !totp.check_current(req.code.trim()).unwrap_or(false) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid TOTP code" })),
        )
            .into_response();
    }

    if let Err(err) = state.db.mark_session_mfa_verified(&session.token).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, session_cookie_header(&session.token, 7 * 86400));
    resp
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(token) = extract_session_token(&headers) {
        let _ = state.db.delete_session(&token).await;
    }
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    resp.headers_mut().insert(SET_COOKIE, clear_cookie_header());
    resp
}

// ── TOTP Setup / Enable / Disable ─────────────────────────────────────────

pub async fn totp_setup(
    State(state): State<AppState>,
    auth: AuthUser,
) -> impl IntoResponse {
    let secret = Secret::generate_secret();
    let encoded = secret.to_encoded().to_string();

    let totp = match AuthService::build_totp(&auth.user.username, &encoded) {
        Ok(t) => t,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    if let Err(err) = state
        .db
        .set_totp_secret(auth.user.id, Some(&encoded), false)
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let qr_base64 = totp.get_qr_base64().unwrap_or_default();
    let otpauth_url = totp.get_url();

    Json(json!({
        "secret": encoded,
        "otpauth_url": otpauth_url,
        "qr_data_url": format!("data:image/png;base64,{qr_base64}"),
    }))
    .into_response()
}

pub async fn totp_enable(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<TotpCodeRequest>,
) -> impl IntoResponse {
    let Some(secret) = auth.user.totp_secret.as_deref() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Run TOTP setup first" })),
        )
            .into_response();
    };

    let Ok(totp) = AuthService::build_totp(&auth.user.username, secret) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Invalid TOTP secret" })),
        )
            .into_response();
    };

    if !totp.check_current(req.code.trim()).unwrap_or(false) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid 6-digit TOTP code" })),
        )
            .into_response();
    }

    if let Err(err) = state
        .db
        .set_totp_secret(auth.user.id, Some(secret), true)
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    Json(json!({ "ok": true, "totp_enabled": true })).into_response()
}

pub async fn totp_disable(
    State(state): State<AppState>,
    auth: AuthUser,
) -> impl IntoResponse {
    if let Err(err) = state.db.set_totp_secret(auth.user.id, None, false).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    Json(json!({ "ok": true, "totp_enabled": false })).into_response()
}

// ── Passkey (WebAuthn) Registration & Authentication ──────────────────────

pub async fn list_passkeys(
    State(state): State<AppState>,
    auth: AuthUser,
) -> impl IntoResponse {
    match state.db.list_passkeys_for_user(auth.user.id).await {
        Ok(list) => Json(json!(list)).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn delete_passkey(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match state.db.delete_passkey(id, auth.user.id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Passkey not found" })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct PasskeyRegStartRequest {
    #[serde(default = "default_passkey_name")]
    pub name: String,
}

fn default_passkey_name() -> String {
    "Passkey".to_string()
}

pub async fn passkey_register_start(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PasskeyRegStartRequest>,
) -> impl IntoResponse {
    let user_uuid = match Uuid::parse_str(&auth.user.uuid) {
        Ok(u) => u,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Invalid user UUID: {err}") })),
            )
                .into_response();
        }
    };

    let existing = state
        .db
        .list_passkeys_for_user(auth.user.id)
        .await
        .unwrap_or_default();
    let exclude_ids: Vec<CredentialID> = existing
        .iter()
        .filter_map(|rec| serde_json::from_str::<Passkey>(&rec.passkey_json).ok())
        .map(|pk| pk.cred_id().clone())
        .collect();

    let (ccr, reg_state) = {
        let wa = state.auth.webauthn.read().await;
        match wa.start_passkey_registration(
            user_uuid,
            &auth.user.username,
            &auth.user.username,
            if exclude_ids.is_empty() {
                None
            } else {
                Some(exclude_ids)
            },
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("Failed to start passkey registration: {err}") })),
                )
                    .into_response();
            }
        }
    };

    // Enforce discoverable passkey creation so password managers (Bitwarden, 1Password,
    // iCloud Keychain, Google Password Manager) intercept and offer to save the passkey.
    let mut options_json = serde_json::to_value(&ccr).unwrap_or_else(|_| json!({}));
    if let Some(pk) = options_json.get_mut("publicKey").and_then(|v| v.as_object_mut()) {
        pk.insert(
            "authenticatorSelection".to_string(),
            json!({
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "preferred",
            }),
        );
    }

    let challenge_id = Uuid::new_v4().to_string();
    let mut store = state.auth.pending_reg.lock().await;
    store.retain(|_, v| v.created_at.elapsed() < CHALLENGE_TTL);
    store.insert(
        challenge_id.clone(),
        PendingReg {
            user_id: auth.user.id,
            name: req.name.trim().to_string(),
            state: reg_state,
            created_at: Instant::now(),
        },
    );

    Json(json!({
        "challenge_id": challenge_id,
        "options": options_json,
    }))
    .into_response()
}

pub async fn passkey_register_finish(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    let Some(challenge_id) = raw.get("challenge_id").and_then(|v| v.as_str()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing challenge_id" })),
        )
            .into_response();
    };

    let Some(mut cred_val) = raw.get("credential").cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing credential payload" })),
        )
            .into_response();
    };

    // Normalize browser/password-manager quirks (e.g. Bitwarden) before deserializing
    if let Some(obj) = cred_val.as_object_mut() {
        if !obj.contains_key("rawId") {
            if let Some(id) = obj.get("id").cloned() {
                obj.insert("rawId".to_string(), id);
            }
        }
        // Avoid extension schema mismatches across password managers
        obj.remove("clientExtensionResults");
        obj.remove("extensions");
    }

    let credential: RegisterPublicKeyCredential = match serde_json::from_value(cred_val) {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, "Failed to deserialize RegisterPublicKeyCredential");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid passkey credential format: {err}") })),
            )
                .into_response();
        }
    };

    let pending = state.auth.pending_reg.lock().await.remove(challenge_id);
    let Some(pending) = pending else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Passkey registration challenge expired or not found" })),
        )
            .into_response();
    };

    if pending.user_id != auth.user.id || pending.created_at.elapsed() >= CHALLENGE_TTL {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Passkey registration challenge invalid" })),
        )
            .into_response();
    }

    let passkey = {
        let wa = state.auth.webauthn.read().await;
        match wa.finish_passkey_registration(&credential, &pending.state) {
            Ok(pk) => pk,
            Err(err) => {
                warn!(error = %err, "Passkey registration verification failed");
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("Passkey verification failed: {err}") })),
                )
                    .into_response();
            }
        }
    };

    let cred_id = format!("{:?}", passkey.cred_id());
    let passkey_json = match serde_json::to_string(&passkey) {
        Ok(j) => j,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    let name = if pending.name.is_empty() {
        "Passkey".to_string()
    } else {
        pending.name
    };

    match state
        .db
        .insert_passkey(auth.user.id, &cred_id, &name, &passkey_json)
        .await
    {
        Ok(rec) => (StatusCode::CREATED, Json(json!(rec))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct PasskeyLoginStartRequest {
    pub username: Option<String>,
}

pub async fn passkey_login_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PasskeyLoginStartRequest>,
) -> impl IntoResponse {
    // Allow either an existing MFA-pending session OR an explicit username for passwordless login
    let user = if let Some((_, u)) = resolve_session(&state.db, &headers).await {
        Some(u)
    } else if let Some(uname) = req.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        state.db.get_user_by_username(uname).await.ok().flatten()
    } else {
        None
    };

    let Some(user) = user else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Username is required to sign in with Passkey" })),
        )
            .into_response();
    };

    let records = state
        .db
        .list_passkeys_for_user(user.id)
        .await
        .unwrap_or_default();

    let mut passkey_rows = Vec::new();
    let mut passkeys = Vec::new();
    for rec in records {
        if let Ok(pk) = serde_json::from_str::<Passkey>(&rec.passkey_json) {
            passkey_rows.push((rec.id, pk.clone()));
            passkeys.push(pk);
        }
    }

    if passkeys.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "No passkeys registered for this account" })),
        )
            .into_response();
    }

    let (rcr, auth_state) = {
        let wa = state.auth.webauthn.read().await;
        match wa.start_passkey_authentication(&passkeys) {
            Ok(pair) => pair,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("Failed to start passkey auth: {err}") })),
                )
                    .into_response();
            }
        }
    };

    let challenge_id = Uuid::new_v4().to_string();
    let mut store = state.auth.pending_auth.lock().await;
    store.retain(|_, v| v.created_at.elapsed() < CHALLENGE_TTL);
    store.insert(
        challenge_id.clone(),
        PendingAuth {
            user_id: user.id,
            passkey_rows,
            state: auth_state,
            created_at: Instant::now(),
        },
    );

    Json(json!({
        "challenge_id": challenge_id,
        "options": rcr,
    }))
    .into_response()
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    let Some(challenge_id) = raw.get("challenge_id").and_then(|v| v.as_str()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing challenge_id" })),
        )
            .into_response();
    };

    let Some(mut cred_val) = raw.get("credential").cloned() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Missing credential payload" })),
        )
            .into_response();
    };

    if let Some(obj) = cred_val.as_object_mut() {
        if !obj.contains_key("rawId") {
            if let Some(id) = obj.get("id").cloned() {
                obj.insert("rawId".to_string(), id);
            }
        }
        obj.remove("clientExtensionResults");
        obj.remove("extensions");
    }

    let credential: PublicKeyCredential = match serde_json::from_value(cred_val) {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, "Failed to deserialize PublicKeyCredential");
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid passkey assertion format: {err}") })),
            )
                .into_response();
        }
    };

    let pending = state.auth.pending_auth.lock().await.remove(challenge_id);
    let Some(mut pending) = pending else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Passkey login challenge expired or not found" })),
        )
            .into_response();
    };

    if pending.created_at.elapsed() >= CHALLENGE_TTL {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Passkey login challenge expired" })),
        )
            .into_response();
    }

    let auth_result = {
        let wa = state.auth.webauthn.read().await;
        match wa.finish_passkey_authentication(&credential, &pending.state) {
            Ok(res) => res,
            Err(err) => {
                warn!(error = %err, "Passkey authentication verification failed");
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": format!("Passkey authentication failed: {err}") })),
                )
                    .into_response();
            }
        }
    };

    // Update counter & last_used_at on the matched passkey
    for (row_id, pk) in &mut pending.passkey_rows {
        if pk.cred_id() == auth_result.cred_id() {
            pk.update_credential(&auth_result);
            if let Ok(updated_json) = serde_json::to_string(pk) {
                let _ = state
                    .db
                    .update_passkey_after_auth(*row_id, &updated_json)
                    .await;
            }
            break;
        }
    }

    // Upgrade existing MFA-pending session or create a new verified session
    let token = if let Some((existing_session, _)) = resolve_session(&state.db, &headers).await {
        if existing_session.user_id == pending.user_id {
            let _ = state
                .db
                .mark_session_mfa_verified(&existing_session.token)
                .await;
            existing_session.token
        } else {
            let t = Uuid::new_v4().to_string();
            let _ = state.db.create_session(&t, pending.user_id, true, 168).await;
            t
        }
    } else {
        let t = Uuid::new_v4().to_string();
        if let Err(err) = state.db.create_session(&t, pending.user_id, true, 168).await {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
        t
    };

    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    resp.headers_mut()
        .insert(SET_COOKIE, session_cookie_header(&token, 7 * 86400));
    resp
}

// ── Admin WebAuthn Settings (Hot-Reloadable) ──────────────────────────────

pub async fn get_auth_settings(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> impl IntoResponse {
    let (rp_id, rp_origin) = state.auth.current_webauthn_settings().await;
    Json(json!({
        "webauthn_rp_id": rp_id,
        "webauthn_rp_origin": rp_origin,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct UpdateAuthSettingsRequest {
    pub webauthn_rp_id: String,
    pub webauthn_rp_origin: String,
}

pub async fn update_auth_settings(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<UpdateAuthSettingsRequest>,
) -> impl IntoResponse {
    if let Err(err) = state
        .auth
        .reconfigure_webauthn(&req.webauthn_rp_id, &req.webauthn_rp_origin)
        .await
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let (rp_id, rp_origin) = state.auth.current_webauthn_settings().await;
    if let Err(err) = state.db.set_setting("webauthn_rp_id", &rp_id).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }
    if let Err(err) = state.db.set_setting("webauthn_rp_origin", &rp_origin).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    Json(json!({
        "ok": true,
        "webauthn_rp_id": rp_id,
        "webauthn_rp_origin": rp_origin,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::AuthService;

    #[test]
    fn hashes_and_verifies_passwords() {
        let hash = AuthService::hash_password("supersecret123").unwrap();
        assert!(AuthService::verify_password("supersecret123", &hash));
        assert!(!AuthService::verify_password("wrongpass", &hash));
    }
}
