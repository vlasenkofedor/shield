//! Zero-dependency Authentication, RBAC, PBKDF2-HMAC-SHA256 (600,000 iterations),
//! Session & CSRF management, Rate-Limit Lockout, Zero-Trust Node Enrollment (`Ed25519` + `PQ-WOTS+`),
//! and SHA-256 Hash-Chained Admin Audit Ledger.

pub mod pq_wots;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use shield_bundle::{ed25519, hex_encode, sha256};

/// OWASP 2024+ recommended iteration count for `PBKDF2-HMAC-SHA256`.
pub const DEFAULT_PBKDF2_ITERS: u32 = 600_000;
/// Session idle timeout (15 minutes).
pub const SESSION_IDLE_SECS: u64 = 15 * 60;
/// Session absolute lifetime (8 hours).
pub const SESSION_MAX_TTL_SECS: u64 = 8 * 3600;
/// Max allowed clock skew on signed agent ingest requests (60 seconds).
pub const INGEST_MAX_SKEW_SECS: u64 = 60;
/// Replay nonce retention window (120 seconds).
pub const NONCE_WINDOW_SECS: u64 = 120;
/// Hard bounds to prevent memory/CPU exhaustion DoS.
pub const MAX_USERNAME_LEN: usize = 64;
pub const MAX_PASSWORD_LEN: usize = 128;
pub const MAX_USERS: usize = 1024;
pub const MAX_SESSIONS: usize = 1024;
pub const MAX_RATE_ENTRIES: usize = 4096;
pub const MAX_INVITES: usize = 256;
pub const MAX_NODES: usize = 4096;
pub const MAX_NONCES: usize = 16_384;

/// RBAC roles enforcing least privilege.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Auditor,
    Analyst,
    Admin,
}

impl Role {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Auditor => "auditor",
            Role::Analyst => "analyst",
            Role::Admin => "admin",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "viewer" => Some(Role::Viewer),
            "auditor" => Some(Role::Auditor),
            "analyst" => Some(Role::Analyst),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }

    #[must_use]
    pub fn can_export_reports(self) -> bool {
        matches!(self, Role::Auditor | Role::Analyst | Role::Admin)
    }

    #[must_use]
    pub fn can_edit_allowlist(self) -> bool {
        matches!(self, Role::Analyst | Role::Admin)
    }

    #[must_use]
    pub fn can_manage_nodes_and_users(self) -> bool {
        matches!(self, Role::Admin)
    }
}

/// Errors returned by [`AuthEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    InvalidCredentials,
    LockedOut,
    PasswordChangeRequired,
    WeakPassword,
    Unauthorized,
    Forbidden,
    InvalidCsrf,
    InvalidInviteToken,
    NodeRevoked,
    NodeUnknown,
    TimestampSkew,
    ReplayDetected,
    InvalidSignature,
    CannotRemoveLastAdmin,
    UserExists,
    InputTooLong,
    QuotaExceeded,
    RngUnavailable,
    PersistenceError,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AuthError {}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub username: String,
    pub role: Role,
    pub salt: [u8; 16],
    pub pw_hash: [u8; 32],
    pub pbkdf2_iters: u32,
    pub must_change_password: bool,
    pub disabled: bool,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub token: String,
    pub csrf_token: String,
    pub username: String,
    pub role: Role,
    pub must_change_password: bool,
    pub created_at: u64,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStatus {
    Active,
    Revoked,
}

/// Enrollment payload submitted by a remote agent with its one-time invite token and hybrid public keys.
#[derive(Debug, Clone, Copy)]
pub struct EnrollRequest<'a> {
    pub invite_token: &'a str,
    pub host_id: &'a str,
    pub hostname: &'a str,
    pub ed25519_pub: [u8; 32],
    pub pq_pub_root: [u8; 32],
    pub pq_pub_seed: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct EnrolledNode {
    pub host_id: String,
    pub hostname: String,
    pub env_tag: String,
    pub ed25519_pub: [u8; 32],
    pub pq_pub_root: [u8; 32],
    pub pq_pub_seed: [u8; 32],
    pub status: NodeStatus,
    pub enrolled_at: u64,
}

#[derive(Debug, Clone)]
struct InviteRecord {
    env_tag: String,
    expires_at: u64,
}

#[derive(Debug, Default)]
struct RateState {
    failures: Vec<u64>,
    locked_until: u64,
}

/// Complete offline Authentication, RBAC, Zero-Trust Node Registry, and SHA-256 Admin Audit Engine.
pub struct AuthEngine {
    pbkdf2_iters: u32,
    state_dir: Option<PathBuf>,
    users: HashMap<String, UserRecord>,
    sessions: HashMap<String, Session>,
    rate_limits: HashMap<String, RateState>,
    invites: HashMap<String, InviteRecord>,
    nodes: HashMap<String, EnrolledNode>,
    seen_nonces: HashMap<String, u64>,
    audit_prev_hash: [u8; 32],
    audit_entries: Vec<String>,
}

impl AuthEngine {
    /// Loads persisted auth/node/audit state from `state_dir/auth_state.v1` if it exists;
    /// otherwise performs a transactional one-time CSPRNG bootstrap for `admin`, writes the secret to
    /// `state_dir/bootstrap.secret` (`0600`), and returns `(engine, Some(one_time_password))`.
    /// Subsequent restarts return `(engine, None)` and preserve all users, nodes, revocations, and audit logs.
    ///
    /// # Errors
    /// Returns [`AuthError::PersistenceError`] or [`AuthError::RngUnavailable`] on I/O or CSPRNG failure.
    pub fn load_or_bootstrap(
        state_dir: &Path,
        pbkdf2_iters: u32,
        now_sec: u64,
    ) -> Result<(Self, Option<String>), AuthError> {
        Self::load_or_bootstrap_with_rng(state_dir, pbkdf2_iters, now_sec, try_random_bytes_32)
    }

    /// Transactional bootstrap with injectable 32-byte CSPRNG source (enables deterministic failure testing).
    ///
    /// # Errors
    /// Returns [`AuthError::RngUnavailable`] or [`AuthError::PersistenceError`] without leaving partial state.
    pub fn load_or_bootstrap_with_rng<F>(
        state_dir: &Path,
        pbkdf2_iters: u32,
        now_sec: u64,
        mut rng_32: F,
    ) -> Result<(Self, Option<String>), AuthError>
    where
        F: FnMut() -> Result<[u8; 32], AuthError>,
    {
        create_private_dir(state_dir)?;
        let state_file = state_dir.join("auth_state.v1");
        if state_file.exists() {
            let engine = Self::load_state_file(&state_file, state_dir.to_path_buf(), pbkdf2_iters)?;
            return Ok((engine, None));
        }
        // Generate all entropy BEFORE writing any file (fail-closed on RNG failure)
        let pw_raw = rng_32()?;
        let salt_raw = rng_32()?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_raw[..16]);
        let bootstrap_pw = format_password_20(&pw_raw);
        let mut engine = Self::bootstrap_with_salt(pbkdf2_iters, &bootstrap_pw, salt, now_sec);
        engine.state_dir = Some(state_dir.to_path_buf());

        // Transactional order: write bootstrap.secret first; if auth_state.v1 fails, remove bootstrap.secret
        let secret_file = state_dir.join("bootstrap.secret");
        write_private_file(
            &secret_file,
            format!("username=admin\nbootstrap_password={bootstrap_pw}\n").as_bytes(),
        )?;
        if let Err(e) = engine.save_state() {
            let _ = std::fs::remove_file(&secret_file);
            return Err(e);
        }
        Ok((engine, Some(bootstrap_pw)))
    }

    /// Initializes an in-memory [`AuthEngine`] with a random 20-character bootstrap password for `admin`
    /// (`must_change_password = true`), returning `(engine, one_time_bootstrap_password)`.
    #[must_use]
    pub fn bootstrap_new(pbkdf2_iters: u32, now_sec: u64) -> (Self, String) {
        let bootstrap_pw = random_password_20().expect("CSPRNG /dev/urandom unavailable");
        let engine = Self::bootstrap_with_password(pbkdf2_iters, &bootstrap_pw, now_sec);
        (engine, bootstrap_pw)
    }

    /// Initializes an in-memory [`AuthEngine`] with a specified initial bootstrap password for `admin`
    /// (`must_change_password = true`). Intended for tests; production code must use [`Self::load_or_bootstrap`].
    #[must_use]
    pub fn bootstrap_with_password(pbkdf2_iters: u32, bootstrap_pw: &str, now_sec: u64) -> Self {
        Self::bootstrap_with_password_checked(pbkdf2_iters, bootstrap_pw, now_sec)
            .expect("CSPRNG /dev/urandom unavailable")
    }

    fn bootstrap_with_password_checked(
        pbkdf2_iters: u32,
        bootstrap_pw: &str,
        now_sec: u64,
    ) -> Result<Self, AuthError> {
        let salt = try_random_bytes_16()?;
        Ok(Self::bootstrap_with_salt(
            pbkdf2_iters,
            bootstrap_pw,
            salt,
            now_sec,
        ))
    }

    fn bootstrap_with_salt(
        pbkdf2_iters: u32,
        bootstrap_pw: &str,
        salt: [u8; 16],
        now_sec: u64,
    ) -> Self {
        let mut engine = Self {
            pbkdf2_iters,
            state_dir: None,
            users: HashMap::new(),
            sessions: HashMap::new(),
            rate_limits: HashMap::new(),
            invites: HashMap::new(),
            nodes: HashMap::new(),
            seen_nonces: HashMap::new(),
            audit_prev_hash: [0u8; 32],
            audit_entries: Vec::new(),
        };
        let pw_hash = pbkdf2_hmac_sha256(bootstrap_pw.as_bytes(), &salt, pbkdf2_iters);
        engine.users.insert(
            "admin".to_string(),
            UserRecord {
                username: "admin".to_string(),
                role: Role::Admin,
                salt,
                pw_hash,
                pbkdf2_iters,
                must_change_password: true,
                disabled: false,
            },
        );
        engine.record_audit("SYSTEM", "BOOTSTRAP_ADMIN", "admin", now_sec);
        engine
    }

    fn save_state(&self) -> Result<(), AuthError> {
        let Some(ref dir) = self.state_dir else {
            return Ok(());
        };
        let mut out = String::new();
        out.push_str("SHIELD_AUTH_STATE_V1\n");
        let mut users: Vec<&UserRecord> = self.users.values().collect();
        users.sort_by(|a, b| a.username.cmp(&b.username));
        for u in users {
            out.push_str(&format!(
                "USER|{}|{}|{}|{}|{}|{}|{}\n",
                hex_encode(u.username.as_bytes()),
                u.role.as_str(),
                hex_encode(&u.salt),
                hex_encode(&u.pw_hash),
                u.pbkdf2_iters,
                u8::from(u.must_change_password),
                u8::from(u.disabled)
            ));
        }
        let mut nodes: Vec<&EnrolledNode> = self.nodes.values().collect();
        nodes.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        for n in nodes {
            let st = match n.status {
                NodeStatus::Active => "Active",
                NodeStatus::Revoked => "Revoked",
            };
            out.push_str(&format!(
                "NODE|{}|{}|{}|{}|{}|{}|{}|{}\n",
                hex_encode(n.host_id.as_bytes()),
                hex_encode(n.hostname.as_bytes()),
                hex_encode(n.env_tag.as_bytes()),
                hex_encode(&n.ed25519_pub),
                hex_encode(&n.pq_pub_root),
                hex_encode(&n.pq_pub_seed),
                st,
                n.enrolled_at
            ));
        }
        out.push_str(&format!(
            "AUDIT_TIP|{}\n",
            hex_encode(&self.audit_prev_hash)
        ));
        for entry in &self.audit_entries {
            out.push_str(&format!("AUDIT|{}\n", hex_encode(entry.as_bytes())));
        }
        let tmp = dir.join("auth_state.v1.tmp");
        let dst = dir.join("auth_state.v1");
        write_private_file(&tmp, out.as_bytes())?;
        std::fs::rename(&tmp, &dst).map_err(|_| AuthError::PersistenceError)?;
        Ok(())
    }

    fn load_state_file(
        path: &Path,
        state_dir: PathBuf,
        pbkdf2_iters: u32,
    ) -> Result<Self, AuthError> {
        let text = std::fs::read_to_string(path).map_err(|_| AuthError::PersistenceError)?;
        let mut engine = Self {
            pbkdf2_iters,
            state_dir: Some(state_dir),
            users: HashMap::new(),
            sessions: HashMap::new(),
            rate_limits: HashMap::new(),
            invites: HashMap::new(),
            nodes: HashMap::new(),
            seen_nonces: HashMap::new(),
            audit_prev_hash: [0u8; 32],
            audit_entries: Vec::new(),
        };
        for line in text.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            match parts.first().copied() {
                Some("USER") if parts.len() == 8 => {
                    let username = hex_decode_string(parts[1])?;
                    let role = Role::parse(parts[2]).ok_or(AuthError::PersistenceError)?;
                    let salt = hex_decode_16(parts[3])?;
                    let pw_hash = hex_decode_32(parts[4])?;
                    let iters = parts[5]
                        .parse::<u32>()
                        .map_err(|_| AuthError::PersistenceError)?;
                    let must_change = parts[6] == "1";
                    let disabled = parts[7] == "1";
                    engine.users.insert(
                        username.clone(),
                        UserRecord {
                            username,
                            role,
                            salt,
                            pw_hash,
                            pbkdf2_iters: iters,
                            must_change_password: must_change,
                            disabled,
                        },
                    );
                }
                Some("NODE") if parts.len() == 9 => {
                    let host_id = hex_decode_string(parts[1])?;
                    let hostname = hex_decode_string(parts[2])?;
                    let env_tag = hex_decode_string(parts[3])?;
                    let ed25519_pub = hex_decode_32(parts[4])?;
                    let pq_pub_root = hex_decode_32(parts[5])?;
                    let pq_pub_seed = hex_decode_32(parts[6])?;
                    let status = if parts[7] == "Active" {
                        NodeStatus::Active
                    } else {
                        NodeStatus::Revoked
                    };
                    let enrolled_at = parts[8]
                        .parse::<u64>()
                        .map_err(|_| AuthError::PersistenceError)?;
                    engine.nodes.insert(
                        host_id.clone(),
                        EnrolledNode {
                            host_id,
                            hostname,
                            env_tag,
                            ed25519_pub,
                            pq_pub_root,
                            pq_pub_seed,
                            status,
                            enrolled_at,
                        },
                    );
                }
                Some("AUDIT_TIP") if parts.len() == 2 => {
                    engine.audit_prev_hash = hex_decode_32(parts[1])?;
                }
                Some("AUDIT") if parts.len() == 2 => {
                    engine.audit_entries.push(hex_decode_string(parts[1])?);
                }
                _ => {}
            }
        }
        if engine.users.is_empty() {
            return Err(AuthError::PersistenceError);
        }
        Ok(engine)
    }

    /// Authenticates a user with brute-force lockout protection (5 failures / 5m -> 15m lockout).
    ///
    /// # Errors
    /// Returns [`AuthError::InputTooLong`], [`AuthError::LockedOut`], or [`AuthError::InvalidCredentials`].
    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        client_ip: &str,
        now_sec: u64,
    ) -> Result<Session, AuthError> {
        if username.is_empty()
            || username.len() > MAX_USERNAME_LEN
            || password.len() > MAX_PASSWORD_LEN
            || client_ip.len() > 64
        {
            return Err(AuthError::InputTooLong);
        }
        if self.rate_limits.len() >= MAX_RATE_ENTRIES {
            self.rate_limits.retain(|_, st| {
                now_sec < st.locked_until
                    || st
                        .failures
                        .iter()
                        .any(|&ts| now_sec.saturating_sub(ts) <= 300)
            });
            if self.rate_limits.len() >= MAX_RATE_ENTRIES {
                self.rate_limits.clear();
            }
        }
        let rl_key = format!("{client_ip}:{username}");
        let state = self.rate_limits.entry(rl_key.clone()).or_default();
        if now_sec < state.locked_until {
            self.record_audit(username, "LOGIN_LOCKED", client_ip, now_sec);
            return Err(AuthError::LockedOut);
        }

        let valid = self.users.get(username).is_some_and(|u| {
            if u.disabled {
                return false;
            }
            let cand = pbkdf2_hmac_sha256(password.as_bytes(), &u.salt, u.pbkdf2_iters);
            constant_time_eq_32(&cand, &u.pw_hash)
        });

        if !valid {
            let st = self.rate_limits.entry(rl_key).or_default();
            st.failures.retain(|&ts| now_sec.saturating_sub(ts) <= 300);
            st.failures.push(now_sec);
            if st.failures.len() >= 5 {
                st.locked_until = now_sec + 900;
            }
            self.record_audit(username, "LOGIN_FAIL", client_ip, now_sec);
            return Err(AuthError::InvalidCredentials);
        }

        self.rate_limits.remove(&rl_key);
        self.sessions.retain(|_, s| {
            now_sec.saturating_sub(s.last_seen) <= SESSION_IDLE_SECS
                && now_sec.saturating_sub(s.created_at) <= SESSION_MAX_TTL_SECS
        });
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(AuthError::QuotaExceeded);
        }
        let user = &self.users[username];
        let token = hex_encode(&try_random_bytes_32()?);
        let csrf_token = hex_encode(&try_random_bytes_16()?);
        let sess = Session {
            token: token.clone(),
            csrf_token,
            username: user.username.clone(),
            role: user.role,
            must_change_password: user.must_change_password,
            created_at: now_sec,
            last_seen: now_sec,
        };
        let prev_audit_hash = self.audit_prev_hash;
        let prev_audit_len = self.audit_entries.len();
        self.sessions.insert(token.clone(), sess.clone());
        self.record_audit(username, "LOGIN_OK", client_ip, now_sec);
        if let Err(e) = self.save_state() {
            self.sessions.remove(&token);
            self.audit_entries.truncate(prev_audit_len);
            self.audit_prev_hash = prev_audit_hash;
            return Err(e);
        }
        Ok(sess)
    }

    /// Validates a session token, checking idle & absolute TTL.
    /// When `allow_pw_change_pending` is `false`, rejects sessions with `must_change_password == true`.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] or [`AuthError::PasswordChangeRequired`].
    pub fn validate_session(
        &mut self,
        token: &str,
        now_sec: u64,
        allow_pw_change_pending: bool,
    ) -> Result<Session, AuthError> {
        let Some(sess) = self.sessions.get_mut(token) else {
            return Err(AuthError::Unauthorized);
        };
        if now_sec.saturating_sub(sess.last_seen) > SESSION_IDLE_SECS
            || now_sec.saturating_sub(sess.created_at) > SESSION_MAX_TTL_SECS
        {
            self.sessions.remove(token);
            return Err(AuthError::Unauthorized);
        }
        sess.last_seen = now_sec;
        if sess.must_change_password && !allow_pw_change_pending {
            return Err(AuthError::PasswordChangeRequired);
        }
        Ok(sess.clone())
    }

    /// Server-side session revocation on logout with transactional durable audit persistence.
    ///
    /// # Errors
    /// Returns [`AuthError::PersistenceError`] if persisting the logout audit record fails (rolls back audit & session atomically).
    pub fn logout(&mut self, token: &str, now_sec: u64) -> Result<bool, AuthError> {
        if let Some(sess) = self.sessions.remove(token) {
            let prev_audit_hash = self.audit_prev_hash;
            let prev_audit_len = self.audit_entries.len();
            self.record_audit(&sess.username, "LOGOUT", &sess.username, now_sec);
            if let Err(e) = self.save_state() {
                self.audit_entries.truncate(prev_audit_len);
                self.audit_prev_hash = prev_audit_hash;
                self.sessions.insert(token.to_string(), sess);
                return Err(e);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Changes the authenticated user's password, enforces complexity (`8..=128` chars, different from old),
    /// clears `must_change_password`, revokes all other sessions, and persists state.
    ///
    /// # Errors
    /// Returns [`AuthError`] on bad CSRF, weak/oversized password, or wrong current password.
    pub fn change_password(
        &mut self,
        token: &str,
        csrf: &str,
        old_pw: &str,
        new_pw: &str,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        if old_pw.len() > MAX_PASSWORD_LEN || new_pw.len() > MAX_PASSWORD_LEN {
            return Err(AuthError::InputTooLong);
        }
        let sess = self.validate_session(token, now_sec, true)?;
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        if new_pw.len() < 8 || new_pw == old_pw {
            return Err(AuthError::WeakPassword);
        }
        let new_salt = try_random_bytes_16()?;
        let user = self
            .users
            .get_mut(&sess.username)
            .ok_or(AuthError::Unauthorized)?;
        let cur = pbkdf2_hmac_sha256(old_pw.as_bytes(), &user.salt, user.pbkdf2_iters);
        if !constant_time_eq_32(&cur, &user.pw_hash) {
            return Err(AuthError::InvalidCredentials);
        }
        user.salt = new_salt;
        user.pw_hash = pbkdf2_hmac_sha256(new_pw.as_bytes(), &new_salt, self.pbkdf2_iters);
        user.pbkdf2_iters = self.pbkdf2_iters;
        user.must_change_password = false;

        // Revoke all other sessions for this user and clear must_change_password on current session
        let uname = sess.username.clone();
        self.sessions
            .retain(|t, s| s.username != uname || t == token);
        if let Some(cur_s) = self.sessions.get_mut(token) {
            cur_s.must_change_password = false;
        }
        self.record_audit(&uname, "PASSWORD_CHANGED", &uname, now_sec);
        self.save_state()?;
        if uname == "admin" {
            if let Some(ref dir) = self.state_dir {
                let _ = std::fs::remove_file(dir.join("bootstrap.secret"));
            }
        }
        Ok(())
    }

    /// Creates a new user (Admin only). New users must change password on first login.
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`], [`AuthError::UserExists`], [`AuthError::InputTooLong`], or [`AuthError::WeakPassword`].
    pub fn create_user(
        &mut self,
        admin_token: &str,
        csrf: &str,
        username: &str,
        temp_password: &str,
        role: Role,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        if username.is_empty()
            || username.len() > MAX_USERNAME_LEN
            || temp_password.len() > MAX_PASSWORD_LEN
        {
            return Err(AuthError::InputTooLong);
        }
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        if self.users.len() >= MAX_USERS {
            return Err(AuthError::QuotaExceeded);
        }
        if self.users.contains_key(username) {
            return Err(AuthError::UserExists);
        }
        if temp_password.len() < 8 {
            return Err(AuthError::WeakPassword);
        }
        let salt = try_random_bytes_16()?;
        let pw_hash = pbkdf2_hmac_sha256(temp_password.as_bytes(), &salt, self.pbkdf2_iters);
        self.users.insert(
            username.to_string(),
            UserRecord {
                username: username.to_string(),
                role,
                salt,
                pw_hash,
                pbkdf2_iters: self.pbkdf2_iters,
                must_change_password: true,
                disabled: false,
            },
        );
        self.record_audit(&sess.username, "USER_CREATED", username, now_sec);
        self.save_state()?;
        Ok(())
    }

    /// Deletes a user (Admin only), preventing removal of the last active Admin.
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] or [`AuthError::CannotRemoveLastAdmin`].
    pub fn delete_user(
        &mut self,
        admin_token: &str,
        csrf: &str,
        target_user: &str,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        if let Some(u) = self.users.get(target_user) {
            if u.role == Role::Admin {
                let active_admins = self
                    .users
                    .values()
                    .filter(|x| x.role == Role::Admin && !x.disabled)
                    .count();
                if active_admins <= 1 {
                    return Err(AuthError::CannotRemoveLastAdmin);
                }
            }
        }
        self.users.remove(target_user);
        self.sessions.retain(|_, s| s.username != target_user);
        self.record_audit(&sess.username, "USER_DELETED", target_user, now_sec);
        self.save_state()?;
        Ok(())
    }

    /// Creates a one-time node enrollment invite token (Admin only).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`], [`AuthError::InvalidCsrf`], or [`AuthError::QuotaExceeded`].
    pub fn create_node_invite(
        &mut self,
        admin_token: &str,
        csrf: &str,
        env_tag: &str,
        ttl_secs: u64,
        now_sec: u64,
    ) -> Result<String, AuthError> {
        if env_tag.len() > 64 {
            return Err(AuthError::InputTooLong);
        }
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        self.invites.retain(|_, r| now_sec <= r.expires_at);
        if self.invites.len() >= MAX_INVITES {
            return Err(AuthError::QuotaExceeded);
        }
        let invite = hex_encode(&try_random_bytes_32()?);
        self.invites.insert(
            invite.clone(),
            InviteRecord {
                env_tag: env_tag.to_string(),
                expires_at: now_sec.saturating_add(ttl_secs),
            },
        );
        self.record_audit(&sess.username, "NODE_INVITE_CREATED", env_tag, now_sec);
        Ok(invite)
    }

    /// Enrolls a monitored machine using a one-time invite token, burning the token immediately
    /// and pinning its `Ed25519` public key (and experimental `PQ-WOTS+` root).
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidInviteToken`] if missing, already used, or expired.
    pub fn enroll_node(
        &mut self,
        req: EnrollRequest<'_>,
        now_sec: u64,
    ) -> Result<EnrolledNode, AuthError> {
        if req.host_id.is_empty() || req.host_id.len() > 64 || req.hostname.len() > 128 {
            return Err(AuthError::InputTooLong);
        }
        let rec = self
            .invites
            .remove(req.invite_token)
            .ok_or(AuthError::InvalidInviteToken)?;
        if now_sec > rec.expires_at {
            return Err(AuthError::InvalidInviteToken);
        }
        if !self.nodes.contains_key(req.host_id) && self.nodes.len() >= MAX_NODES {
            return Err(AuthError::QuotaExceeded);
        }
        let node = EnrolledNode {
            host_id: req.host_id.to_string(),
            hostname: req.hostname.to_string(),
            env_tag: rec.env_tag,
            ed25519_pub: req.ed25519_pub,
            pq_pub_root: req.pq_pub_root,
            pq_pub_seed: req.pq_pub_seed,
            status: NodeStatus::Active,
            enrolled_at: now_sec,
        };
        self.nodes.insert(req.host_id.to_string(), node.clone());
        self.record_audit("ENROLL", "NODE_ENROLLED", req.host_id, now_sec);
        self.save_state()?;
        Ok(node)
    }

    /// Immediately revokes an enrolled node (Admin only).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`], [`AuthError::InvalidCsrf`], or [`AuthError::NodeUnknown`].
    pub fn revoke_node(
        &mut self,
        admin_token: &str,
        csrf: &str,
        host_id: &str,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        let node = self.nodes.get_mut(host_id).ok_or(AuthError::NodeUnknown)?;
        node.status = NodeStatus::Revoked;
        self.record_audit(&sess.username, "NODE_REVOKED", host_id, now_sec);
        self.save_state()?;
        Ok(())
    }

    /// Re-activates a previously revoked node (Admin only).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`], [`AuthError::InvalidCsrf`], or [`AuthError::NodeUnknown`].
    pub fn reactivate_node(
        &mut self,
        admin_token: &str,
        csrf: &str,
        host_id: &str,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        let node = self.nodes.get_mut(host_id).ok_or(AuthError::NodeUnknown)?;
        node.status = NodeStatus::Active;
        self.record_audit(&sess.username, "NODE_REACTIVATED", host_id, now_sec);
        self.save_state()?;
        Ok(())
    }

    /// Verifies a signed `POST /api/ingest` request from an enrolled node:
    /// checks `Active` status, `|now - ts| <= 60s`, anti-replay `nonce`, and `Ed25519` signature.
    ///
    /// # Errors
    /// Returns [`AuthError`] on unknown/revoked node, timestamp skew, replay, or invalid signature.
    pub fn verify_node_ingest(
        &mut self,
        host_id: &str,
        timestamp_sec: u64,
        nonce_hex: &str,
        signature: &[u8; 64],
        body: &[u8],
        now_sec: u64,
    ) -> Result<(), AuthError> {
        let node = self.nodes.get(host_id).ok_or(AuthError::NodeUnknown)?;
        if node.status != NodeStatus::Active {
            return Err(AuthError::NodeRevoked);
        }
        if now_sec.abs_diff(timestamp_sec) > INGEST_MAX_SKEW_SECS {
            return Err(AuthError::TimestampSkew);
        }
        // Prune expired nonces and reject replays
        self.seen_nonces
            .retain(|_, &mut ts| now_sec.saturating_sub(ts) <= NONCE_WINDOW_SECS);
        if self.seen_nonces.len() >= MAX_NONCES {
            return Err(AuthError::QuotaExceeded);
        }
        let nonce_key = format!("{host_id}:{nonce_hex}");
        if self.seen_nonces.contains_key(&nonce_key) {
            return Err(AuthError::ReplayDetected);
        }
        let msg = build_ingest_signing_message(timestamp_sec, nonce_hex, body);
        if !ed25519::verify(&node.ed25519_pub, &msg, signature) {
            return Err(AuthError::InvalidSignature);
        }
        self.seen_nonces.insert(nonce_key, now_sec);
        Ok(())
    }

    /// Returns all currently registered users (metadata only, no password hashes).
    #[must_use]
    pub fn list_users(&self) -> Vec<(String, Role, bool)> {
        let mut out: Vec<_> = self
            .users
            .values()
            .map(|u| (u.username.clone(), u.role, u.must_change_password))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Returns all enrolled nodes.
    #[must_use]
    pub fn list_nodes(&self) -> Vec<EnrolledNode> {
        let mut out: Vec<_> = self.nodes.values().cloned().collect();
        out.sort_by(|a, b| a.host_id.cmp(&b.host_id));
        out
    }

    /// Returns the SHA-256 hash-chained admin audit entries.
    #[must_use]
    pub fn audit_entries(&self) -> &[String] {
        &self.audit_entries
    }

    fn record_audit(&mut self, actor: &str, action: &str, target: &str, now_sec: u64) {
        let body = format!(
            "{{\"ts\":{},\"actor\":\"{}\",\"action\":\"{}\",\"target\":\"{}\"}}",
            now_sec,
            escape_json_str(actor),
            escape_json_str(action),
            escape_json_str(target)
        );
        let mut chain_in = Vec::with_capacity(32 + body.len());
        chain_in.extend_from_slice(&self.audit_prev_hash);
        chain_in.extend_from_slice(body.as_bytes());
        self.audit_prev_hash = sha256(&chain_in);
        let line = format!(
            "{{\"chain_hash\":\"{}\",\"event\":{}}}",
            hex_encode(&self.audit_prev_hash),
            body
        );
        if self.audit_entries.len() >= 1000 {
            self.audit_entries.remove(0);
        }
        self.audit_entries.push(line);
    }
}

/// Builds the canonical message signed by a node for `POST /api/ingest`: `ts || ":" || nonce || ":" || SHA-256(body)`.
#[must_use]
pub fn build_ingest_signing_message(timestamp_sec: u64, nonce_hex: &str, body: &[u8]) -> Vec<u8> {
    let digest = sha256(body);
    let mut msg = Vec::with_capacity(64 + nonce_hex.len());
    msg.extend_from_slice(timestamp_sec.to_string().as_bytes());
    msg.push(b':');
    msg.extend_from_slice(nonce_hex.as_bytes());
    msg.push(b':');
    msg.extend_from_slice(&digest);
    msg
}

/// Pure-Rust FIPS 198-1 `HMAC-SHA256`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_block[..32].copy_from_slice(&hk);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Pure-Rust RFC 8018 `PBKDF2-HMAC-SHA256` deriving a 32-byte key.
#[must_use]
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    // Pre-hash keys > 64 bytes once instead of re-hashing on every iteration
    let hashed_key;
    let key: &[u8] = if password.len() > 64 {
        hashed_key = sha256(password);
        &hashed_key
    } else {
        password
    };
    let mut salt_blk = Vec::with_capacity(salt.len() + 4);
    salt_blk.extend_from_slice(salt);
    salt_blk.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(key, &salt_blk);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(key, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// Escapes a string safely for JSON and HTML/JS contexts (escapes control chars, `"`, `\`, `<`, `>`, `&`).
#[must_use]
pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Reads 16 cryptographically secure random bytes from `/dev/urandom`; fails closed on error.
///
/// # Errors
/// Returns [`AuthError::RngUnavailable`] if `/dev/urandom` cannot be opened or read completely.
pub fn try_random_bytes_16() -> Result<[u8; 16], AuthError> {
    let mut buf = [0u8; 16];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| AuthError::RngUnavailable)?;
    f.read_exact(&mut buf)
        .map_err(|_| AuthError::RngUnavailable)?;
    Ok(buf)
}

/// Reads 32 cryptographically secure random bytes from `/dev/urandom`; fails closed on error.
///
/// # Errors
/// Returns [`AuthError::RngUnavailable`] if `/dev/urandom` cannot be opened or read completely.
pub fn try_random_bytes_32() -> Result<[u8; 32], AuthError> {
    let mut buf = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| AuthError::RngUnavailable)?;
    f.read_exact(&mut buf)
        .map_err(|_| AuthError::RngUnavailable)?;
    Ok(buf)
}

fn format_password_20(raw: &[u8; 32]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*";
    let mut s = String::with_capacity(20);
    for &b in raw.iter().take(20) {
        s.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    s
}

fn random_password_20() -> Result<String, AuthError> {
    let raw = try_random_bytes_32()?;
    Ok(format_password_20(&raw))
}

fn create_private_dir(dir: &Path) -> Result<(), AuthError> {
    if let Ok(md) = std::fs::symlink_metadata(dir) {
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(AuthError::PersistenceError);
        }
    }
    std::fs::create_dir_all(dir).map_err(|_| AuthError::PersistenceError)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| AuthError::PersistenceError)?;
        let mode = std::fs::symlink_metadata(dir)
            .map_err(|_| AuthError::PersistenceError)?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o700 {
            return Err(AuthError::PersistenceError);
        }
    }
    Ok(())
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100_000 // 0x8000 in Linux arm/arm64 UAPI (0x10000 is O_DIRECT)
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400_000 // 0x20000 in Linux asm-generic/x86_64 UAPI
    }
}

fn write_private_file(path: &Path, data: &[u8]) -> Result<(), AuthError> {
    use std::io::Write;
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_symlink() || !md.is_file() {
            return Err(AuthError::PersistenceError);
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(unix_o_nofollow());
    }
    let mut f = opts.open(path).map_err(|_| AuthError::PersistenceError)?;
    f.write_all(data).map_err(|_| AuthError::PersistenceError)?;
    f.sync_all().map_err(|_| AuthError::PersistenceError)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| AuthError::PersistenceError)?;
        let mode = std::fs::symlink_metadata(path)
            .map_err(|_| AuthError::PersistenceError)?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o600 {
            return Err(AuthError::PersistenceError);
        }
    }
    Ok(())
}

fn hex_decode_vec(hex: &str) -> Result<Vec<u8>, AuthError> {
    if hex.len() % 2 != 0 {
        return Err(AuthError::PersistenceError);
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let s = std::str::from_utf8(&b[i..i + 2]).map_err(|_| AuthError::PersistenceError)?;
        out.push(u8::from_str_radix(s, 16).map_err(|_| AuthError::PersistenceError)?);
    }
    Ok(out)
}

fn hex_decode_string(hex: &str) -> Result<String, AuthError> {
    let bytes = hex_decode_vec(hex)?;
    String::from_utf8(bytes).map_err(|_| AuthError::PersistenceError)
}

fn hex_decode_16(hex: &str) -> Result<[u8; 16], AuthError> {
    let v = hex_decode_vec(hex)?;
    if v.len() != 16 {
        return Err(AuthError::PersistenceError);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&v);
    Ok(out)
}

fn hex_decode_32(hex: &str) -> Result<[u8; 32], AuthError> {
    let v = hex_decode_vec(hex)?;
    if v.len() != 32 {
        return Err(AuthError::PersistenceError);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Unused helper reserved for future allowed-origin set checks.
#[allow(dead_code)]
fn _origin_set(origins: &[&str]) -> HashSet<String> {
    origins.iter().map(|s| (*s).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_wots::{WotsKeypair, hybrid_sign, hybrid_verify};

    #[test]
    fn test_pbkdf2_hmac_sha256_kat_and_pq_wots_hybrid() {
        // Known PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1
        let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex_encode(&dk1),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c=2
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex_encode(&dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        // Hybrid Ed25519 + PQ-WOTS+ (256-bit post-quantum hash-based)
        let ed_seed = [0x33u8; 32];
        let ed_pk = ed25519::public_key_from_seed(&ed_seed);
        let wots = WotsKeypair::from_seed([0x44u8; 32], [0x55u8; 32]);
        let msg = b"SHIELD-Prime-NIST-PQC-Hybrid-Envelope";
        let sig = hybrid_sign(&ed_seed, &wots, msg);
        assert!(hybrid_verify(
            &ed_pk,
            &wots.pub_root,
            &wots.pub_seed,
            msg,
            &sig
        ));

        // Tamper 1 bit in PQ-WOTS+ chain -> must fail
        let mut bad_pq = sig.clone();
        bad_pq.wots_sig.chains[0][0] ^= 0x01;
        assert!(!hybrid_verify(
            &ed_pk,
            &wots.pub_root,
            &wots.pub_seed,
            msg,
            &bad_pq
        ));

        // Tamper 1 bit in Ed25519 sig -> must fail
        let mut bad_ed = sig;
        bad_ed.ed25519_sig[0] ^= 0x01;
        assert!(!hybrid_verify(
            &ed_pk,
            &wots.pub_root,
            &wots.pub_seed,
            msg,
            &bad_ed
        ));
    }

    #[test]
    fn test_auth_forced_pw_change_lockout_rbac_and_zero_trust_nodes() {
        let (mut auth, boot_pw) = AuthEngine::bootstrap_new(1000, 1000);
        assert_eq!(boot_pw.len(), 20);

        // Brute-force lockout after 5 bad logins
        for i in 0..5 {
            assert_eq!(
                auth.login("admin", "wrong", "10.0.0.9", 1001 + i)
                    .unwrap_err(),
                AuthError::InvalidCredentials
            );
        }
        assert_eq!(
            auth.login("admin", &boot_pw, "10.0.0.9", 1010).unwrap_err(),
            AuthError::LockedOut
        );

        // Login from clean IP succeeds, but API is blocked until password is changed
        let sess = auth.login("admin", &boot_pw, "127.0.0.1", 1020).unwrap();
        assert!(sess.must_change_password);
        assert_eq!(
            auth.validate_session(&sess.token, 1021, false).unwrap_err(),
            AuthError::PasswordChangeRequired
        );

        // Weak password rejected
        assert_eq!(
            auth.change_password(&sess.token, &sess.csrf_token, &boot_pw, "short", 1022)
                .unwrap_err(),
            AuthError::WeakPassword
        );
        // Valid password change unlocks session
        auth.change_password(
            &sess.token,
            &sess.csrf_token,
            &boot_pw,
            "Str0ng!BankPass#2026",
            1023,
        )
        .unwrap();
        let active = auth.validate_session(&sess.token, 1024, false).unwrap();
        assert!(!active.must_change_password);

        // Create Viewer user; Viewer cannot create invites or delete admin
        auth.create_user(
            &sess.token,
            &sess.csrf_token,
            "viewer1",
            "ViewerTempPass#1",
            Role::Viewer,
            1025,
        )
        .unwrap();
        let vsess = auth
            .login("viewer1", "ViewerTempPass#1", "127.0.0.1", 1026)
            .unwrap();
        auth.change_password(
            &vsess.token,
            &vsess.csrf_token,
            "ViewerTempPass#1",
            "ViewerNewPass#2026",
            1027,
        )
        .unwrap();
        assert_eq!(
            auth.create_node_invite(&vsess.token, &vsess.csrf_token, "prod", 600, 1028)
                .unwrap_err(),
            AuthError::Forbidden
        );
        // Cannot delete last admin
        assert_eq!(
            auth.delete_user(&sess.token, &sess.csrf_token, "admin", 1029)
                .unwrap_err(),
            AuthError::CannotRemoveLastAdmin
        );

        // Node enrollment with one-time invite token + Ed25519 + PQ-WOTS+ pinning
        let invite = auth
            .create_node_invite(&sess.token, &sess.csrf_token, "swift-gw", 600, 1030)
            .unwrap();
        let node_seed = [0x99u8; 32];
        let node_pk = ed25519::public_key_from_seed(&node_seed);
        let node_wots = WotsKeypair::from_seed([0x88u8; 32], [0x77u8; 32]);
        auth.enroll_node(
            EnrollRequest {
                invite_token: &invite,
                host_id: "node-01",
                hostname: "gw-01",
                ed25519_pub: node_pk,
                pq_pub_root: node_wots.pub_root,
                pq_pub_seed: node_wots.pub_seed,
            },
            1035,
        )
        .unwrap();
        // Reusing burned invite fails
        assert_eq!(
            auth.enroll_node(
                EnrollRequest {
                    invite_token: &invite,
                    host_id: "node-02",
                    hostname: "gw-02",
                    ed25519_pub: node_pk,
                    pq_pub_root: node_wots.pub_root,
                    pq_pub_seed: node_wots.pub_seed,
                },
                1036,
            )
            .unwrap_err(),
            AuthError::InvalidInviteToken
        );

        // Signed ingest passes, replay fails, skew fails, revoked fails
        let body = b"{\"kind\":\"metrics\"}";
        let msg = build_ingest_signing_message(1040, "aabbcc", body);
        let sig = ed25519::sign(&node_seed, &msg);
        auth.verify_node_ingest("node-01", 1040, "aabbcc", &sig, body, 1041)
            .unwrap();
        assert_eq!(
            auth.verify_node_ingest("node-01", 1040, "aabbcc", &sig, body, 1042)
                .unwrap_err(),
            AuthError::ReplayDetected
        );
        assert_eq!(
            auth.verify_node_ingest("node-01", 900, "ddeeff", &sig, body, 1042)
                .unwrap_err(),
            AuthError::TimestampSkew
        );

        // Revoke node -> immediate NodeRevoked rejection
        auth.revoke_node(&sess.token, &sess.csrf_token, "node-01", 1050)
            .unwrap();
        let msg2 = build_ingest_signing_message(1051, "112233", body);
        let sig2 = ed25519::sign(&node_seed, &msg2);
        assert_eq!(
            auth.verify_node_ingest("node-01", 1051, "112233", &sig2, body, 1051)
                .unwrap_err(),
            AuthError::NodeRevoked
        );
        assert!(auth.audit_entries().len() >= 8);
    }

    #[test]
    fn test_durable_persistence_logout_bounds_and_json_escape() {
        let dir = std::env::temp_dir().join(format!("shield_auth_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // First boot: creates random bootstrap secret and state file
        let (mut a1, boot_pw) = AuthEngine::load_or_bootstrap(&dir, 50, 2000).unwrap();
        let boot_pw = boot_pw.expect("first boot must emit one-time password");
        assert!(dir.join("bootstrap.secret").exists());
        assert!(dir.join("auth_state.v1").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bmode = std::fs::symlink_metadata(dir.join("bootstrap.secret"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(bmode, 0o600, "bootstrap.secret must be 0600");
        }

        // Huge password rejected before PBKDF2
        let huge = "A".repeat(MAX_PASSWORD_LEN + 10);
        assert_eq!(
            a1.login("admin", &huge, "127.0.0.1", 2001).unwrap_err(),
            AuthError::InputTooLong
        );

        // Login, rotate password -> bootstrap.secret deleted
        let s1 = a1.login("admin", &boot_pw, "127.0.0.1", 2002).unwrap();
        a1.change_password(
            &s1.token,
            &s1.csrf_token,
            &boot_pw,
            "RotatedStrong#2026",
            2003,
        )
        .unwrap();
        assert!(!dir.join("bootstrap.secret").exists());

        // Enroll and revoke a node
        let inv = a1
            .create_node_invite(&s1.token, &s1.csrf_token, "prod", 600, 2004)
            .unwrap();
        let pk = ed25519::public_key_from_seed(&[0x42u8; 32]);
        a1.enroll_node(
            EnrollRequest {
                invite_token: &inv,
                host_id: "h-persist",
                hostname: "srv-1",
                ed25519_pub: pk,
                pq_pub_root: [1u8; 32],
                pq_pub_seed: [2u8; 32],
            },
            2005,
        )
        .unwrap();
        a1.revoke_node(&s1.token, &s1.csrf_token, "h-persist", 2006)
            .unwrap();

        // Server-side logout revokes token immediately and persists audit
        assert!(a1.logout(&s1.token, 2007).unwrap());
        assert_eq!(
            a1.validate_session(&s1.token, 2008, false).unwrap_err(),
            AuthError::Unauthorized
        );

        // First boot: verify strict 0700 dir and 0600 auth_state.v1 + bootstrap.secret modes
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::symlink_metadata(&dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let smode = std::fs::symlink_metadata(dir.join("auth_state.v1"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dmode, 0o700, "state dir must be 0700");
            assert_eq!(smode, 0o600, "auth_state.v1 must be 0600");
        }

        // Restart: reloads persisted state, NO new bootstrap, old password fails, new works, node stays Revoked, LOGOUT audit persisted
        let (mut a2, boot2) = AuthEngine::load_or_bootstrap(&dir, 50, 3000).unwrap();
        assert!(boot2.is_none());
        assert!(
            a2.audit_entries()
                .iter()
                .any(|e| e.contains("\"action\":\"LOGOUT\"")),
            "LOGOUT audit event must persist across restart"
        );
        assert!(
            a2.audit_entries()
                .iter()
                .any(|e| e.contains("\"action\":\"LOGIN_OK\"")),
            "LOGIN_OK audit event must persist across restart"
        );
        assert_eq!(
            a2.login("admin", &boot_pw, "127.0.0.1", 3001).unwrap_err(),
            AuthError::InvalidCredentials
        );
        let s2 = a2
            .login("admin", "RotatedStrong#2026", "127.0.0.1", 3002)
            .unwrap();
        assert!(!s2.must_change_password);
        let nodes = a2.list_nodes();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].status, NodeStatus::Revoked);

        // RNG failure during bootstrap must fail closed with zero partial files written
        let rng_dir =
            std::env::temp_dir().join(format!("shield_auth_rngfail_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&rng_dir);
        let rng_res = AuthEngine::load_or_bootstrap_with_rng(&rng_dir, 50, 4000, || {
            Err(AuthError::RngUnavailable)
        });
        assert!(matches!(rng_res, Err(AuthError::RngUnavailable)));
        assert!(!rng_dir.join("auth_state.v1").exists());
        assert!(!rng_dir.join("bootstrap.secret").exists());
        let _ = std::fs::remove_dir_all(&rng_dir);

        // Symlink refusal & permissive existing file tightening (0644 -> 0600)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p_dir =
                std::env::temp_dir().join(format!("shield_auth_perm_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p_dir);
            create_private_dir(&p_dir).unwrap();
            let target = p_dir.join("victim.txt");
            std::fs::write(&target, b"keep").unwrap();
            let sym = p_dir.join("secret_link");
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert_eq!(
                write_private_file(&sym, b"overwrite").unwrap_err(),
                AuthError::PersistenceError
            );
            assert_eq!(std::fs::read(&target).unwrap(), b"keep");

            let perm_file = p_dir.join("was_0644");
            std::fs::write(&perm_file, b"old").unwrap();
            std::fs::set_permissions(&perm_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            write_private_file(&perm_file, b"tight").unwrap();
            let m = std::fs::symlink_metadata(&perm_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(m, 0o600);
            let _ = std::fs::remove_dir_all(&p_dir);
        }

        // Transactional rollback test: force save_state() failure during login & logout
        let tmp_blocker = dir.join("auth_state.v1.tmp");
        std::fs::create_dir(&tmp_blocker).unwrap();
        let audit_len_before = a2.audit_entries().len();
        let audit_hash_before = a2.audit_prev_hash;
        assert_eq!(
            a2.login("admin", "RotatedStrong#2026", "127.0.0.1", 3010)
                .unwrap_err(),
            AuthError::PersistenceError
        );
        assert_eq!(
            a2.audit_entries().len(),
            audit_len_before,
            "failed login must roll back in-memory LOGIN_OK audit entry"
        );
        assert_eq!(
            a2.audit_prev_hash, audit_hash_before,
            "failed login must restore the audit-chain tip"
        );
        assert_eq!(
            a2.logout(&s2.token, 3011).unwrap_err(),
            AuthError::PersistenceError
        );
        assert_eq!(
            a2.audit_entries().len(),
            audit_len_before,
            "failed logout must roll back in-memory LOGOUT audit entry"
        );
        assert_eq!(
            a2.audit_prev_hash, audit_hash_before,
            "failed logout must restore the audit-chain tip"
        );
        assert!(
            a2.validate_session(&s2.token, 3012, false).is_ok(),
            "failed logout must roll back session atomically for retry"
        );
        std::fs::remove_dir(&tmp_blocker).unwrap();
        let previous_hash = a2.audit_prev_hash;
        assert!(a2.logout(&s2.token, 3013).unwrap());
        let expected_event =
            b"{\"ts\":3013,\"actor\":\"admin\",\"action\":\"LOGOUT\",\"target\":\"admin\"}";
        let mut expected_chain_input =
            Vec::with_capacity(previous_hash.len() + expected_event.len());
        expected_chain_input.extend_from_slice(&previous_hash);
        expected_chain_input.extend_from_slice(expected_event);
        let expected_hash = sha256(&expected_chain_input);
        assert_eq!(a2.audit_prev_hash, expected_hash);
        assert!(
            a2.audit_entries()
                .last()
                .is_some_and(|entry| entry.contains(&format!(
                    "\"chain_hash\":\"{}\"",
                    hex_encode(&expected_hash)
                )))
        );
        assert_eq!(
            a2.validate_session(&s2.token, 3014, false).unwrap_err(),
            AuthError::Unauthorized
        );

        // XSS / JSON escaping check
        let esc = escape_json_str("</script><img onerror=\"alert(1)\">\n\x07");
        assert!(!esc.contains('<'));
        assert!(!esc.contains('>'));
        assert!(esc.contains("\\u003c"));
        assert!(esc.contains("\\u0007"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
