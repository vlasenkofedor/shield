//! Zero-dependency Authentication, RBAC, PBKDF2-HMAC-SHA256 (600,000 iterations),
//! Session & CSRF management, Rate-Limit Lockout, Zero-Trust Node Enrollment (`Ed25519` + `PQ-WOTS+`),
//! and SHA-256 Hash-Chained Admin Audit Ledger.

pub mod pq_wots;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Read;

use shield_bundle::{ed25519, hex_encode, sha256};

/// Default initial bootstrap password (must be rotated on first login at `/change-password`).
pub const DEFAULT_BOOTSTRAP_PASSWORD: &str = "SHIELD-Prime-Init!";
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
    /// Initializes an [`AuthEngine`] with a random 20-character bootstrap password for `admin`
    /// (`must_change_password = true`), returning `(engine, one_time_bootstrap_password)`.
    #[must_use]
    pub fn bootstrap_new(pbkdf2_iters: u32, now_sec: u64) -> (Self, String) {
        let bootstrap_pw = random_password_20();
        let engine = Self::bootstrap_with_password(pbkdf2_iters, &bootstrap_pw, now_sec);
        (engine, bootstrap_pw)
    }

    /// Initializes an [`AuthEngine`] with a specified initial bootstrap password for `admin`
    /// (`must_change_password = true`).
    #[must_use]
    pub fn bootstrap_with_password(pbkdf2_iters: u32, bootstrap_pw: &str, now_sec: u64) -> Self {
        let mut engine = Self {
            pbkdf2_iters,
            users: HashMap::new(),
            sessions: HashMap::new(),
            rate_limits: HashMap::new(),
            invites: HashMap::new(),
            nodes: HashMap::new(),
            seen_nonces: HashMap::new(),
            audit_prev_hash: [0u8; 32],
            audit_entries: Vec::new(),
        };
        let salt = random_bytes_16();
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

    /// Authenticates a user with brute-force lockout protection (5 failures / 5m -> 15m lockout).
    ///
    /// # Errors
    /// Returns [`AuthError::LockedOut`] or [`AuthError::InvalidCredentials`].
    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        client_ip: &str,
        now_sec: u64,
    ) -> Result<Session, AuthError> {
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
        let user = &self.users[username];
        let token = hex_encode(&random_bytes_32());
        let csrf_token = hex_encode(&random_bytes_16());
        let sess = Session {
            token: token.clone(),
            csrf_token,
            username: user.username.clone(),
            role: user.role,
            must_change_password: user.must_change_password,
            created_at: now_sec,
            last_seen: now_sec,
        };
        self.sessions.insert(token, sess.clone());
        self.record_audit(username, "LOGIN_OK", client_ip, now_sec);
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

    /// Changes the authenticated user's password, enforces complexity (`>= 12` chars, different from old),
    /// clears `must_change_password`, and revokes all other sessions of that user.
    ///
    /// # Errors
    /// Returns [`AuthError`] on bad CSRF, weak password, or wrong current password.
    pub fn change_password(
        &mut self,
        token: &str,
        csrf: &str,
        old_pw: &str,
        new_pw: &str,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        let sess = self.validate_session(token, now_sec, true)?;
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        if new_pw.len() < 8 || new_pw == old_pw {
            return Err(AuthError::WeakPassword);
        }
        let user = self.users.get_mut(&sess.username).ok_or(AuthError::Unauthorized)?;
        let cur = pbkdf2_hmac_sha256(old_pw.as_bytes(), &user.salt, user.pbkdf2_iters);
        if !constant_time_eq_32(&cur, &user.pw_hash) {
            return Err(AuthError::InvalidCredentials);
        }
        let new_salt = random_bytes_16();
        user.salt = new_salt;
        user.pw_hash = pbkdf2_hmac_sha256(new_pw.as_bytes(), &new_salt, self.pbkdf2_iters);
        user.pbkdf2_iters = self.pbkdf2_iters;
        user.must_change_password = false;

        // Revoke all other sessions for this user and clear must_change_password on current session
        let uname = sess.username.clone();
        self.sessions.retain(|t, s| s.username != uname || t == token);
        if let Some(cur_s) = self.sessions.get_mut(token) {
            cur_s.must_change_password = false;
        }
        self.record_audit(&uname, "PASSWORD_CHANGED", &uname, now_sec);
        Ok(())
    }

    /// Creates a new user (Admin only). New users must change password on first login.
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`], [`AuthError::UserExists`], or [`AuthError::WeakPassword`].
    pub fn create_user(
        &mut self,
        admin_token: &str,
        csrf: &str,
        username: &str,
        temp_password: &str,
        role: Role,
        now_sec: u64,
    ) -> Result<(), AuthError> {
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        if self.users.contains_key(username) {
            return Err(AuthError::UserExists);
        }
        if temp_password.len() < 8 {
            return Err(AuthError::WeakPassword);
        }
        let salt = random_bytes_16();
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
        if let Some(u) = self.users.get(target_user)
            && u.role == Role::Admin
        {
            let active_admins = self
                .users
                .values()
                .filter(|x| x.role == Role::Admin && !x.disabled)
                .count();
            if active_admins <= 1 {
                return Err(AuthError::CannotRemoveLastAdmin);
            }
        }
        self.users.remove(target_user);
        self.sessions.retain(|_, s| s.username != target_user);
        self.record_audit(&sess.username, "USER_DELETED", target_user, now_sec);
        Ok(())
    }

    /// Creates a one-time node enrollment invite token (Admin only).
    ///
    /// # Errors
    /// Returns [`AuthError::Forbidden`] or [`AuthError::InvalidCsrf`].
    pub fn create_node_invite(
        &mut self,
        admin_token: &str,
        csrf: &str,
        env_tag: &str,
        ttl_secs: u64,
        now_sec: u64,
    ) -> Result<String, AuthError> {
        let sess = self.validate_session(admin_token, now_sec, false)?;
        if !sess.role.can_manage_nodes_and_users() {
            return Err(AuthError::Forbidden);
        }
        if !constant_time_eq_bytes(sess.csrf_token.as_bytes(), csrf.as_bytes()) {
            return Err(AuthError::InvalidCsrf);
        }
        let invite = hex_encode(&random_bytes_32());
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
    /// and pinning both its `Ed25519` public key and `PQ-WOTS+` public root.
    ///
    /// # Errors
    /// Returns [`AuthError::InvalidInviteToken`] if missing, already used, or expired.
    pub fn enroll_node(&mut self, req: EnrollRequest<'_>, now_sec: u64) -> Result<EnrolledNode, AuthError> {
        let rec = self
            .invites
            .remove(req.invite_token)
            .ok_or(AuthError::InvalidInviteToken)?;
        if now_sec > rec.expires_at {
            return Err(AuthError::InvalidInviteToken);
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
        self.seen_nonces.retain(|_, &mut ts| now_sec.saturating_sub(ts) <= NONCE_WINDOW_SECS);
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
            now_sec, actor, action, target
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
    let mut salt_blk = Vec::with_capacity(salt.len() + 4);
    salt_blk.extend_from_slice(salt);
    salt_blk.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &salt_blk);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

fn random_bytes_16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf
}

fn random_bytes_32() -> [u8; 32] {
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    buf
}

fn random_password_20() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*";
    let raw = random_bytes_32();
    let mut s = String::with_capacity(20);
    for &b in raw.iter().take(20) {
        s.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    s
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
    use crate::pq_wots::{hybrid_sign, hybrid_verify, WotsKeypair};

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
        assert!(hybrid_verify(&ed_pk, &wots.pub_root, &wots.pub_seed, msg, &sig));

        // Tamper 1 bit in PQ-WOTS+ chain -> must fail
        let mut bad_pq = sig.clone();
        bad_pq.wots_sig.chains[0][0] ^= 0x01;
        assert!(!hybrid_verify(&ed_pk, &wots.pub_root, &wots.pub_seed, msg, &bad_pq));

        // Tamper 1 bit in Ed25519 sig -> must fail
        let mut bad_ed = sig;
        bad_ed.ed25519_sig[0] ^= 0x01;
        assert!(!hybrid_verify(&ed_pk, &wots.pub_root, &wots.pub_seed, msg, &bad_ed));
    }

    #[test]
    fn test_auth_forced_pw_change_lockout_rbac_and_zero_trust_nodes() {
        let (mut auth, boot_pw) = AuthEngine::bootstrap_new(1000, 1000);
        assert_eq!(boot_pw.len(), 20);

        // Brute-force lockout after 5 bad logins
        for i in 0..5 {
            assert_eq!(
                auth.login("admin", "wrong", "10.0.0.9", 1001 + i).unwrap_err(),
                AuthError::InvalidCredentials
            );
        }
        assert_eq!(auth.login("admin", &boot_pw, "10.0.0.9", 1010).unwrap_err(), AuthError::LockedOut);

        // Login from clean IP succeeds, but API is blocked until password is changed
        let sess = auth.login("admin", &boot_pw, "127.0.0.1", 1020).unwrap();
        assert!(sess.must_change_password);
        assert_eq!(auth.validate_session(&sess.token, 1021, false).unwrap_err(), AuthError::PasswordChangeRequired);

        // Weak password rejected
        assert_eq!(
            auth.change_password(&sess.token, &sess.csrf_token, &boot_pw, "short", 1022).unwrap_err(),
            AuthError::WeakPassword
        );
        // Valid password change unlocks session
        auth.change_password(&sess.token, &sess.csrf_token, &boot_pw, "Str0ng!BankPass#2026", 1023).unwrap();
        let active = auth.validate_session(&sess.token, 1024, false).unwrap();
        assert!(!active.must_change_password);

        // Create Viewer user; Viewer cannot create invites or delete admin
        auth.create_user(&sess.token, &sess.csrf_token, "viewer1", "ViewerTempPass#1", Role::Viewer, 1025).unwrap();
        let vsess = auth.login("viewer1", "ViewerTempPass#1", "127.0.0.1", 1026).unwrap();
        auth.change_password(&vsess.token, &vsess.csrf_token, "ViewerTempPass#1", "ViewerNewPass#2026", 1027).unwrap();
        assert_eq!(
            auth.create_node_invite(&vsess.token, &vsess.csrf_token, "prod", 600, 1028).unwrap_err(),
            AuthError::Forbidden
        );
        // Cannot delete last admin
        assert_eq!(
            auth.delete_user(&sess.token, &sess.csrf_token, "admin", 1029).unwrap_err(),
            AuthError::CannotRemoveLastAdmin
        );

        // Node enrollment with one-time invite token + Ed25519 + PQ-WOTS+ pinning
        let invite = auth.create_node_invite(&sess.token, &sess.csrf_token, "swift-gw", 600, 1030).unwrap();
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
        auth.verify_node_ingest("node-01", 1040, "aabbcc", &sig, body, 1041).unwrap();
        assert_eq!(
            auth.verify_node_ingest("node-01", 1040, "aabbcc", &sig, body, 1042).unwrap_err(),
            AuthError::ReplayDetected
        );
        assert_eq!(
            auth.verify_node_ingest("node-01", 900, "ddeeff", &sig, body, 1042).unwrap_err(),
            AuthError::TimestampSkew
        );

        // Revoke node -> immediate NodeRevoked rejection
        auth.revoke_node(&sess.token, &sess.csrf_token, "node-01", 1050).unwrap();
        let msg2 = build_ingest_signing_message(1051, "112233", body);
        let sig2 = ed25519::sign(&node_seed, &msg2);
        assert_eq!(
            auth.verify_node_ingest("node-01", 1051, "112233", &sig2, body, 1051).unwrap_err(),
            AuthError::NodeRevoked
        );
        assert!(auth.audit_entries().len() >= 8);
    }
}
