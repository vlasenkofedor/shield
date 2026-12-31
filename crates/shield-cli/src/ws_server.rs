//! Zero-dependency local HTTP + RFC 6455 WebSocket server with `shield-auth`
//! (First-Run Forced Password Change, `HttpOnly; SameSite=Strict` + optional `Secure` cookies,
//! CSRF, RBAC, strict CSP without `unsafe-inline` scripts, bounded HTTP/connection limits,
//! One-Time Node Enrollment, Ed25519 Signed Ingest with verified node-ID binding & 503 backpressure).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use shield_auth::{escape_json_str, AuthEngine, AuthError, EnrollRequest, Role};
use shield_policy::DASHBOARD_APP_JS;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/brand/shield_prime_logo.png");
const SEC_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'\r\n";

const MAX_CONCURRENT_CONNS: usize = 64;
const MAX_WS_CLIENTS: usize = 64;
const MAX_REQ_LINE_BYTES: usize = 4096;
const MAX_HEADERS: usize = 32;
const MAX_HEADER_BYTES: usize = 16_384;
const MAX_BODY_BYTES: usize = 262_144;
const MAX_INGEST_QUEUE: usize = 4096;

/// Computes RFC 6455 `Sec-WebSocket-Accept` from `Sec-WebSocket-Key`.
#[must_use]
pub fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64_encode(&digest)
}

/// Encodes a single unmasked server-to-client RFC 6455 text frame (`0x81`).
#[must_use]
pub fn encode_ws_text_frame(payload: &str) -> Vec<u8> {
    let bytes = payload.as_bytes();
    let mut frame = Vec::with_capacity(bytes.len() + 10);
    frame.push(0x81);
    if bytes.len() <= 125 {
        frame.push(bytes.len() as u8);
    } else if bytes.len() <= 65535 {
        frame.push(126);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(bytes);
    frame
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_loopback_bind(bind_addr: &str) -> bool {
    if let Ok(sa) = bind_addr.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    if let Some((host, _)) = bind_addr.rsplit_once(':') {
        let h = host.trim_matches(|c| c == '[' || c == ']');
        if h.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            return ip.is_loopback();
        }
    }
    false
}

/// Verified ingested telemetry envelope tagged with the authenticated `node_id`.
#[derive(Debug, Clone)]
pub struct IngestItem {
    pub verified_node_id: String,
    pub body: String,
}

struct ServerState {
    clients: Mutex<Vec<TcpStream>>,
    latest_html: Mutex<String>,
    latest_metrics: Mutex<String>,
    latest_state: Mutex<String>,
    ingested_queue: Mutex<Vec<IngestItem>>,
    auth: Option<Mutex<AuthEngine>>,
    tls_terminated: bool,
    active_conns: AtomicUsize,
}

struct ConnGuard {
    state: Arc<ServerState>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.state.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Local loopback / TLS-proxied HTTP + WebSocket broadcaster with Zero-Trust Auth.
pub struct OfflineWsServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
}

impl OfflineWsServer {
    /// Starts a loopback-only unauthenticated server (for local single-host diagnostics).
    ///
    /// # Errors
    /// Returns `PermissionDenied` if `bind_addr` is non-loopback, or an I/O error if binding fails.
    pub fn start(bind_addr: &str, initial_html: String) -> std::io::Result<Self> {
        if !is_loopback_bind(bind_addr) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unauthenticated server may only bind to loopback (127.0.0.1 / ::1)",
            ));
        }
        Self::start_internal(bind_addr, initial_html, None, false)
    }

    /// Starts an authenticated server on loopback (or behind TLS proxy if `tls_terminated` is true).
    ///
    /// # Errors
    /// Returns `PermissionDenied` if `bind_addr` is non-loopback without `tls_terminated`.
    pub fn start_secured_with_tls(
        bind_addr: &str,
        initial_html: String,
        auth: AuthEngine,
        tls_terminated: bool,
    ) -> std::io::Result<Self> {
        if !is_loopback_bind(bind_addr) && !tls_terminated {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "refusing plaintext non-loopback bind without --tls-terminated (use 127.0.0.1 or place behind a TLS proxy)",
            ));
        }
        Self::start_internal(
            bind_addr,
            initial_html,
            Some(Mutex::new(auth)),
            tls_terminated,
        )
    }

    /// Convenience wrapper for loopback-only secured server.
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails or `bind_addr` is non-loopback.
    #[cfg(test)]
    pub fn start_secured(
        bind_addr: &str,
        initial_html: String,
        auth: AuthEngine,
    ) -> std::io::Result<Self> {
        Self::start_secured_with_tls(bind_addr, initial_html, auth, false)
    }

    fn start_internal(
        bind_addr: &str,
        initial_html: String,
        auth: Option<Mutex<AuthEngine>>,
        tls_terminated: bool,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        let state = Arc::new(ServerState {
            clients: Mutex::new(Vec::new()),
            latest_html: Mutex::new(initial_html),
            latest_metrics: Mutex::new(String::from("# SHIELD-Prime metrics initializing\n")),
            latest_state: Mutex::new(String::from("{\"status\":\"initializing\"}")),
            ingested_queue: Mutex::new(Vec::new()),
            auth,
            tls_terminated,
            active_conns: AtomicUsize::new(0),
        });
        let bg = Arc::clone(&state);
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let prev = bg.active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    bg.active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = stream.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                }
                let st = Arc::clone(&bg);
                thread::spawn(move || {
                    let _guard = ConnGuard {
                        state: Arc::clone(&st),
                    };
                    handle_connection(stream, &st);
                });
            }
        });
        Ok(Self { addr, state })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn set_html(&self, html: String) {
        if let Ok(mut g) = self.state.latest_html.lock() {
            *g = html;
        }
    }

    pub fn set_metrics(&self, prom: String) {
        if let Ok(mut g) = self.state.latest_metrics.lock() {
            *g = prom;
        }
    }

    pub fn set_state_json(&self, state_json: String) {
        if let Ok(mut g) = self.state.latest_state.lock() {
            *g = state_json;
        }
    }

    #[must_use]
    pub fn drain_ingested(&self) -> Vec<IngestItem> {
        if let Ok(mut g) = self.state.ingested_queue.lock() {
            std::mem::take(&mut *g)
        } else {
            Vec::new()
        }
    }

    /// Broadcasts a text frame to connected WebSocket clients without holding the client mutex during I/O.
    pub fn broadcast(&self, text: &str) {
        let frame = encode_ws_text_frame(text);
        let snapshot: Vec<TcpStream> = {
            let Ok(mut g) = self.state.clients.lock() else {
                return;
            };
            std::mem::take(&mut *g)
        };
        let mut alive = Vec::with_capacity(snapshot.len());
        for mut stream in snapshot {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            if stream.write_all(&frame).is_ok() && stream.flush().is_ok() {
                alive.push(stream);
            }
        }
        if let Ok(mut g) = self.state.clients.lock() {
            let room = MAX_WS_CLIENTS.saturating_sub(g.len());
            g.extend(alive.into_iter().take(room));
        }
    }
}

fn read_bounded_line(reader: &mut BufReader<TcpStream>, max_len: usize) -> Result<String, bool> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let available = match reader.fill_buf() {
            Ok([]) => break,
            Ok(b) => b,
            Err(_) => return Err(false),
        };
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if buf.len() + take > max_len {
                return Err(true);
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        if buf.len() + available.len() > max_len {
            return Err(true);
        }
        let n = available.len();
        buf.extend_from_slice(available);
        reader.consume(n);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn handle_connection(mut stream: TcpStream, st: &Arc<ServerState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let request_line = match read_bounded_line(&mut reader, MAX_REQ_LINE_BYTES) {
        Ok(l) if !l.is_empty() => l,
        Err(true) => {
            send_json(
                &mut stream,
                "414 URI Too Long",
                "{\"error\":\"request_line_too_long\"}",
            );
            return;
        }
        _ => return,
    };

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut total_hdr_bytes = 0usize;
    loop {
        let line = match read_bounded_line(&mut reader, 4096) {
            Ok(l) => l,
            Err(true) => {
                send_json(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "{\"error\":\"header_too_large\"}",
                );
                return;
            }
            Err(false) => return,
        };
        if line.trim().is_empty() {
            break;
        }
        total_hdr_bytes += line.len();
        if headers.len() >= MAX_HEADERS || total_hdr_bytes > MAX_HEADER_BYTES {
            send_json(
                &mut stream,
                "431 Request Header Fields Too Large",
                "{\"error\":\"too_many_headers\"}",
            );
            return;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if raw_content_len > MAX_BODY_BYTES {
        send_json(
            &mut stream,
            "413 Payload Too Large",
            "{\"error\":\"payload_too_large\"}",
        );
        return;
    }
    let mut body_buf = vec![0u8; raw_content_len];
    if raw_content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        return;
    }
    let body_str = String::from_utf8_lossy(&body_buf).into_owned();
    let cookie_token = headers
        .get("cookie")
        .and_then(|c| extract_cookie(c, "shield_session"))
        .unwrap_or_default();
    let csrf_hdr = headers
        .get("x-csrf-token")
        .map(String::as_str)
        .unwrap_or("");
    let is_https = st.tls_terminated
        || headers
            .get("x-forwarded-proto")
            .is_some_and(|v| v.eq_ignore_ascii_case("https"));
    let secure_attr = if is_https { "; Secure" } else { "" };
    let now = unix_now();

    // Public static assets (strictly no sensitive data)
    if request_line.starts_with("GET /logo.png") {
        let hdr = format!(
            "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Content-Type: image/png\r\nContent-Length: {}\r\nCache-Control: max-age=3600\r\nConnection: close\r\n\r\n",
            LOGO_PNG.len()
        );
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(LOGO_PNG);
        let _ = stream.flush();
        return;
    }
    if request_line.starts_with("GET /auth.js") {
        send_js(&mut stream, AUTH_APP_JS);
        return;
    }

    // Auth endpoints (available when AuthEngine is attached)
    if let Some(ref auth_mtx) = st.auth {
        if request_line.starts_with("GET /login") {
            send_html(&mut stream, "200 OK", &render_login_html());
            return;
        }
        if request_line.starts_with("GET /change-password") {
            send_html(&mut stream, "200 OK", &render_change_pw_html());
            return;
        }
        if request_line.starts_with("POST /api/login") {
            let user = extract_json_str(&body_str, "username").unwrap_or_default();
            let pass = extract_json_str(&body_str, "password").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.login(&user, &pass, &peer_ip, now) {
                Ok(sess) => {
                    let body = format!(
                        "{{\"ok\":true,\"must_change_password\":{},\"csrf\":\"{}\",\"role\":\"{}\"}}",
                        sess.must_change_password,
                        escape_json_str(&sess.csrf_token),
                        sess.role.as_str()
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Set-Cookie: shield_session={}; HttpOnly; SameSite=Strict; Path=/{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sess.token,
                        secure_attr,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(AuthError::LockedOut) => {
                    send_json(
                        &mut stream,
                        "429 Too Many Requests",
                        "{\"error\":\"locked_out\"}",
                    );
                }
                Err(AuthError::InputTooLong) => {
                    send_json(
                        &mut stream,
                        "400 Bad Request",
                        "{\"error\":\"input_too_long\"}",
                    );
                }
                Err(AuthError::PersistenceError) => {
                    send_json(
                        &mut stream,
                        "500 Internal Server Error",
                        "{\"error\":\"login_audit_persistence_failed\"}",
                    );
                }
                Err(_) => {
                    send_json(
                        &mut stream,
                        "401 Unauthorized",
                        "{\"error\":\"invalid_credentials\"}",
                    );
                }
            }
            return;
        }
        if request_line.starts_with("POST /api/change-password") {
            let old_pw = extract_json_str(&body_str, "old_password").unwrap_or_default();
            let new_pw = extract_json_str(&body_str, "new_password").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.change_password(&cookie_token, csrf_hdr, &old_pw, &new_pw, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::WeakPassword) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"Password must be 8-128 characters and different from the current password\"}",
                ),
                Err(AuthError::InvalidCredentials) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"Current bootstrap password is incorrect\"}",
                ),
                Err(AuthError::InvalidCsrf) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"Session CSRF expired, please sign in again\"}",
                ),
                Err(e) => send_json(&mut stream, "400 Bad Request", &format!("{{\"error\":\"{e:?}\"}}")),
            }
            return;
        }
        if request_line.starts_with("POST /api/enroll") {
            let invite = extract_json_str(&body_str, "invite_token").unwrap_or_default();
            let host_id = extract_json_str(&body_str, "host_id").unwrap_or_default();
            let hostname = extract_json_str(&body_str, "hostname").unwrap_or_default();
            let ed_pub = extract_json_str(&body_str, "ed25519_pub").and_then(|h| hex_decode_32(&h));
            let pq_root =
                extract_json_str(&body_str, "pq_pub_root").and_then(|h| hex_decode_32(&h));
            let pq_seed =
                extract_json_str(&body_str, "pq_pub_seed").and_then(|h| hex_decode_32(&h));
            let (Some(ed_pub), Some(pq_root), Some(pq_seed)) = (ed_pub, pq_root, pq_seed) else {
                send_json(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"invalid_keys\"}",
                );
                return;
            };
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.enroll_node(
                EnrollRequest {
                    invite_token: &invite,
                    host_id: &host_id,
                    hostname: &hostname,
                    ed25519_pub: ed_pub,
                    pq_pub_root: pq_root,
                    pq_pub_seed: pq_seed,
                },
                now,
            ) {
                Ok(node) => send_json(
                    &mut stream,
                    "200 OK",
                    &format!(
                        "{{\"ok\":true,\"host_id\":\"{}\",\"env_tag\":\"{}\"}}",
                        escape_json_str(&node.host_id),
                        escape_json_str(&node.env_tag)
                    ),
                ),
                Err(_) => send_json(
                    &mut stream,
                    "401 Unauthorized",
                    "{\"error\":\"invalid_invite\"}",
                ),
            }
            return;
        }
        if request_line.starts_with("POST /api/ingest") {
            let node_id = headers
                .get("x-shield-node-id")
                .map(String::as_str)
                .unwrap_or("");
            let ts = headers
                .get("x-shield-timestamp")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let nonce = headers
                .get("x-shield-nonce")
                .map(String::as_str)
                .unwrap_or("");
            let sig = headers
                .get("x-shield-signature")
                .and_then(|h| hex_decode_64(h));
            let Some(sig) = sig else {
                send_json(
                    &mut stream,
                    "401 Unauthorized",
                    "{\"error\":\"missing_signature\"}",
                );
                return;
            };
            // Bind body host_id to verified header node_id before accepting
            if let Some(body_hid) = extract_json_str(&body_str, "host_id") {
                if body_hid != node_id {
                    send_json(
                        &mut stream,
                        "403 Forbidden",
                        "{\"error\":\"host_id_mismatch\"}",
                    );
                    return;
                }
            }
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.verify_node_ingest(node_id, ts, nonce, &sig, &body_buf, now) {
                Ok(()) => {
                    let accepted = if let Ok(mut q) = st.ingested_queue.lock() {
                        if q.len() < MAX_INGEST_QUEUE {
                            q.push(IngestItem {
                                verified_node_id: node_id.to_string(),
                                body: body_str,
                            });
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if accepted {
                        send_json(&mut stream, "200 OK", "{\"ok\":true}");
                    } else {
                        let resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\n{SEC_HEADERS}Retry-After: 5\r\nContent-Type: application/json\r\nContent-Length: 29\r\nConnection: close\r\n\r\n{{\"error\":\"ingest_queue_full\"}}"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                }
                Err(AuthError::NodeRevoked) => {
                    send_json(&mut stream, "403 Forbidden", "{\"error\":\"node_revoked\"}");
                }
                Err(e) => {
                    send_json(
                        &mut stream,
                        "401 Unauthorized",
                        &format!("{{\"error\":\"{e:?}\"}}"),
                    );
                }
            }
            return;
        }

        // All remaining routes require a valid session with must_change_password == false
        let sess = {
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.validate_session(&cookie_token, now, false) {
                Ok(s) => s,
                Err(AuthError::PasswordChangeRequired) => {
                    if request_line.starts_with("GET / ") {
                        send_redirect(&mut stream, "/change-password");
                    } else {
                        send_json(
                            &mut stream,
                            "403 Forbidden",
                            "{\"error\":\"password_change_required\"}",
                        );
                    }
                    return;
                }
                Err(_) => {
                    if request_line.starts_with("GET / ") {
                        send_redirect(&mut stream, "/login");
                    } else {
                        send_json(
                            &mut stream,
                            "401 Unauthorized",
                            "{\"error\":\"unauthorized\"}",
                        );
                    }
                    return;
                }
            }
        };

        if request_line.starts_with("GET /app.js") {
            send_js(&mut stream, DASHBOARD_APP_JS);
            return;
        }
        if request_line.starts_with("GET /api/me") {
            let body = format!(
                "{{\"username\":\"{}\",\"role\":\"{}\",\"csrf\":\"{}\"}}",
                escape_json_str(&sess.username),
                sess.role.as_str(),
                escape_json_str(&sess.csrf_token)
            );
            send_json(&mut stream, "200 OK", &body);
            return;
        }
        if request_line.starts_with("POST /api/logout") {
            let persist_ok = match auth_mtx.lock() {
                Ok(mut auth) => auth.logout(&sess.token, now).is_ok(),
                Err(_) => false,
            };
            if !persist_ok {
                send_json(
                    &mut stream,
                    "500 Internal Server Error",
                    "{\"error\":\"logout_audit_persistence_failed\"}",
                );
                return;
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Set-Cookie: shield_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{{\"ok\":true}}"
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            return;
        }
        if request_line.starts_with("GET /api/users") {
            if !sess.role.can_manage_nodes_and_users() {
                send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}");
                return;
            }
            let Ok(auth) = auth_mtx.lock() else { return };
            let items: Vec<String> = auth
                .list_users()
                .into_iter()
                .map(|(u, r, mcp)| {
                    format!(
                        "{{\"username\":\"{}\",\"role\":\"{}\",\"must_change_password\":{mcp}}}",
                        escape_json_str(&u),
                        r.as_str()
                    )
                })
                .collect();
            send_json(&mut stream, "200 OK", &format!("[{}]", items.join(",")));
            return;
        }
        if request_line.starts_with("GET /api/nodes") {
            let Ok(auth) = auth_mtx.lock() else { return };
            let items: Vec<String> = auth
                .list_nodes()
                .into_iter()
                .map(|n| {
                    format!(
                        "{{\"host_id\":\"{}\",\"hostname\":\"{}\",\"env_tag\":\"{}\",\"status\":\"{:?}\"}}",
                        escape_json_str(&n.host_id),
                        escape_json_str(&n.hostname),
                        escape_json_str(&n.env_tag),
                        n.status
                    )
                })
                .collect();
            send_json(&mut stream, "200 OK", &format!("[{}]", items.join(",")));
            return;
        }
        if request_line.starts_with("POST /api/users") {
            let uname = extract_json_str(&body_str, "username").unwrap_or_default();
            let pw = extract_json_str(&body_str, "password").unwrap_or_default();
            let role = extract_json_str(&body_str, "role")
                .and_then(|r| Role::parse(&r))
                .unwrap_or(Role::Viewer);
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.create_user(&sess.token, csrf_hdr, &uname, &pw, role, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::Forbidden) => {
                    send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}")
                }
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!("{{\"error\":\"{e:?}\"}}"),
                ),
            }
            return;
        }
        if request_line.starts_with("POST /api/nodes/invite") {
            let tag = extract_json_str(&body_str, "env_tag").unwrap_or_else(|| "node".to_string());
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.create_node_invite(&sess.token, csrf_hdr, &tag, 600, now) {
                Ok(tok) => send_json(
                    &mut stream,
                    "200 OK",
                    &format!("{{\"invite_token\":\"{}\"}}", escape_json_str(&tok)),
                ),
                Err(AuthError::Forbidden) => {
                    send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}")
                }
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!("{{\"error\":\"{e:?}\"}}"),
                ),
            }
            return;
        }
        if request_line.starts_with("POST /api/nodes/revoke") {
            let hid = extract_json_str(&body_str, "host_id").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.revoke_node(&sess.token, csrf_hdr, &hid, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::Forbidden) => {
                    send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}")
                }
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!("{{\"error\":\"{e:?}\"}}"),
                ),
            }
            return;
        }
        if request_line.starts_with("POST /api/nodes/reactivate") {
            let hid = extract_json_str(&body_str, "host_id").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else {
                return;
            };
            match auth.reactivate_node(&sess.token, csrf_hdr, &hid, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::Forbidden) => {
                    send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}")
                }
                Err(e) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!("{{\"error\":\"{e:?}\"}}"),
                ),
            }
            return;
        }
        if request_line.starts_with("GET /api/audit") {
            if !sess.role.can_export_reports() {
                send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}");
                return;
            }
            let Ok(auth) = auth_mtx.lock() else { return };
            let joined = format!("[{}]", auth.audit_entries().join(","));
            send_json(&mut stream, "200 OK", &joined);
            return;
        }
    } else {
        if request_line.starts_with("GET /app.js") {
            send_js(&mut stream, DASHBOARD_APP_JS);
            return;
        }
        // Reject unsigned /api/ingest even in loopback-only unauthenticated watch mode
        if request_line.starts_with("POST /api/ingest") {
            send_json(
                &mut stream,
                "401 Unauthorized",
                "{\"error\":\"auth_required_for_ingest\"}",
            );
            return;
        }
    }

    if request_line.starts_with("GET /ws") {
        if let Some(key) = headers.get("sec-websocket-key") {
            let can_accept = st.clients.lock().is_ok_and(|g| g.len() < MAX_WS_CLIENTS);
            if !can_accept {
                send_json(
                    &mut stream,
                    "503 Service Unavailable",
                    "{\"error\":\"ws_limit_reached\"}",
                );
                return;
            }
            let accept = compute_ws_accept(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(resp.as_bytes()).is_ok() && stream.flush().is_ok() {
                let _ = stream.set_read_timeout(None);
                if let Ok(mut g) = st.clients.lock() {
                    if g.len() < MAX_WS_CLIENTS {
                        g.push(stream);
                    }
                }
            }
        }
        return;
    }

    if request_line.starts_with("GET /metrics") {
        let body = st
            .latest_metrics
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let resp = format!(
            "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Content-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
        return;
    }

    if request_line.starts_with("GET /api/state") {
        let body = st
            .latest_state
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "{}".to_string());
        send_json(&mut stream, "200 OK", &body);
        return;
    }

    let body = st
        .latest_html
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "<html><body>SHIELD-Prime</body></html>".to_string());
    send_html(&mut stream, "200 OK", &body);
}

fn send_html(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{SEC_HEADERS}Content-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn send_js(stream: &mut TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Content-Type: application/javascript; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn send_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{SEC_HEADERS}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn send_redirect(stream: &mut TcpStream, location: &str) {
    let resp = format!(
        "HTTP/1.1 302 Found\r\n{SEC_HEADERS}Location: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn extract_cookie(header: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for part in header.split(';') {
        if let Some(val) = part.trim().strip_prefix(&prefix) {
            return Some(val.to_string());
        }
    }
    None
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let end = json[start..].find('"')?;
    Some(json[start..start + end].to_string())
}

fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn hex_decode_64(hex: &str) -> Option<[u8; 64]> {
    if hex.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

const AUTH_APP_JS: &str = r#"(function(){
'use strict';
document.querySelectorAll('.eye[data-target]').forEach(function(btn){
  btn.addEventListener('click',function(){
    var el=document.getElementById(btn.getAttribute('data-target')||'');
    if(!el)return;
    el.type=el.type==='password'?'text':'password';
    btn.style.color=el.type==='text'?'#22d3ee':'#94a3b8';
  });
});
var loginBtn=document.getElementById('btn-login');
if(loginBtn)loginBtn.addEventListener('click',async function(){
  var u=document.getElementById('u').value;
  var p=document.getElementById('p').value;
  var err=document.getElementById('err');
  var r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
  var d=await r.json();
  if(d.ok){sessionStorage.setItem('csrf',d.csrf||'');location.href=d.must_change_password?'/change-password':'/';}
  else{err.textContent='Login failed: '+(d.error||r.status);}
});
var chgBtn=document.getElementById('btn-change');
if(chgBtn)chgBtn.addEventListener('click',async function(){
  var op=document.getElementById('op').value;
  var np=document.getElementById('np').value;
  var err=document.getElementById('err');
  if(np.length<8){err.textContent='New password must be at least 8 characters.';return;}
  if(np===op){err.textContent='New password must differ from the bootstrap password.';return;}
  var r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':sessionStorage.getItem('csrf')||''},body:JSON.stringify({old_password:op,new_password:np})});
  var d=await r.json();
  if(d.ok){location.href='/';}
  else{err.textContent='Error: '+(d.error||r.status);}
});
})();
"#;

fn render_login_html() -> String {
    concat!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>SHIELD-Prime Login</title><style>",
        "body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 20% 0%,#0f1e36,#06090f 60%);color:#e2e8f0;font-family:-apple-system,Inter,sans-serif}",
        ".card{width:370px;background:#0d131d;border:1px solid #1e293b;border-radius:16px;padding:28px;box-shadow:0 20px 60px rgba(0,0,0,.6)}",
        ".hdr{display:flex;align-items:center;gap:12px;margin-bottom:20px} img{width:42px;height:42px;border-radius:10px}",
        ".pw-wrap{position:relative;margin:6px 0 14px} .pw-wrap input{margin:0;padding-right:40px}",
        ".eye{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:none;border:none;color:#94a3b8;cursor:pointer;font-size:15px;padding:4px;width:auto}",
        ".eye:hover{color:#22d3ee}",
        "input{width:100%;box-sizing:border-box;padding:10px 12px;margin:6px 0 14px;border-radius:8px;border:1px solid #334155;background:#06090f;color:#e2e8f0}",
        "button.pri{width:100%;padding:11px;border-radius:8px;border:none;background:linear-gradient(135deg,#06b6d4,#3b82f6);color:#04101d;font-weight:700;cursor:pointer}",
        "#err{color:#fb7185;font-size:12px;margin-top:10px;min-height:16px}",
        "</style></head><body><div class=\"card\">",
        "<div class=\"hdr\"><img src=\"/logo.png\" alt=\"SHIELD\"/><div><b>SHIELD-Prime Hub</b><div style=\"font-size:11px;color:#94a3b8\">Zero-Trust Offline Auth</div></div></div>",
        "<label>Username</label><input id=\"u\" value=\"admin\" autocomplete=\"username\"/>",
        "<label>Password</label><div class=\"pw-wrap\"><input id=\"p\" type=\"password\" autocomplete=\"current-password\"/><button type=\"button\" class=\"eye\" data-target=\"p\" title=\"Show/Hide\">&#128065;</button></div>",
        "<button id=\"btn-login\" class=\"pri\" type=\"button\">Sign In</button><div id=\"err\"></div></div>",
        "<script src=\"/auth.js\" defer></script>",
        "</body></html>"
    ).to_string()
}

fn render_change_pw_html() -> String {
    concat!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Change Password — SHIELD-Prime</title><style>",
        "body{margin:0;min-height:100vh;display:grid;place-items:center;background:radial-gradient(circle at 20% 0%,#0f1e36,#06090f 60%);color:#e2e8f0;font-family:-apple-system,Inter,sans-serif}",
        ".card{width:390px;background:#0d131d;border:1px solid #1e293b;border-radius:16px;padding:28px}",
        ".pw-wrap{position:relative;margin:6px 0 14px} .pw-wrap input{margin:0;padding-right:40px}",
        ".eye{position:absolute;right:8px;top:50%;transform:translateY(-50%);background:none;border:none;color:#94a3b8;cursor:pointer;font-size:15px;padding:4px;width:auto}",
        ".eye:hover{color:#22d3ee}",
        "input{width:100%;box-sizing:border-box;padding:10px 12px;margin:6px 0 14px;border-radius:8px;border:1px solid #334155;background:#06090f;color:#e2e8f0}",
        "button.pri{width:100%;padding:11px;border-radius:8px;border:none;background:linear-gradient(135deg,#10b981,#06b6d4);color:#04101d;font-weight:700;cursor:pointer}",
        "#err{color:#fb7185;font-size:12px;margin-top:10px;min-height:16px}",
        "</style></head><body><div class=\"card\">",
        "<h3 style=\"margin-top:0\">First-Run Password Rotation Required</h3>",
        "<p style=\"font-size:12px;color:#94a3b8\">Minimum 8 characters, different from the bootstrap password. All previous sessions will be revoked.</p>",
        "<label>Current Bootstrap Password</label><div class=\"pw-wrap\"><input id=\"op\" type=\"password\" autocomplete=\"current-password\" placeholder=\"Current password\"/><button type=\"button\" class=\"eye\" data-target=\"op\" title=\"Show/Hide\">&#128065;</button></div>",
        "<label>New Password (8+ chars)</label><div class=\"pw-wrap\"><input id=\"np\" type=\"password\" autocomplete=\"new-password\" placeholder=\"Enter a different new password\"/><button type=\"button\" class=\"eye\" data-target=\"np\" title=\"Show/Hide\">&#128065;</button></div>",
        "<button id=\"btn-change\" class=\"pri\" type=\"button\">Update Password &amp; Continue</button><div id=\"err\"></div></div>",
        "<script src=\"/auth.js\" defer></script>",
        "</body></html>"
    ).to_string()
}

/// Pure-Rust FIPS 180-4 SHA-1 (used strictly for RFC 6455 `Sec-WebSocket-Accept` handshake).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6455_accept_vector_and_live_ws_broadcast() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        // Non-loopback bind without TLS must be rejected
        assert!(OfflineWsServer::start("0.0.0.0:0", "<html>NO</html>".to_string()).is_err());

        let srv = OfflineWsServer::start("127.0.0.1:0", "<html>OK</html>".to_string()).unwrap();
        let mut client = TcpStream::connect(srv.local_addr()).unwrap();
        client
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .unwrap();

        let mut hdr_buf = [0u8; 256];
        let n = client.read(&mut hdr_buf).unwrap();
        let hdr = String::from_utf8_lossy(&hdr_buf[..n]);
        assert!(hdr.contains("101 Switching Protocols"));
        assert!(hdr.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        thread::sleep(std::time::Duration::from_millis(20));
        srv.broadcast("{\"alert\":\"ok\"}");

        let mut frame_buf = [0u8; 64];
        let fn_bytes = client.read(&mut frame_buf).unwrap();
        assert_eq!(frame_buf[0], 0x81);
        assert_eq!(frame_buf[1], 14);
        assert_eq!(&frame_buf[2..fn_bytes], b"{\"alert\":\"ok\"}");
    }

    #[test]
    fn test_secured_hub_enforces_login_csp_tls_cookie_and_node_id_binding() {
        let (auth, boot_pw) = AuthEngine::bootstrap_new(100, unix_now());
        // Refuses non-loopback without tls_terminated
        assert!(
            OfflineWsServer::start_secured("0.0.0.0:0", "<html>NO</html>".to_string(), auth)
                .is_err()
        );

        let (auth2, boot_pw2) = AuthEngine::bootstrap_new(100, unix_now());
        let _ = boot_pw;
        let srv = OfflineWsServer::start_secured_with_tls(
            "127.0.0.1:0",
            "<html>SECRET</html>".to_string(),
            auth2,
            true,
        )
        .unwrap();

        // 1. Unauthenticated GET / redirects to /login with strict CSP (no unsafe-inline in script-src)
        let mut c1 = TcpStream::connect(srv.local_addr()).unwrap();
        c1.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).unwrap();
        assert!(r1.contains("302 Found"));
        assert!(r1.contains("script-src 'self';"));
        assert!(!r1.contains("script-src 'self' 'unsafe-inline'"));

        // 2. Login returns HttpOnly; SameSite=Strict; Path=/; Secure
        let body = format!("{{\"username\":\"admin\",\"password\":\"{boot_pw2}\"}}");
        let mut c3 = TcpStream::connect(srv.local_addr()).unwrap();
        c3.write_all(
            format!(
                "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .as_bytes(),
        )
        .unwrap();
        let mut r3 = String::new();
        c3.read_to_string(&mut r3).unwrap();
        assert!(r3.contains("200 OK"));
        assert!(r3.contains("HttpOnly; SameSite=Strict; Path=/; Secure"));
        assert!(r3.contains("\"must_change_password\":true"));

        // 3. Spoofed host_id in /api/ingest body rejected with 403 host_id_mismatch
        let spoof_body = "{\"kind\":\"metrics\",\"host_id\":\"victim-node\"}";
        let fake_sig = "00".repeat(64);
        let mut c4 = TcpStream::connect(srv.local_addr()).unwrap();
        c4.write_all(
            format!(
                "POST /api/ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Shield-Node-Id: attacker-node\r\nX-Shield-Timestamp: {}\r\nX-Shield-Nonce: abc\r\nX-Shield-Signature: {fake_sig}\r\nContent-Length: {}\r\n\r\n{}",
                unix_now(),
                spoof_body.len(),
                spoof_body
            )
            .as_bytes(),
        )
        .unwrap();
        let mut r4 = String::new();
        c4.read_to_string(&mut r4).unwrap();
        assert!(r4.contains("403 Forbidden"));
        assert!(r4.contains("host_id_mismatch"));

        // 4. HTTP-level logout revokes session cookie server-side (reusing old cookie returns 401)
        let cookie_val = r3
            .lines()
            .find(|l| l.starts_with("Set-Cookie: shield_session="))
            .and_then(|l| l.strip_prefix("Set-Cookie: shield_session="))
            .and_then(|l| l.split(';').next())
            .expect("session cookie");
        let csrf_val = extract_json_str(&r3, "csrf").expect("csrf token");
        let chg_body =
            format!("{{\"old_password\":\"{boot_pw2}\",\"new_password\":\"NewStrongPass#2026\"}}");
        let mut c5 = TcpStream::connect(srv.local_addr()).unwrap();
        c5.write_all(
            format!(
                "POST /api/change-password HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie_val}\r\nX-CSRF-Token: {csrf_val}\r\nContent-Length: {}\r\n\r\n{}",
                chg_body.len(),
                chg_body
            )
            .as_bytes(),
        )
        .unwrap();
        let mut r5 = String::new();
        c5.read_to_string(&mut r5).unwrap();
        assert!(r5.contains("200 OK"));

        // GET /api/me succeeds before logout
        let mut c6 = TcpStream::connect(srv.local_addr()).unwrap();
        c6.write_all(
            format!("GET /api/me HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie_val}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut r6 = String::new();
        c6.read_to_string(&mut r6).unwrap();
        assert!(r6.contains("200 OK"));

        // POST /api/logout revokes token server-side
        let mut c7 = TcpStream::connect(srv.local_addr()).unwrap();
        c7.write_all(
            format!("POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie_val}\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut r7 = String::new();
        c7.read_to_string(&mut r7).unwrap();
        assert!(r7.contains("200 OK"));

        // Reusing old cookie after logout MUST return 401 Unauthorized
        let mut c8 = TcpStream::connect(srv.local_addr()).unwrap();
        c8.write_all(
            format!("GET /api/me HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie_val}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut r8 = String::new();
        c8.read_to_string(&mut r8).unwrap();
        assert!(r8.contains("401 Unauthorized"));
    }

    #[test]
    fn test_login_and_logout_return_500_when_audit_persistence_fails() {
        let state_dir = std::env::temp_dir().join(format!(
            "shield_ws_persistence_{}_{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&state_dir);
        let (auth, bootstrap_password) =
            AuthEngine::load_or_bootstrap(&state_dir, 100, unix_now()).unwrap();
        let bootstrap_password = bootstrap_password.expect("first boot password");
        let server =
            OfflineWsServer::start_secured("127.0.0.1:0", "<html>SECRET</html>".to_string(), auth)
                .unwrap();
        let request = |raw: &str| {
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            stream.write_all(raw.as_bytes()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };
        let tmp_blocker = state_dir.join("auth_state.v1.tmp");
        std::fs::create_dir(&tmp_blocker).unwrap();

        let login_body =
            format!("{{\"username\":\"admin\",\"password\":\"{bootstrap_password}\"}}");
        let failed_login = request(&format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(failed_login.contains("500 Internal Server Error"));
        assert!(failed_login.contains("login_audit_persistence_failed"));
        {
            let auth = server.state.auth.as_ref().unwrap().lock().unwrap();
            assert!(!auth
                .audit_entries()
                .iter()
                .any(|entry| entry.contains("\"action\":\"LOGIN_OK\"")));
        }

        std::fs::remove_dir(&tmp_blocker).unwrap();
        let login = request(&format!(
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login.contains("200 OK"));
        let cookie = login
            .lines()
            .find(|line| line.starts_with("Set-Cookie: shield_session="))
            .and_then(|line| line.strip_prefix("Set-Cookie: shield_session="))
            .and_then(|value| value.split(';').next())
            .expect("session cookie");
        let csrf = extract_json_str(&login, "csrf").expect("csrf token");
        let change_body = format!(
            "{{\"old_password\":\"{bootstrap_password}\",\"new_password\":\"NewStrongPass#2026\"}}"
        );
        let changed = request(&format!(
            "POST /api/change-password HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            change_body.len(),
            change_body
        ));
        assert!(changed.contains("200 OK"));

        std::fs::create_dir(&tmp_blocker).unwrap();
        let failed_logout = request(&format!(
            "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie}\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(failed_logout.contains("500 Internal Server Error"));
        assert!(failed_logout.contains("logout_audit_persistence_failed"));
        let session_after_failure = request(&format!(
            "GET /api/me HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie}\r\n\r\n"
        ));
        assert!(session_after_failure.contains("200 OK"));

        std::fs::remove_dir(&tmp_blocker).unwrap();
        let logout = request(&format!(
            "POST /api/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie}\r\nContent-Length: 0\r\n\r\n"
        ));
        assert!(logout.contains("200 OK"));
        let session_after_logout = request(&format!(
            "GET /api/me HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: shield_session={cookie}\r\n\r\n"
        ));
        assert!(session_after_logout.contains("401 Unauthorized"));

        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
