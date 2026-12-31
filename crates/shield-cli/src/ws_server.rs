//! Zero-dependency local HTTP + RFC 6455 WebSocket server with optional `shield-auth`
//! (First-Run Forced Password Change, `HttpOnly; SameSite=Strict` sessions, CSRF, RBAC,
//! Security Headers, One-Time Node Enrollment, and Ed25519 Signed Ingest).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use shield_auth::{AuthEngine, AuthError, EnrollRequest, Role};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/brand/shield_prime_logo.png");
const SEC_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; frame-ancestors 'none'\r\n";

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

struct ServerState {
    clients: Mutex<Vec<TcpStream>>,
    latest_html: Mutex<String>,
    latest_metrics: Mutex<String>,
    latest_state: Mutex<String>,
    ingested_queue: Mutex<Vec<String>>,
    auth: Option<Mutex<AuthEngine>>,
}

/// Local loopback / LAN HTTP + WebSocket broadcaster with optional Zero-Trust Auth.
pub struct OfflineWsServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
}

impl OfflineWsServer {
    /// Starts an unauthenticated loopback server (for single-host local `127.0.0.1` mode).
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails.
    pub fn start(bind_addr: &str, initial_html: String) -> std::io::Result<Self> {
        Self::start_internal(bind_addr, initial_html, None)
    }

    /// Starts an authenticated server enforcing Login, Forced Password Change, RBAC,
    /// CSRF, One-Time Node Enrollment, and Ed25519 Signed Ingest.
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails.
    pub fn start_secured(
        bind_addr: &str,
        initial_html: String,
        auth: AuthEngine,
    ) -> std::io::Result<Self> {
        Self::start_internal(bind_addr, initial_html, Some(Mutex::new(auth)))
    }

    fn start_internal(
        bind_addr: &str,
        initial_html: String,
        auth: Option<Mutex<AuthEngine>>,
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
        });
        let bg = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&bg);
                thread::spawn(move || handle_connection(stream, &st));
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
    pub fn drain_ingested(&self) -> Vec<String> {
        if let Ok(mut g) = self.state.ingested_queue.lock() {
            std::mem::take(&mut *g)
        } else {
            Vec::new()
        }
    }

    pub fn broadcast(&self, text: &str) {
        let frame = encode_ws_text_frame(text);
        if let Ok(mut g) = self.state.clients.lock() {
            g.retain_mut(|stream| stream.write_all(&frame).is_ok() && stream.flush().is_ok());
        }
    }
}

fn handle_connection(mut stream: TcpStream, st: &Arc<ServerState>) {
    let peer_ip = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
        .min(1_048_576);
    let mut body_buf = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
        return;
    }
    let body_str = String::from_utf8_lossy(&body_buf).into_owned();
    let cookie_token = headers
        .get("cookie")
        .and_then(|c| extract_cookie(c, "shield_session"))
        .unwrap_or_default();
    let csrf_hdr = headers.get("x-csrf-token").map(String::as_str).unwrap_or("");
    let now = unix_now();

    // Public static logo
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
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.login(&user, &pass, &peer_ip, now) {
                Ok(sess) => {
                    let body = format!(
                        "{{\"ok\":true,\"must_change_password\":{},\"csrf\":\"{}\",\"role\":\"{}\"}}",
                        sess.must_change_password,
                        sess.csrf_token,
                        sess.role.as_str()
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Set-Cookie: shield_session={}; HttpOnly; SameSite=Strict; Path=/\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sess.token,
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(AuthError::LockedOut) => {
                    send_json(&mut stream, "429 Too Many Requests", "{\"error\":\"locked_out\"}");
                }
                Err(_) => {
                    send_json(&mut stream, "401 Unauthorized", "{\"error\":\"invalid_credentials\"}");
                }
            }
            return;
        }
        if request_line.starts_with("POST /api/change-password") {
            let old_pw = extract_json_str(&body_str, "old_password").unwrap_or_default();
            let new_pw = extract_json_str(&body_str, "new_password").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.change_password(&cookie_token, csrf_hdr, &old_pw, &new_pw, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::WeakPassword) => send_json(
                    &mut stream,
                    "400 Bad Request",
                    "{\"error\":\"Password must be at least 8 characters and different from the current password\"}",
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
            let pq_root = extract_json_str(&body_str, "pq_pub_root").and_then(|h| hex_decode_32(&h));
            let pq_seed = extract_json_str(&body_str, "pq_pub_seed").and_then(|h| hex_decode_32(&h));
            let (Some(ed_pub), Some(pq_root), Some(pq_seed)) = (ed_pub, pq_root, pq_seed) else {
                send_json(&mut stream, "400 Bad Request", "{\"error\":\"invalid_keys\"}");
                return;
            };
            let Ok(mut auth) = auth_mtx.lock() else { return };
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
                    &format!("{{\"ok\":true,\"host_id\":\"{}\",\"env_tag\":\"{}\"}}", node.host_id, node.env_tag),
                ),
                Err(_) => send_json(&mut stream, "401 Unauthorized", "{\"error\":\"invalid_invite\"}"),
            }
            return;
        }
        if request_line.starts_with("POST /api/ingest") {
            let node_id = headers.get("x-shield-node-id").map(String::as_str).unwrap_or("");
            let ts = headers
                .get("x-shield-timestamp")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let nonce = headers.get("x-shield-nonce").map(String::as_str).unwrap_or("");
            let sig = headers
                .get("x-shield-signature")
                .and_then(|h| hex_decode_64(h));
            let Some(sig) = sig else {
                send_json(&mut stream, "401 Unauthorized", "{\"error\":\"missing_signature\"}");
                return;
            };
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.verify_node_ingest(node_id, ts, nonce, &sig, &body_buf, now) {
                Ok(()) => {
                    if let Ok(mut q) = st.ingested_queue.lock() {
                        if q.len() < 4096 {
                            q.push(body_str);
                        }
                    }
                    send_json(&mut stream, "200 OK", "{\"ok\":true}");
                }
                Err(AuthError::NodeRevoked) => {
                    send_json(&mut stream, "403 Forbidden", "{\"error\":\"node_revoked\"}");
                }
                Err(e) => {
                    send_json(&mut stream, "401 Unauthorized", &format!("{{\"error\":\"{e:?}\"}}"));
                }
            }
            return;
        }

        // All remaining routes require a valid session with must_change_password == false
        let sess = {
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.validate_session(&cookie_token, now, false) {
                Ok(s) => s,
                Err(AuthError::PasswordChangeRequired) => {
                    if request_line.starts_with("GET / ") {
                        send_redirect(&mut stream, "/change-password");
                    } else {
                        send_json(&mut stream, "403 Forbidden", "{\"error\":\"password_change_required\"}");
                    }
                    return;
                }
                Err(_) => {
                    if request_line.starts_with("GET / ") {
                        send_redirect(&mut stream, "/login");
                    } else {
                        send_json(&mut stream, "401 Unauthorized", "{\"error\":\"unauthorized\"}");
                    }
                    return;
                }
            }
        };

        // Admin RBAC endpoints for User & Node management + Audit Log
        if request_line.starts_with("GET /api/me") {
            let body = format!(
                "{{\"username\":\"{}\",\"role\":\"{}\",\"csrf\":\"{}\"}}",
                sess.username,
                sess.role.as_str(),
                sess.csrf_token
            );
            send_json(&mut stream, "200 OK", &body);
            return;
        }
        if request_line.starts_with("POST /api/logout") {
            let resp = format!(
                "HTTP/1.1 200 OK\r\n{SEC_HEADERS}Set-Cookie: shield_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{{\"ok\":true}}"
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
                        "{{\"username\":\"{u}\",\"role\":\"{}\",\"must_change_password\":{mcp}}}",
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
                        n.host_id, n.hostname, n.env_tag, n.status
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
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.create_user(&sess.token, csrf_hdr, &uname, &pw, role, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::Forbidden) => send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}"),
                Err(e) => send_json(&mut stream, "400 Bad Request", &format!("{{\"error\":\"{e:?}\"}}")),
            }
            return;
        }
        if request_line.starts_with("POST /api/nodes/invite") {
            let tag = extract_json_str(&body_str, "env_tag").unwrap_or_else(|| "node".to_string());
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.create_node_invite(&sess.token, csrf_hdr, &tag, 600, now) {
                Ok(tok) => send_json(&mut stream, "200 OK", &format!("{{\"invite_token\":\"{tok}\"}}")),
                Err(AuthError::Forbidden) => send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}"),
                Err(e) => send_json(&mut stream, "400 Bad Request", &format!("{{\"error\":\"{e:?}\"}}")),
            }
            return;
        }
        if request_line.starts_with("POST /api/nodes/revoke") {
            let hid = extract_json_str(&body_str, "host_id").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.revoke_node(&sess.token, csrf_hdr, &hid, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::Forbidden) => send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}"),
                Err(e) => send_json(&mut stream, "400 Bad Request", &format!("{{\"error\":\"{e:?}\"}}")),
            }
            return;
        }
        if request_line.starts_with("POST /api/nodes/reactivate") {
            let hid = extract_json_str(&body_str, "host_id").unwrap_or_default();
            let Ok(mut auth) = auth_mtx.lock() else { return };
            match auth.reactivate_node(&sess.token, csrf_hdr, &hid, now) {
                Ok(()) => send_json(&mut stream, "200 OK", "{\"ok\":true}"),
                Err(AuthError::Forbidden) => send_json(&mut stream, "403 Forbidden", "{\"error\":\"forbidden\"}"),
                Err(e) => send_json(&mut stream, "400 Bad Request", &format!("{{\"error\":\"{e:?}\"}}")),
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
    } else if request_line.starts_with("POST /api/ingest") {
        if !body_str.is_empty() {
            if let Ok(mut q) = st.ingested_queue.lock() {
                if q.len() < 4096 {
                    q.push(body_str);
                }
            }
        }
        send_json(&mut stream, "200 OK", "{\"ok\":true}");
        return;
    }

    if request_line.starts_with("GET /ws") {
        if let Some(key) = headers.get("sec-websocket-key") {
            let accept = compute_ws_accept(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(resp.as_bytes()).is_ok() && stream.flush().is_ok() {
                if let Ok(mut g) = st.clients.lock() {
                    g.push(stream);
                }
            }
        }
        return;
    }

    if request_line.starts_with("GET /metrics") {
        let body = st.latest_metrics.lock().map(|g| g.clone()).unwrap_or_default();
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
        let body = st.latest_state.lock().map(|g| g.clone()).unwrap_or_else(|_| "{}".to_string());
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
        "<label>Username</label><input id=\"u\" value=\"admin\"/>",
        "<label>Password</label><div class=\"pw-wrap\"><input id=\"p\" type=\"password\"/><button type=\"button\" class=\"eye\" onclick=\"togglePw('p',this)\" title=\"Show/Hide\">&#128065;</button></div>",
        "<button class=\"pri\" onclick=\"doLogin()\">Sign In</button><div id=\"err\"></div></div>",
        "<script>function togglePw(id,b){var el=document.getElementById(id);el.type=el.type==='password'?'text':'password';b.style.color=el.type==='text'?'#22d3ee':'#94a3b8';}",
        "async function doLogin(){var r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u.value,password:p.value})});var d=await r.json();if(d.ok){sessionStorage.setItem('csrf',d.csrf);location.href=d.must_change_password?'/change-password':'/';}else{err.textContent='Login failed: '+(d.error||r.status);}}</script>",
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
        "<label>Current Bootstrap Password</label><div class=\"pw-wrap\"><input id=\"op\" type=\"password\" autocomplete=\"current-password\" placeholder=\"Current password\"/><button type=\"button\" class=\"eye\" onclick=\"togglePw('op',this)\" title=\"Show/Hide\">&#128065;</button></div>",
        "<label>New Password (8+ chars)</label><div class=\"pw-wrap\"><input id=\"np\" type=\"password\" autocomplete=\"new-password\" placeholder=\"Enter a different new password\"/><button type=\"button\" class=\"eye\" onclick=\"togglePw('np',this)\" title=\"Show/Hide\">&#128065;</button></div>",
        "<button class=\"pri\" onclick=\"doChange()\">Update Password &amp; Continue</button><div id=\"err\"></div></div>",
        "<script>function togglePw(id,b){var el=document.getElementById(id);el.type=el.type==='password'?'text':'password';b.style.color=el.type==='text'?'#22d3ee':'#94a3b8';}",
        "async function doChange(){if(np.value.length<8){err.textContent='New password must be at least 8 characters.';return;}if(np.value===op.value){err.textContent='New password must differ from the bootstrap password.';return;}var r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':sessionStorage.getItem('csrf')||''},body:JSON.stringify({old_password:op.value,new_password:np.value})});var d=await r.json();if(d.ok){location.href='/';}else{err.textContent='Error: '+(d.error||r.status);}}</script>",
        "</body></html>"
    ).to_string()
}

/// Pure-Rust FIPS 180-4 SHA-1 (used strictly for RFC 6455 `Sec-WebSocket-Accept` handshake).
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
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
        out.push(if chunk.len() > 1 { TBL[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[(n & 63) as usize] as char } else { '=' });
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
    fn test_secured_hub_enforces_login_and_forced_password_change() {
        let (auth, boot_pw) = AuthEngine::bootstrap_new(1000, unix_now());
        let srv = OfflineWsServer::start_secured("127.0.0.1:0", "<html>SECRET</html>".to_string(), auth).unwrap();

        // 1. Unauthenticated GET / redirects to /login
        let mut c1 = TcpStream::connect(srv.local_addr()).unwrap();
        c1.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).unwrap();
        assert!(r1.contains("302 Found"));
        assert!(r1.contains("Location: /login"));

        // 2. Unauthenticated /api/state returns 401
        let mut c2 = TcpStream::connect(srv.local_addr()).unwrap();
        c2.write_all(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).unwrap();
        assert!(r2.contains("401 Unauthorized"));

        // 3. Login with bootstrap password succeeds & returns must_change_password=true
        let body = format!("{{\"username\":\"admin\",\"password\":\"{boot_pw}\"}}");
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
        assert!(r3.contains("HttpOnly; SameSite=Strict"));
        assert!(r3.contains("\"must_change_password\":true"));
    }
}
