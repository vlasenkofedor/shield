//! Zero-dependency local HTTP + RFC 6455 WebSocket server for offline air-gapped dashboards.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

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
    frame.push(0x81); // FIN + Text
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

/// Local loopback HTTP + WebSocket broadcaster (`127.0.0.1`).
pub struct OfflineWsServer {
    addr: SocketAddr,
    clients: Arc<Mutex<Vec<TcpStream>>>,
    latest_html: Arc<Mutex<String>>,
}

impl OfflineWsServer {
    /// Starts listening on `bind_addr` (e.g. `127.0.0.1:8787` or `127.0.0.1:0`).
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails.
    pub fn start(bind_addr: &str, initial_html: String) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        let clients: Arc<Mutex<Vec<TcpStream>>> = Arc::new(Mutex::new(Vec::new()));
        let latest_html = Arc::new(Mutex::new(initial_html));
        let clients_bg = Arc::clone(&clients);
        let html_bg = Arc::clone(&latest_html);

        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let c_ref = Arc::clone(&clients_bg);
                let h_ref = Arc::clone(&html_bg);
                thread::spawn(move || handle_connection(stream, &c_ref, &h_ref));
            }
        });

        Ok(Self {
            addr,
            clients,
            latest_html,
        })
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Updates the cached offline HTML dashboard served at `GET /`.
    pub fn set_html(&self, html: String) {
        if let Ok(mut guard) = self.latest_html.lock() {
            *guard = html;
        }
    }

    /// Broadcasts a text payload (e.g. `ECS 8.11` JSON) to all connected WebSocket clients.
    pub fn broadcast(&self, text: &str) {
        let frame = encode_ws_text_frame(text);
        if let Ok(mut guard) = self.clients.lock() {
            guard.retain_mut(|stream| stream.write_all(&frame).is_ok() && stream.flush().is_ok());
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    clients: &Arc<Mutex<Vec<TcpStream>>>,
    latest_html: &Arc<Mutex<String>>,
) {
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }

    let mut ws_key = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(v.trim().to_string());
            }
        }
    }

    if request_line.starts_with("GET /ws") {
        if let Some(key) = ws_key {
            let accept = compute_ws_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(resp.as_bytes()).is_ok() && stream.flush().is_ok() {
                if let Ok(mut guard) = clients.lock() {
                    guard.push(stream);
                }
            }
        }
        return;
    }

    let body = latest_html
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "<html><body>SHIELD-Prime</body></html>".to_string());
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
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
    use std::io::Read;

    #[test]
    fn test_rfc6455_accept_vector_and_live_ws_broadcast() {
        // RFC 6455 Section 1.3 official test vector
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

        // Broadcast a live alert frame
        thread::sleep(std::time::Duration::from_millis(20));
        srv.broadcast("{\"alert\":\"ok\"}");

        let mut frame_buf = [0u8; 64];
        let fn_bytes = client.read(&mut frame_buf).unwrap();
        assert_eq!(frame_buf[0], 0x81);
        assert_eq!(frame_buf[1], 14);
        assert_eq!(&frame_buf[2..fn_bytes], b"{\"alert\":\"ok\"}");
    }
}
