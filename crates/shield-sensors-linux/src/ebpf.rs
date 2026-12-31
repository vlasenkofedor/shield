use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use aya::maps::{Array, MapData, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;

use crate::SensorEvent;

const BPF_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/shield_probe.bpf.o"));
const EVENT_SIZE: usize = 48;
const CHANNEL_CAPACITY: usize = 4096;

/// Active CO-RE tracepoint probe with a bounded userspace delivery queue.
///
/// The caller must opt in explicitly. Loading fails with a diagnostic if kernel
/// BTF, tracepoints, ring buffers, or the required BPF capabilities are absent.
pub struct EbpfProbe {
    _ebpf: Ebpf,
    receiver: Receiver<SensorEvent>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl EbpfProbe {
    /// Loads and attaches the embedded CO-RE object, then starts draining its ring buffer.
    pub fn load() -> Result<Self, String> {
        if !std::path::Path::new("/sys/kernel/btf/vmlinux").is_file() {
            return Err(
                "kernel BTF is unavailable at /sys/kernel/btf/vmlinux; install/enable kernel BTF or use polling mode without --ebpf".into(),
            );
        }

        let mut ebpf = Ebpf::load(BPF_OBJECT).map_err(|error| {
            format!(
                "could not load CO-RE object (check Linux >= 5.8, BTF, and CAP_BPF/CAP_PERFMON or root): {error}"
            )
        })?;
        attach_tracepoint(&mut ebpf, "handle_exec", "sched", "sched_process_exec")?;
        attach_tracepoint(&mut ebpf, "handle_ptrace", "syscalls", "sys_enter_ptrace")?;
        attach_tracepoint(&mut ebpf, "handle_connect", "syscalls", "sys_enter_connect")?;

        let ring_map = ebpf
            .take_map("events")
            .ok_or_else(|| "CO-RE object is missing the events ring buffer map".to_string())?;
        let ring = RingBuf::try_from(ring_map)
            .map_err(|error| format!("could not open eBPF events ring buffer: {error}"))?;
        let counter_map = ebpf
            .take_map("dropped_counter")
            .ok_or_else(|| "CO-RE object is missing the dropped_counter map".to_string())?;
        let counter = Array::<MapData, u64>::try_from(counter_map)
            .map_err(|error| format!("could not open eBPF drop counter: {error}"))?;

        let (sender, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("shield-ebpf-ringbuf".into())
            .spawn(move || drain_ring(ring, counter, sender, worker_stop))
            .map_err(|error| format!("could not start eBPF ring-buffer reader: {error}"))?;

        Ok(Self {
            _ebpf: ebpf,
            receiver,
            stop,
            worker: Some(worker),
        })
    }

    /// Returns all events currently queued for the monitoring loop.
    pub fn drain_events(&self) -> Vec<SensorEvent> {
        self.receiver.try_iter().collect()
    }
}

impl Drop for EbpfProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn attach_tracepoint(
    ebpf: &mut Ebpf,
    program_name: &str,
    category: &str,
    tracepoint: &str,
) -> Result<(), String> {
    let program = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("CO-RE object is missing program {program_name}"))?;
    let program: &mut TracePoint = program
        .try_into()
        .map_err(|error| format!("{program_name} is not a tracepoint program: {error}"))?;
    program
        .load()
        .map_err(|error| format!("could not load {program_name}: {error}"))?;
    program
        .attach(category, tracepoint)
        .map_err(|error| format!("could not attach {category}/{tracepoint}: {error}"))?;
    Ok(())
}

fn drain_ring(
    mut ring: RingBuf<MapData>,
    counter: Array<MapData, u64>,
    sender: SyncSender<SensorEvent>,
    stop: Arc<AtomicBool>,
) {
    let mut kernel_drops_reported = 0u64;
    let mut userspace_drops_pending = 0u64;
    let fd = ring.as_raw_fd();

    while !stop.load(Ordering::Acquire) {
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // RingBuf::next is nonblocking; this wait keeps the reader responsive
        // without busy-spinning when the host is idle.
        let result = unsafe { libc::poll(&mut poll_fd, 1, 250) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if userspace_drops_pending > 0 {
            match sender.try_send(SensorEvent::TelemetryGap {
                dropped_count: userspace_drops_pending,
                reason: "ebpf_userspace_queue_overflow",
            }) {
                Ok(()) => userspace_drops_pending = 0,
                Err(TrySendError::Full(_)) => {}
                Err(TrySendError::Disconnected(_)) => break,
            }
        }

        while let Some(bytes) = ring.next() {
            let Some(event) = decode_event(bytes.as_ref()) else {
                userspace_drops_pending = userspace_drops_pending.saturating_add(1);
                continue;
            };
            match sender.try_send(event) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    userspace_drops_pending = userspace_drops_pending.saturating_add(1)
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        }

        if let Ok(total_drops) = counter.get(&0, 0) {
            let newly_dropped = total_drops.saturating_sub(kernel_drops_reported);
            if newly_dropped > 0 {
                kernel_drops_reported = total_drops;
                if sender
                    .try_send(SensorEvent::TelemetryGap {
                        dropped_count: newly_dropped,
                        reason: "ebpf_kernel_ringbuf_full",
                    })
                    .is_err()
                {
                    userspace_drops_pending = userspace_drops_pending.saturating_add(newly_dropped);
                }
            }
        }
    }
}

fn decode_event(bytes: &[u8]) -> Option<SensorEvent> {
    if bytes.len() != EVENT_SIZE {
        return None;
    }
    let timestamp_ns = u64::from_ne_bytes(bytes[0..8].try_into().ok()?);
    let pid = u32::from_ne_bytes(bytes[8..12].try_into().ok()?);
    let ppid = u32::from_ne_bytes(bytes[12..16].try_into().ok()?);
    let uid = u32::from_ne_bytes(bytes[16..20].try_into().ok()?);
    let euid = u32::from_ne_bytes(bytes[20..24].try_into().ok()?);
    let event_type = u16::from_ne_bytes(bytes[24..26].try_into().ok()?);
    let dst_port = u16::from_ne_bytes(bytes[26..28].try_into().ok()?);
    let dst_ip: [u8; 4] = bytes[28..32].try_into().ok()?;
    let comm_bytes = &bytes[32..48];
    let comm_end = comm_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(comm_bytes.len());
    let comm = String::from_utf8_lossy(&comm_bytes[..comm_end]).into_owned();

    match event_type {
        1 => Some(SensorEvent::ProcessExec {
            pid,
            ppid,
            uid,
            euid,
            comm,
            exe_path: String::new(),
            timestamp_ns,
        }),
        2 => Some(SensorEvent::NetworkConnect {
            pid,
            ppid,
            uid,
            euid,
            comm,
            dst_ip,
            dst_port,
            timestamp_ns,
        }),
        3 => Some(SensorEvent::ProcessPtrace {
            pid,
            ppid,
            uid,
            euid,
            comm,
            timestamp_ns,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_connect_event_and_rejects_wrong_record_size() {
        let mut bytes = [0u8; EVENT_SIZE];
        bytes[0..8].copy_from_slice(&123u64.to_ne_bytes());
        bytes[8..12].copy_from_slice(&44u32.to_ne_bytes());
        bytes[12..16].copy_from_slice(&7u32.to_ne_bytes());
        bytes[16..20].copy_from_slice(&1000u32.to_ne_bytes());
        bytes[20..24].copy_from_slice(&1000u32.to_ne_bytes());
        bytes[24..26].copy_from_slice(&2u16.to_ne_bytes());
        bytes[26..28].copy_from_slice(&4444u16.to_ne_bytes());
        bytes[28..32].copy_from_slice(&[127, 0, 0, 1]);
        bytes[32..37].copy_from_slice(b"curl\0");

        assert!(matches!(
            decode_event(&bytes),
            Some(SensorEvent::NetworkConnect {
                pid: 44,
                ppid: 7,
                uid: 1000,
                dst_ip: [127, 0, 0, 1],
                dst_port: 4444,
                ref comm,
                ..
            }) if comm == "curl"
        ));
        assert!(decode_event(&bytes[..EVENT_SIZE - 1]).is_none());
    }

    #[test]
    fn embedded_core_object_is_aligned_and_parseable() {
        assert_eq!(BPF_OBJECT.as_ptr() as usize % 8, 0);
        if let Err(err) = Ebpf::load(BPF_OBJECT) {
            assert!(
                !matches!(err, aya::EbpfError::ParseError(_)),
                "embedded CO-RE ELF failed to parse: {err:?}"
            );
        }
    }
}
