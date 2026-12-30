// Vertical Slice: Offline ECS 8.11 validation & loopback WebSocket stream client

export type Result<T, E = string> = { ok: true; value: T } | { ok: false; error: E };

export interface EcsAlert {
  id: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  riskScore: number;
  confidence: number;
  novelty: number;
  evidenceQuality: number;
  telemetryGap: boolean;
  techniques: string[];
  message: string;
  receivedAt: string;
}

const VALID_SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);

/** Validates an incoming ECS 8.11 JSON payload from the local Rust WebSocket server. */
export function parseEcsAlert(rawJson: string): Result<EcsAlert, string> {
  try {
    const obj = JSON.parse(rawJson) as Record<string, unknown>;
    const ev = obj.event as Record<string, unknown> | undefined;
    const sh = obj.shield as Record<string, unknown> | undefined;
    const th = obj.threat as Record<string, unknown> | undefined;
    const tech = th?.technique as Record<string, unknown> | undefined;

    if (!ev || typeof ev.id !== 'string' || !sh) {
      return { ok: false, error: 'Missing required ECS event/shield fields' };
    }
    const sevNum = typeof ev.severity === 'number' ? ev.severity : 1;
    const sevStr =
      sevNum >= 10
        ? 'critical'
        : sevNum >= 8
          ? 'high'
          : sevNum >= 5
            ? 'medium'
            : sevNum >= 3
              ? 'low'
              : 'info';

    return {
      ok: true,
      value: {
        id: ev.id,
        severity: VALID_SEVERITIES.has(sevStr) ? sevStr : 'info',
        riskScore: typeof ev.risk_score === 'number' ? ev.risk_score : 0,
        confidence: typeof sh.confidence === 'number' ? sh.confidence : 0,
        novelty: typeof sh.novelty === 'number' ? sh.novelty : 0,
        evidenceQuality: typeof sh.evidence_quality === 'number' ? sh.evidence_quality : 1,
        telemetryGap: Boolean(sh.telemetry_gap),
        techniques: Array.isArray(tech?.id) ? tech.id.map(String) : [],
        message: typeof obj.message === 'string' ? obj.message : '',
        receivedAt: new Date().toLocaleTimeString(),
      },
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Invalid JSON' };
  }
}

export interface WsStreamHandle {
  close: () => void;
}

/** Connects to the local offline Rust RFC 6455 WebSocket server (`127.0.0.1`). */
export function connectLocalSocStream(
  url: string,
  onAlert: (alert: EcsAlert) => void,
  onStatus: (connected: boolean) => void,
): WsStreamHandle {
  let closed = false;
  let ws: WebSocket | null = null;

  const dial = () => {
    if (closed) return;
    ws = new WebSocket(url);
    ws.onopen = () => onStatus(true);
    ws.onclose = () => {
      onStatus(false);
      if (!closed) setTimeout(dial, 1500);
    };
    ws.onerror = () => ws?.close();
    ws.onmessage = (ev) => {
      const parsed = parseEcsAlert(String(ev.data));
      if (parsed.ok) onAlert(parsed.value);
    };
  };

  dial();
  return {
    close: () => {
      closed = true;
      ws?.close();
    },
  };
}
