import net from 'node:net';
import { performance } from 'node:perf_hooks';
import type {
  Asset,
  ItsmWorkspaceState,
  MonitoringEvent,
  ReachabilityProbeResult,
  ReachabilityProbeType,
} from '../src/types/itsm.ts';
import { buildDefaultMonitoringConfig } from '../src/utils/monitoring.ts';
import { ingestMonitoringAlertInState } from './domainActions.ts';

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata',
  '100.100.100.200',
]);

const VALID_HOST_REGEX = /^[a-zA-Z0-9.-]+$/;

export interface ProbeRequestInput {
  assetId?: string;
  assetTag?: string;
  probeType: ReachabilityProbeType;
  host: string;
  port: number;
  httpPath?: string;
  timeoutMs?: number;
  latencyWarningMs?: number;
}

export function sanitizeProbeInput(raw: Partial<ProbeRequestInput>): {
  ok: boolean;
  error?: string;
  normalized?: ProbeRequestInput;
} {
  const probeType: ReachabilityProbeType =
    raw.probeType === 'http' || raw.probeType === 'https' || raw.probeType === 'tcp'
      ? raw.probeType
      : 'tcp';

  let host = typeof raw.host === 'string' ? raw.host.trim() : '';
  // Strip scheme or CIDR if user pasted from IP/endpoint field
  if (host.startsWith('http://') || host.startsWith('https://')) {
    try {
      const parsed = new URL(host);
      host = parsed.hostname;
    } catch {
      return { ok: false, error: 'Hostname ou URL de destino inválida.' };
    }
  }
  host = host.split('/')[0].split(':')[0].trim();

  if (!host || host.length > 253 || !VALID_HOST_REGEX.test(host)) {
    return {
      ok: false,
      error: 'Informe um endereço IP ou hostname válido (sem espaços ou caracteres especiais).',
    };
  }

  if (BLOCKED_METADATA_HOSTS.has(host.toLowerCase())) {
    return {
      ok: false,
      error: 'Endereço reservado de metadados não é permitido para sondagem.',
    };
  }

  const defaultPort = probeType === 'https' ? 443 : probeType === 'http' ? 80 : 443;
  const port = Number.isFinite(Number(raw.port)) ? Math.trunc(Number(raw.port)) : defaultPort;
  if (port < 1 || port > 65535) {
    return { ok: false, error: 'Porta TCP/HTTP deve estar entre 1 e 65535.' };
  }

  const rawPath = typeof raw.httpPath === 'string' ? raw.httpPath.trim() : '/';
  const httpPath = rawPath.startsWith('/') ? rawPath.slice(0, 256) : `/${rawPath.slice(0, 255)}`;
  if (/[\r\n]/.test(httpPath)) {
    return { ok: false, error: 'Caminho HTTP inválido.' };
  }

  const rawTimeout = Number(raw.timeoutMs ?? 2500);
  const timeoutMs = Number.isFinite(rawTimeout)
    ? Math.min(8000, Math.max(400, Math.trunc(rawTimeout)))
    : 2500;

  const latencyWarningMs =
    typeof raw.latencyWarningMs === 'number' && raw.latencyWarningMs > 0
      ? raw.latencyWarningMs
      : 150;

  return {
    ok: true,
    normalized: {
      assetId: typeof raw.assetId === 'string' ? raw.assetId.trim() : undefined,
      assetTag: typeof raw.assetTag === 'string' ? raw.assetTag.trim() : undefined,
      probeType,
      host,
      port,
      httpPath,
      timeoutMs,
      latencyWarningMs,
    },
  };
}

function runTcpSocketProbe(
  host: string,
  port: number,
  timeoutMs: number,
  latencyWarningMs: number
): Promise<Omit<ReachabilityProbeResult, 'id' | 'assetId' | 'assetTag' | 'checkedAt'>> {
  return new Promise((resolve) => {
    const started = performance.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (
      result: Omit<ReachabilityProbeResult, 'id' | 'assetId' | 'assetTag' | 'checkedAt'>
    ) => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      finish({
        probeType: 'tcp',
        targetHost: host,
        targetPort: port,
        reachable: true,
        status: latencyMs >= latencyWarningMs ? 'degraded' : 'online',
        latencyMs,
      });
    });

    socket.once('timeout', () => {
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      finish({
        probeType: 'tcp',
        targetHost: host,
        targetPort: port,
        reachable: false,
        status: 'unreachable',
        latencyMs,
        errorCode: 'ETIMEDOUT',
        errorMessage: `Timeout após ${timeoutMs} ms aguardando handshake TCP em ${host}:${port}.`,
      });
    });

    socket.once('error', (err: NodeJS.ErrnoException) => {
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      const code = err.code || 'ERR_TCP_CONNECT';
      const detailMap: Record<string, string> = {
        ECONNREFUSED: `Conexão recusada na porta TCP ${port} de ${host}.`,
        ENOTFOUND: `Falha de resolução DNS para ${host}.`,
        EHOSTUNREACH: `Rota de rede inacessível até ${host}.`,
        ENETUNREACH: `Rede de destino inalcançável a partir deste servidor.`,
        ETIMEDOUT: `Tempo limite esgotado ao conectar em ${host}:${port}.`,
      };
      finish({
        probeType: 'tcp',
        targetHost: host,
        targetPort: port,
        reachable: false,
        status: 'unreachable',
        latencyMs,
        errorCode: code,
        errorMessage: detailMap[code] || err.message || 'Falha de conexão TCP.',
      });
    });

    try {
      socket.connect({ host, port });
    } catch (err) {
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      finish({
        probeType: 'tcp',
        targetHost: host,
        targetPort: port,
        reachable: false,
        status: 'unreachable',
        latencyMs,
        errorCode: 'ERR_CONNECT_INIT',
        errorMessage: err instanceof Error ? err.message : 'Erro ao iniciar socket TCP.',
      });
    }
  });
}

async function runHttpEndpointProbe(
  probeType: 'http' | 'https',
  host: string,
  port: number,
  httpPath: string,
  timeoutMs: number,
  latencyWarningMs: number
): Promise<Omit<ReachabilityProbeResult, 'id' | 'assetId' | 'assetTag' | 'checkedAt'>> {
  const started = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const omitPort =
    (probeType === 'http' && port === 80) || (probeType === 'https' && port === 443);
  const url = `${probeType}://${host}${omitPort ? '' : `:${port}`}${httpPath}`;

  try {
    const resp = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'Vertice-ITSM-Prober/1.0',
      },
    });
    const latencyMs = Math.max(1, Math.round(performance.now() - started));
    const degraded = resp.status >= 500 || latencyMs >= latencyWarningMs;
    return {
      probeType,
      targetHost: host,
      targetPort: port,
      httpPath,
      reachable: true,
      status: degraded ? 'degraded' : 'online',
      latencyMs,
      httpStatusCode: resp.status,
    };
  } catch (err) {
    const latencyMs = Math.max(1, Math.round(performance.now() - started));
    const anyErr = err as { name?: string; code?: string; cause?: { code?: string }; message?: string };
    const isAbort = anyErr?.name === 'AbortError';
    const errorCode = isAbort
      ? 'ETIMEDOUT'
      : anyErr?.cause?.code || anyErr?.code || 'ERR_HTTP_PROBE';
    return {
      probeType,
      targetHost: host,
      targetPort: port,
      httpPath,
      reachable: false,
      status: 'unreachable',
      latencyMs,
      errorCode,
      errorMessage: isAbort
        ? `Timeout HTTP(S) após ${timeoutMs} ms em ${url}.`
        : anyErr?.message || `Falha ao consultar ${url}.`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function executeReachabilityProbe(
  input: ProbeRequestInput
): Promise<ReachabilityProbeResult> {
  const checkedAt = new Date().toISOString();
  const id = `probe-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
  const timeoutMs = input.timeoutMs ?? 2500;
  const latencyWarningMs = input.latencyWarningMs ?? 150;

  const outcome =
    input.probeType === 'tcp'
      ? await runTcpSocketProbe(input.host, input.port, timeoutMs, latencyWarningMs)
      : await runHttpEndpointProbe(
          input.probeType,
          input.host,
          input.port,
          input.httpPath || '/',
          timeoutMs,
          latencyWarningMs
        );

  return {
    id,
    assetId: input.assetId || 'custom-target',
    assetTag: input.assetTag || `${input.host}:${input.port}`,
    checkedAt,
    ...outcome,
  };
}

export function applyProbeResultsToWorkspace(
  state: ItsmWorkspaceState,
  results: ReachabilityProbeResult[],
  options?: { autoCreateIncidentOnUnreachable?: boolean }
): {
  nextState: ItsmWorkspaceState;
  eventsAdded: MonitoringEvent[];
  incidentsCreated: string[];
} {
  let working = state;
  const eventsAdded: MonitoringEvent[] = [];
  const incidentsCreated: string[] = [];

  for (const probe of results) {
    const targetAsset = working.assets.find((a) => a.id === probe.assetId);
    if (!targetAsset) continue;

    if (!probe.reachable) {
      if (options?.autoCreateIncidentOnUnreachable) {
        const ingest = ingestMonitoringAlertInState(working, {
          source: 'Sonda TCP/HTTP',
          assetIdOrTag: targetAsset.id,
          metricName: `reachability_${probe.probeType}_${probe.targetPort}`,
          metricValue: `${probe.errorCode || 'UNREACHABLE'} (${probe.latencyMs} ms)`,
          severity: 'critical',
          message:
            probe.errorMessage ||
            `Sonda ${probe.probeType.toUpperCase()} em ${probe.targetHost}:${probe.targetPort} sem resposta.`,
          autoCreateIncident: true,
        });
        if (ingest.ok && ingest.nextState) {
          working = ingest.nextState;
          if (ingest.event) eventsAdded.push(ingest.event);
          if (ingest.createdTicket) {
            probe.triggeredIncidentCode = ingest.createdTicket.code;
            incidentsCreated.push(ingest.createdTicket.code);
          }
        }
      } else {
        const evt: MonitoringEvent = {
          id: `mon-probe-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
          source: 'Sonda TCP/HTTP',
          assetId: targetAsset.id,
          assetTag: targetAsset.tag,
          metricName: `reachability_${probe.probeType}_${probe.targetPort}`,
          metricValue: `${probe.errorCode || 'UNREACHABLE'} (${probe.latencyMs} ms)`,
          severity: 'warning',
          message:
            probe.errorMessage ||
            `Sonda ${probe.probeType.toUpperCase()} em ${probe.targetHost}:${probe.targetPort} não alcançada.`,
          receivedAt: probe.checkedAt,
          linkedTicketId: null,
          blastRadiusCount: 0,
        };
        eventsAdded.push(evt);
        working = {
          ...working,
          monitoringEvents: [evt, ...working.monitoringEvents].slice(0, 60),
        };
      }
    }

    working = {
      ...working,
      assets: working.assets.map((a) =>
        a.id === targetAsset.id
          ? {
              ...a,
              latencyMs: probe.latencyMs,
              lastTelemetryAt: probe.checkedAt,
              telemetrySource: `Sonda ${probe.probeType.toUpperCase()}`,
              lastProbeResult: probe,
            }
          : a
      ),
    };
  }

  return {
    nextState: working,
    eventsAdded,
    incidentsCreated,
  };
}

export function buildAssetProbeInput(asset: Asset, timeoutMs = 2000): ProbeRequestInput {
  const cfg = asset.monitoringConfig ?? buildDefaultMonitoringConfig(asset);
  return {
    assetId: asset.id,
    assetTag: asset.tag,
    probeType: cfg.probeType,
    host: cfg.targetHost,
    port: cfg.targetPort,
    httpPath: cfg.httpPath || '/',
    timeoutMs,
    latencyWarningMs: cfg.thresholds.latencyWarningMs,
  };
}
