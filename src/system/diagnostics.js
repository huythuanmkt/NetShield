'use strict';

const dgram = require('dgram');
const dnsPacket = require('dns-packet');
const { UPSTREAM_PRESETS } = require('../dns/blocklistSources');

function probeUdpLatency(ip, port = 53, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const sock = dgram.createSocket('udp4');
    let settled = false;

    const finish = (ok, error = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        // ignore
      }
      resolve({
        ok,
        latencyMs: ok ? Math.max(1, Date.now() - start) : null,
        error,
      });
    };

    const timer = setTimeout(() => finish(false, 'Timeout'), timeoutMs);
    sock.once('error', (err) => finish(false, err.message));
    sock.once('message', () => finish(true));

    const queryBuf = dnsPacket.encode({
      id: Math.floor(Math.random() * 65535),
      type: 'query',
      flags: dnsPacket.RECURSION_DESIRED,
      questions: [{ type: 'A', class: 'IN', name: 'example.com' }],
    });

    sock.send(queryBuf, port, ip, (err) => {
      if (err) finish(false, err.message);
    });
  });
}

async function benchmarkUpstreams() {
  const presets = Object.values(UPSTREAM_PRESETS);
  const results = await Promise.all(
    presets.map(async (preset) => {
      // Run 2 probes and take the faster one to smooth cold jitter
      const p1 = await probeUdpLatency(preset.primary, 53, 2000);
      const p2 = p1.ok ? await probeUdpLatency(preset.primary, 53, 2000) : p1;
      const ok = p1.ok || p2.ok;
      const latencyMs = p1.ok && p2.ok
        ? Math.min(p1.latencyMs, p2.latencyMs)
        : (p1.ok ? p1.latencyMs : p2.latencyMs);

      return {
        id: preset.id,
        name: preset.name,
        ip: preset.primary,
        ok,
        latencyMs,
        error: ok ? null : (p1.error || 'Không phản hồi'),
      };
    })
  );

  results.sort((a, b) => {
    if (a.ok && !b.ok) return -1;
    if (!a.ok && b.ok) return 1;
    if (!a.ok && !b.ok) return 0;
    return a.latencyMs - b.latencyMs;
  });

  const fastest = results.find((r) => r.ok) || null;
  return {
    checkedAt: new Date().toISOString(),
    results,
    fastest,
  };
}

async function runFullDiagnostics({ dnsServer, networkInfo, systemDnsApplied }) {
  const bench = await benchmarkUpstreams();
  const localCheck = dnsServer && dnsServer.running
    ? await probeUdpLatency('127.0.0.1', dnsServer.port, 1500)
    : { ok: false, latencyMs: null, error: 'Máy chủ DNS chưa chạy' };

  const checks = [
    {
      id: 'dns-server',
      label: 'Máy chủ DNS nội bộ',
      ok: Boolean(dnsServer && dnsServer.running && localCheck.ok),
      detail: dnsServer && dnsServer.running
        ? `Đang chạy tại ${dnsServer.bindHost}:${dnsServer.port} (phản hồi ${localCheck.latencyMs ?? '—'} ms)`
        : 'Máy chủ DNS chưa khởi động',
    },
    {
      id: 'admin',
      label: 'Quyền Quản trị Windows (Admin)',
      ok: Boolean(networkInfo && networkInfo.isAdmin),
      detail: networkInfo && networkInfo.isAdmin
        ? 'Đầy đủ quyền đổi DNS & Firewall'
        : 'Đang chạy quyền thường — một số tính năng hệ thống bị giới hạn',
    },
    {
      id: 'win-dns',
      label: 'Định tuyến DNS máy tính',
      ok: Boolean(systemDnsApplied || (networkInfo && networkInfo.primaryAdapter && networkInfo.primaryAdapter.isPointingToLocal)),
      detail: systemDnsApplied || (networkInfo && networkInfo.primaryAdapter && networkInfo.primaryAdapter.isPointingToLocal)
        ? 'Card mạng Windows đang trỏ về 127.0.0.1'
        : 'Windows đang dùng DNS mặc định của nhà mạng',
    },
    {
      id: 'upstream',
      label: 'Kết nối DNS thượng nguồn',
      ok: Boolean(bench.fastest),
      detail: bench.fastest
        ? `Nhanh nhất: ${bench.fastest.name} (${bench.fastest.latencyMs} ms)`
        : 'Không kết nối được tới máy chủ DNS bên ngoài',
    },
  ];

  return {
    checkedAt: bench.checkedAt,
    checks,
    upstreams: bench.results,
    fastestUpstream: bench.fastest,
  };
}

module.exports = {
  probeUdpLatency,
  benchmarkUpstreams,
  runFullDiagnostics,
};
