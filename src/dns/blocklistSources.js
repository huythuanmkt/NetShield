'use strict';

/**
 * Curated DNS blocklist subscriptions.
 * Each source is fetched over HTTPS, cached locally on disk, and parsed by FilterEngine.
 */
const DEFAULT_BLOCKLIST_SOURCES = [
  {
    id: 'adguard-dns',
    name: 'AdGuard DNS Filter',
    description: 'Bộ lọc quảng cáo & trình theo dõi toàn diện, tối ưu cho DNS và ít chặn nhầm.',
    url: 'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
    enabled: true,
    builtin: true,
    domainCount: 0,
    lastUpdated: null,
    lastError: null,
  },
  {
    id: 'stevenblack-hosts',
    name: 'StevenBlack Unified Hosts',
    description: 'Danh sách hosts tiêu chuẩn chặn quảng cáo (Adware) và mã độc (Malware).',
    url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    enabled: true,
    builtin: true,
    domainCount: 0,
    lastUpdated: null,
    lastError: null,
  },
  {
    id: 'hostsvn',
    name: 'HostsVN (Quảng cáo Việt Nam)',
    description: 'Chặn quảng cáo chuyên biệt cho website, báo chí và ứng dụng tại Việt Nam.',
    url: 'https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts',
    enabled: true,
    builtin: true,
    domainCount: 0,
    lastUpdated: null,
    lastError: null,
  },
  {
    id: 'oisd-small',
    name: 'OISD Small',
    description: 'Bộ lọc hiện đại tập trung vào tính ổn định cao, hạn chế tối đa lỗi trang web.',
    url: 'https://small.oisd.nl/domainswild',
    enabled: false,
    builtin: true,
    domainCount: 0,
    lastUpdated: null,
    lastError: null,
  },
  {
    id: 'easyprivacy',
    name: 'EasyPrivacy Trackers',
    description: 'Chặn chuyên sâu các máy chủ theo dõi hành vi, telemetry và phân tích dữ liệu.',
    url: 'https://v.firebog.net/hosts/Easyprivacy.txt',
    enabled: false,
    builtin: true,
    domainCount: 0,
    lastUpdated: null,
    lastError: null,
  },
];

const UPSTREAM_PRESETS = {
  cloudflare: {
    id: 'cloudflare',
    name: 'Cloudflare (1.1.1.1)',
    primary: '1.1.1.1',
    secondary: '1.0.0.1',
    dohUrl: 'https://1.1.1.1/dns-query',
  },
  google: {
    id: 'google',
    name: 'Google Public DNS (8.8.8.8)',
    primary: '8.8.8.8',
    secondary: '8.8.4.4',
    dohUrl: 'https://8.8.8.8/dns-query',
  },
  quad9: {
    id: 'quad9',
    name: 'Quad9 Bảo mật (9.9.9.9)',
    primary: '9.9.9.9',
    secondary: '149.112.112.112',
    dohUrl: 'https://9.9.9.9:5053/dns-query',
  },
  adguard: {
    id: 'adguard',
    name: 'AdGuard DNS (94.140.14.14)',
    primary: '94.140.14.14',
    secondary: '94.140.15.15',
    dohUrl: 'https://94.140.14.14/dns-query',
  },
};

module.exports = {
  DEFAULT_BLOCKLIST_SOURCES,
  UPSTREAM_PRESETS,
};
