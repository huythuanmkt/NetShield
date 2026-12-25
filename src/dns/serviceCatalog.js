'use strict';

/**
 * Curated 1-click Service & Category Blocking Catalog + SafeSearch Rewrites.
 * Used for both Global toggles and Per-Device family/focus rules.
 */

const SERVICE_CATALOG = [
  {
    id: 'phishing',
    name: 'Chống lừa đảo & Mã độc VN',
    category: 'security',
    description: 'Chặn trang web giả mạo ngân hàng, lừa đảo trực tuyến và mã độc; gửi cảnh báo ngay trên Windows.',
    defaultGlobal: true,
    domains: [
      'phishing-test.netshield.local',
      'scam-test.netshield.local',
      'testsafebrowsing.appspot.com',
      'vcb-digibank-vn.com',
      'vietcombank-online-vn.com',
      'mbbank-verify.com',
      'techcombank-support-vn.com',
      'bidv-smartbanking-vn.com',
      'dichvucong-vn-gov.com',
      'vneid-chinhphu-vn.com',
      'vneid-capnhat.com',
      'thue-vietnam-gov.com',
      'evn-thanhtoan-vn.com',
    ],
  },
  {
    id: 'smarttv',
    name: 'Chặn quảng cáo Smart TV',
    category: 'ads',
    description: 'Chặn quảng cáo màn hình chính & thu thập dữ liệu trên Samsung TV, LG WebOS, Android TV và Xiaomi TV.',
    defaultGlobal: false,
    domains: [
      'ads.samsung.com',
      'samsungads.com',
      'config.samsungads.com',
      'osb-apps.samsungqbe.com',
      'gpm.samsungqbe.com',
      'log-config.samsungacr.com',
      'samsungacr.com',
      'lcprd1.samsungcloudsolution.net',
      'otnprd10.samsungcloudsolution.net',
      'otnprd11.samsungcloudsolution.net',
      'ad.lgappstv.com',
      'lgad.cjpowercast.com',
      'ngfts.lge.com',
      'us.ibs.lgappstv.com',
      'us.info.lgsmartad.com',
      'lgsmartad.com',
      'smartclip.net',
      'smartclip.com',
      'androidtvwatsonfe-pa.googleapis.com',
      'ads.roku.com',
      'logs.roku.com',
      'scribe.logs.roku.com',
      'ad.xiaomi.com',
      'api.ad.xiaomi.com',
      'data.mistat.xiaomi.com',
      'sdkconfig.ad.intl.xiaomi.com',
      'ad.mi.com',
      'adv.sec.miui.com',
      'ads.sony.com',
      'ssm1.internet.sony.tv',
    ],
  },
  {
    id: 'adult',
    name: 'Chặn nội dung 18+',
    category: 'family',
    description: 'Ngăn truy cập các trang web nội dung người lớn để bảo vệ trẻ em và mạng gia đình.',
    defaultGlobal: false,
    domains: [
      'pornhub.com',
      'xvideos.com',
      'xnxx.com',
      'xhamster.com',
      'redtube.com',
      'youporn.com',
      'spankbang.com',
      'chaturbate.com',
      'onlyfans.com',
      'stripchat.com',
      'bongacams.com',
      'livejasmin.com',
      'rule34.xxx',
      'nhentai.net',
      'hentaihaven.xxx',
      'eporner.com',
      'tnaflix.com',
      'tube8.com',
      'brazzers.com',
      'javhd.com',
      'missav.com',
      'missav.ws',
      'vlxx.bz',
      'vlxx.vip',
      'sextop1.net',
    ],
  },
  {
    id: 'gambling',
    name: 'Chặn cờ bạc & Cá độ',
    category: 'family',
    description: 'Chặn các trang cá cược, casino trực tuyến và mạng lưới tên miền cờ bạc phổ biến.',
    defaultGlobal: false,
    domains: [
      'bet365.com',
      '1xbet.com',
      '188bet.com',
      'w88.com',
      'm88.com',
      'fun88.com',
      'fb88.com',
      'kubet.com',
      'jun88.com',
      'hi88.com',
      'new88.com',
      '789bet.com',
      'shbet.com',
      'f8bet.com',
      'bk8.com',
      'go88.com',
      'sunwin.com',
      'hitclub.com',
      'stake.com',
      'dafabet.com',
    ],
  },
  {
    id: 'tiktok',
    name: 'TikTok',
    category: 'social',
    description: 'Chặn ứng dụng và trang web TikTok cùng máy chủ video ngắn ByteDance.',
    defaultGlobal: false,
    domains: [
      'tiktok.com',
      'tiktokv.com',
      'tiktokcdn.com',
      'tiktokcdn-us.com',
      'tiktokcdn-eu.com',
      'tiktokw.us',
      'byteoversea.com',
      'ibytedtos.com',
      'ibyteimg.com',
      'ipstatp.com',
      'musical.ly',
      'ttwstatic.com',
    ],
  },
  {
    id: 'facebook',
    name: 'Facebook & Messenger',
    category: 'social',
    description: 'Chặn mạng xã hội Facebook và ứng dụng nhắn tin Messenger.',
    defaultGlobal: false,
    domains: [
      'facebook.com',
      'fb.com',
      'fb.me',
      'fbcdn.net',
      'fbsbx.com',
      'messenger.com',
      'm.me',
      'tfbnw.net',
    ],
  },
  {
    id: 'instagram',
    name: 'Instagram',
    category: 'social',
    description: 'Chặn ứng dụng và trang web Instagram.',
    defaultGlobal: false,
    domains: [
      'instagram.com',
      'cdninstagram.com',
      'ig.me',
    ],
  },
  {
    id: 'youtube',
    name: 'YouTube',
    category: 'entertainment',
    description: 'Chặn toàn bộ video YouTube (hữu ích cho giờ học hoặc giờ đi ngủ).',
    defaultGlobal: false,
    domains: [
      'youtube.com',
      'youtu.be',
      'ytimg.com',
      'googlevideo.com',
      'youtube-nocookie.com',
      'youtubei.googleapis.com',
      'yt3.ggpht.com',
    ],
  },
  {
    id: 'shopping',
    name: 'Mua sắm (Shopee / Lazada / Tiki)',
    category: 'entertainment',
    description: 'Tạm chặn các sàn thương mại điện tử lớn để tập trung làm việc.',
    defaultGlobal: false,
    domains: [
      'shopee.vn',
      'shopee.com',
      'shopeemobile.com',
      'susercontent.com',
      'lazada.vn',
      'lazada.com',
      'tiki.vn',
      'tikicdn.com',
    ],
  },
  {
    id: 'gaming',
    name: 'Game phổ biến',
    category: 'entertainment',
    description: 'Chặn Roblox, Garena (Liên Quân), Steam, Riot Games (LMHT / Valorant) và Epic Games.',
    defaultGlobal: false,
    domains: [
      'roblox.com',
      'rbxcdn.com',
      'garena.vn',
      'garena.com',
      'lienquan.garena.vn',
      'steampowered.com',
      'steamcommunity.com',
      'steamstatic.com',
      'riotgames.com',
      'leagueoflegends.com',
      'playvalorant.com',
      'epicgames.com',
      'minecraft.net',
      'mojang.com',
    ],
  },
];

// Official Search Engine & YouTube SafeSearch VIP IPs
const SAFESEARCH_REWRITES = {
  'google.com': '216.239.38.120',
  'www.google.com': '216.239.38.120',
  'google.com.vn': '216.239.38.120',
  'www.google.com.vn': '216.239.38.120',
  'bing.com': '204.79.197.220',
  'www.bing.com': '204.79.197.220',
  'youtube.com': '216.239.38.120',
  'www.youtube.com': '216.239.38.120',
  'm.youtube.com': '216.239.38.120',
  'youtubei.googleapis.com': '216.239.38.120',
  'www.youtube-nocookie.com': '216.239.38.120',
  'duckduckgo.com': '52.142.124.215',
  'www.duckduckgo.com': '52.142.124.215',
};

// Pre-build fast Set lookup map per service
const SERVICE_MAP = new Map();
for (const svc of SERVICE_CATALOG) {
  SERVICE_MAP.set(svc.id, {
    ...svc,
    domainSet: new Set(svc.domains.map((d) => d.toLowerCase())),
  });
}

function matchDomainAgainstSet(domain, set) {
  if (!domain || !set || set.size === 0) return null;
  if (set.has(domain)) return domain;
  let idx = domain.indexOf('.');
  while (idx !== -1) {
    const parent = domain.slice(idx + 1);
    if (!parent.includes('.')) break;
    if (set.has(parent)) return parent;
    idx = domain.indexOf('.', idx + 1);
  }
  return null;
}

/**
 * Check if a domain belongs to any of the active service IDs.
 * Returns { serviceId, serviceName, matchedRule } or null.
 */
function matchBlockedService(domain, activeServiceIds) {
  if (!domain || !activeServiceIds || activeServiceIds.length === 0) return null;
  const normalized = String(domain).toLowerCase().replace(/\.+$/, '');
  for (const id of activeServiceIds) {
    const svc = SERVICE_MAP.get(id);
    if (!svc) continue;
    const matched = matchDomainAgainstSet(normalized, svc.domainSet);
    if (matched) {
      return {
        serviceId: svc.id,
        serviceName: svc.name,
        matchedRule: matched,
      };
    }
  }
  return null;
}

function getSafeSearchIp(domain) {
  if (!domain) return null;
  const normalized = String(domain).toLowerCase().replace(/\.+$/, '');
  return SAFESEARCH_REWRITES[normalized] || null;
}

function parseMinutes(hhmm) {
  const m = String(hhmm || '').match(/^(\d{1,2}):(\d{2})$/);
  if (!m) return null;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h < 0 || h > 23 || min < 0 || min > 59) return null;
  return h * 60 + min;
}

/**
 * Check whether a device schedule is currently active at `nowDate`.
 * Supports both same-day (08:00 -> 17:00) and overnight wraparound (22:00 -> 06:00).
 */
function isScheduleActiveNow(schedule, nowDate = new Date()) {
  if (!schedule || !schedule.enabled) return false;
  const startMin = parseMinutes(schedule.start);
  const endMin = parseMinutes(schedule.end);
  if (startMin === null || endMin === null || startMin === endMin) return false;

  const days = Array.isArray(schedule.days) && schedule.days.length > 0
    ? schedule.days.map(Number)
    : [0, 1, 2, 3, 4, 5, 6];

  const curDay = nowDate.getDay(); // 0 = Sunday .. 6 = Saturday
  const curMin = nowDate.getHours() * 60 + nowDate.getMinutes();

  if (startMin < endMin) {
    // Same-day window (e.g. 08:00 -> 17:00)
    return days.includes(curDay) && curMin >= startMin && curMin < endMin;
  }

  // Overnight wraparound window (e.g. 22:00 -> 06:00)
  if (curMin >= startMin) {
    return days.includes(curDay);
  }
  if (curMin < endMin) {
    const yesterday = (curDay + 6) % 7;
    return days.includes(yesterday);
  }
  return false;
}

function getPublicServiceCatalog() {
  return SERVICE_CATALOG.map(({ id, name, category, description, defaultGlobal, domains }) => ({
    id,
    name,
    category,
    description,
    defaultGlobal,
    domainCount: domains.length,
  }));
}

module.exports = {
  SERVICE_CATALOG,
  SAFESEARCH_REWRITES,
  matchBlockedService,
  getSafeSearchIp,
  isScheduleActiveNow,
  getPublicServiceCatalog,
};
