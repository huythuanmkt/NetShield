'use strict';

const { execFile } = require('child_process');

/**
 * Compact curated IEEE OUI prefix table (first 6 hex chars of MAC)
 * covering major consumer phones, laptops, Smart TVs, and consoles.
 */
const OUI_VENDORS = {
  // Apple (iPhone / iPad / Mac / Apple TV)
  '000393': 'Apple', '000A95': 'Apple', '001124': 'Apple', '001451': 'Apple',
  '0016CB': 'Apple', '0017F2': 'Apple', '0019E3': 'Apple', '001B63': 'Apple',
  '001CB3': 'Apple', '001D4F': 'Apple', '001E52': 'Apple', '001EC2': 'Apple',
  '001F5B': 'Apple', '001FF3': 'Apple', '0021E9': 'Apple', '002241': 'Apple',
  '002312': 'Apple', '002332': 'Apple', '00236C': 'Apple', '0023DF': 'Apple',
  '002436': 'Apple', '002500': 'Apple', '00254B': 'Apple', '0025BC': 'Apple',
  '002608': 'Apple', '00264A': 'Apple', '0026B0': 'Apple', '0026BB': 'Apple',
  '040CCE': 'Apple', '041552': 'Apple', '045453': 'Apple', '04DB56': 'Apple',
  '04F7E4': 'Apple', '086698': 'Apple', '0C3E9F': 'Apple', '1040F3': 'Apple',
  '10DDB1': 'Apple', '14109F': 'Apple', '18AF61': 'Apple', '1C1AC0': 'Apple',
  '2078F0': 'Apple', '24A074': 'Apple', '28CFDA': 'Apple', '2CF0EE': 'Apple',
  '34159E': 'Apple', '38C986': 'Apple', '3C15C2': 'Apple', '40331A': 'Apple',
  '40B395': 'Apple', '442A60': 'Apple', '4860BC': 'Apple', '4C57CA': 'Apple',
  '50EAD6': 'Apple', '542696': 'Apple', '5855CA': 'Apple', '5CF938': 'Apple',
  '600308': 'Apple', '60C547': 'Apple', '64B9E8': 'Apple', '685B35': 'Apple',
  '6C4008': 'Apple', '701124': 'Apple', '705681': 'Apple', '7831C1': 'Apple',
  '7C6D62': 'Apple', '80E650': 'Apple', '843835': 'Apple', '8863DF': 'Apple',
  '8C8590': 'Apple', '907240': 'Apple', '94F6A3': 'Apple', '9801A7': 'Apple',
  '9C207B': 'Apple', 'A0999B': 'Apple', 'A45E60': 'Apple', 'A82066': 'Apple',
  'AC87A3': 'Apple', 'B065BD': 'Apple', 'B4F0AB': 'Apple', 'B817C2': 'Apple',
  'BC52B7': 'Apple', 'C06394': 'Apple', 'C82A14': 'Apple', 'CC08E0': 'Apple',
  'D023DB': 'Apple', 'D49A20': 'Apple', 'D83062': 'Apple', 'DC2B2A': 'Apple',
  'E0ACCB': 'Apple', 'E4CE8F': 'Apple', 'E80688': 'Apple', 'EC3586': 'Apple',
  'F01898': 'Apple', 'F0DBE2': 'Apple', 'F45C89': 'Apple', 'F81EDF': 'Apple',
  'FC253F': 'Apple',

  // Samsung (Galaxy / Smart TV)
  '0000F0': 'Samsung', '000278': 'Samsung', '0007AB': 'Samsung', '001247': 'Samsung',
  '0012FB': 'Samsung', '001377': 'Samsung', '001599': 'Samsung', '001632': 'Samsung',
  '00166B': 'Samsung', '00166C': 'Samsung', '0017C9': 'Samsung', '0017D5': 'Samsung',
  '0018AF': 'Samsung', '001A8A': 'Samsung', '001D25': 'Samsung', '001E7D': 'Samsung',
  '002119': 'Samsung', '0021D1': 'Samsung', '002339': 'Samsung', '0023D6': 'Samsung',
  '002454': 'Samsung', '002490': 'Samsung', '0024E9': 'Samsung', '002566': 'Samsung',
  '002637': 'Samsung', '04180F': 'Samsung', '0808C2': 'Samsung', '08D42B': 'Samsung',
  '101DC0': 'Samsung', '1449E0': 'Samsung', '183A2D': 'Samsung', '1C5A3E': 'Samsung',
  '2013E0': 'Samsung', '244B03': 'Samsung', '28BAB5': 'Samsung', '2C4401': 'Samsung',
  '301966': 'Samsung', '3423BA': 'Samsung', '38AA3C': 'Samsung', '3C5A37': 'Samsung',
  '400E85': 'Samsung', '444E1A': 'Samsung', '4844F7': 'Samsung', '4C3C16': 'Samsung',
  '5001BB': 'Samsung', '54880E': 'Samsung', '58C38B': 'Samsung', '5C0A5B': 'Samsung',
  '60A10A': 'Samsung', '64B310': 'Samsung', '684898': 'Samsung', '6C2F2C': 'Samsung',
  '70F927': 'Samsung', '74458A': 'Samsung', '781FDB': 'Samsung', '7C1C68': 'Samsung',
  '8018A7': 'Samsung', '8425DB': 'Samsung', '88329B': 'Samsung', '8C7712': 'Samsung',
  '90187C': 'Samsung', '9463D1': 'Samsung', '9852B1': 'Samsung', '9C0298': 'Samsung',
  'A00798': 'Samsung', 'A4EB56': 'Samsung', 'A80600': 'Samsung', 'AC3613': 'Samsung',
  'B0C4E7': 'Samsung', 'B407F9': 'Samsung', 'B85E7B': 'Samsung', 'BC1485': 'Samsung',
  'C0BDC8': 'Samsung', 'C44202': 'Samsung', 'C81479': 'Samsung', 'CC07AB': 'Samsung',
  'D0176A': 'Samsung', 'D487D8': 'Samsung', 'D890E8': 'Samsung', 'DC7144': 'Samsung',
  'E09971': 'Samsung', 'E4121D': 'Samsung', 'E8508B': 'Samsung', 'EC1F72': 'Samsung',
  'F025B7': 'Samsung', 'F409D8': 'Samsung', 'F8042E': 'Samsung', 'FC1910': 'Samsung',

  // Xiaomi / Redmi / POCO
  '009EC8': 'Xiaomi', '04CF8C': 'Xiaomi', '0C1DAF': 'Xiaomi', '102AB3': 'Xiaomi',
  '14F65A': 'Xiaomi', '185936': 'Xiaomi', '2047DA': 'Xiaomi', '286C07': 'Xiaomi',
  '28E31F': 'Xiaomi', '3480B3': 'Xiaomi', '34CE00': 'Xiaomi', '38A4ED': 'Xiaomi',
  '3C6D66': 'Xiaomi', '40313C': 'Xiaomi', '50642B': 'Xiaomi', '584498': 'Xiaomi',
  '640980': 'Xiaomi', '64B473': 'Xiaomi', '64CC2E': 'Xiaomi', '68DFDD': 'Xiaomi',
  '742344': 'Xiaomi', '7802F8': 'Xiaomi', '7811DC': 'Xiaomi', '7C1DD9': 'Xiaomi',
  '80AD16': 'Xiaomi', '84F3EB': 'Xiaomi', '8CBEBE': 'Xiaomi', '98FAE3': 'Xiaomi',
  '9C99A0': 'Xiaomi', 'A47733': 'Xiaomi', 'AC233F': 'Xiaomi', 'B0E235': 'Xiaomi',
  'C40BCB': 'Xiaomi', 'D4970B': 'Xiaomi', 'E446DA': 'Xiaomi', 'EC4118': 'Xiaomi',
  'F0B429': 'Xiaomi', 'F48B32': 'Xiaomi', 'F8A45F': 'Xiaomi', 'FC64BA': 'Xiaomi',

  // OPPO / OnePlus / Realme
  '0018E7': 'OPPO', '1C77F6': 'OPPO', '2C5BB8': 'OPPO', '38295A': 'OPPO',
  '440444': 'OPPO', '601895': 'OPPO', '7C9122': 'OPPO', '885395': 'OPPO',
  '9C5CF9': 'OPPO', 'A43D78': 'OPPO', 'BC3AEA': 'OPPO', 'C8F230': 'OPPO',
  'DC6DCD': 'OPPO', 'E8BBA8': 'OPPO', 'AC3743': 'OnePlus', 'C0EEFB': 'OnePlus',
  '94652D': 'OnePlus', 'A09169': 'OnePlus', 'E40EEE': 'Realme',

  // Vivo
  '04B429': 'Vivo', '1C232C': 'Vivo', '28ED6A': 'Vivo', '4801C5': 'Vivo',
  '6C5C14': 'Vivo', '8C0D76': 'Vivo', 'B4A5AC': 'Vivo', 'DC85DE': 'Vivo',

  // Google (Pixel / Chromecast / Nest)
  '001A11': 'Google', '1C53F9': 'Google', '3C5AB4': 'Google', '546009': 'Google',
  '94EB2C': 'Google', 'A47733': 'Google', 'D86C63': 'Google', 'F4F5D8': 'Google',
  'F4F5E8': 'Google', 'F88FCA': 'Google',

  // Huawei / Honor
  '001882': 'Huawei', '00259E': 'Huawei', '04BD70': 'Huawei', '0819A6': 'Huawei',
  '104780': 'Huawei', '1C1D67': 'Huawei', '2469A5': 'Huawei', '283152': 'Huawei',
  '346BD3': 'Huawei', '4846FB': 'Huawei', '5C4CA9': 'Huawei', '70723C': 'Huawei',
  '80B686': 'Huawei', '88CEFA': 'Huawei', 'A49947': 'Huawei', 'C8D15E': 'Huawei',
  'E0247F': 'Huawei', 'F4E3FB': 'Huawei',

  // LG (Smart TV / Phone)
  '001C62': 'LG', '001E75': 'LG', '0022A9': 'LG', '0026E2': 'LG',
  '10683F': 'LG', '203DBD': 'LG', '344DF7': 'LG', '3C8BFE': 'LG',
  '58A2B5': 'LG', '64995D': 'LG', '785DC8': 'LG', 'A816B2': 'LG',
  'B4E62A': 'LG', 'C4366C': 'LG', 'CC2D8C': 'LG', 'E85B5B': 'LG',

  // Sony (TV / PlayStation)
  '00041F': 'Sony', '0013A9': 'Sony', '0019C5': 'Sony', '001D0D': 'Sony',
  '0024BE': 'Sony', '045D4B': 'Sony', '104FA8': 'Sony', '280DFC': 'Sony',
  '3017C8': 'Sony', '544249': 'Sony', '709E29': 'Sony', 'A8E3EE': 'Sony',
  'BC60A7': 'Sony', 'C863F1': 'Sony', 'F8D0AC': 'Sony',

  // PC / Network / TV Boxes
  '001B21': 'Intel', '001CC0': 'Intel', '00215C': 'Intel', '3C970E': 'Lenovo',
  '54EE75': 'Lenovo', '001422': 'Dell', 'B8CA3A': 'Dell', '107C61': 'ASUS',
  '001FC6': 'ASUS', '2C4D54': 'ASUS', '50465D': 'ASUS', '00E04C': 'Realtek',
  '001D0F': 'TP-Link', '14CC20': 'TP-Link', '50C7BF': 'TP-Link', 'C025E9': 'TP-Link',
  '0050F2': 'Microsoft', '281878': 'Microsoft', '7C1E52': 'Microsoft',
  '0009BF': 'Nintendo', '0017AB': 'Nintendo', '7CBB8A': 'Nintendo', '98B6E9': 'Nintendo',
  '40B4CD': 'Amazon', '74C246': 'Amazon', 'F0272D': 'Amazon',
};

function normalizeMac(mac) {
  if (!mac) return null;
  const hex = String(mac).toUpperCase().replace(/[^0-9A-F]/g, '');
  if (hex.length !== 12) return null;
  return hex;
}

function formatMac(hex) {
  if (!hex || hex.length !== 12) return null;
  return hex.match(/.{2}/g).join(':');
}

function lookupVendorFromMac(mac) {
  const hex = normalizeMac(mac);
  if (!hex) return null;

  const prefix = hex.slice(0, 6);
  if (OUI_VENDORS[prefix]) {
    return {
      vendor: OUI_VENDORS[prefix],
      mac: formatMac(hex),
      isRandomized: false,
    };
  }

  // Check locally administered bit (bit 1 of first octet): used by iOS 14+ & Android 10+ Private Wi-Fi Address
  const firstOctet = parseInt(hex.slice(0, 2), 16);
  if ((firstOctet & 0x02) !== 0) {
    return {
      vendor: 'Di động (MAC riêng tư)',
      mac: formatMac(hex),
      isRandomized: true,
    };
  }

  return {
    vendor: null,
    mac: formatMac(hex),
    isRandomized: false,
  };
}

/**
 * Parse output of Windows `arp -a` into Map<ip, { mac, vendor, isRandomized }>.
 */
function parseArpOutput(stdout) {
  const map = new Map();
  if (!stdout) return map;
  const lines = stdout.split(/\r?\n/);
  for (const line of lines) {
    const m = line.match(/^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+/);
    if (!m) continue;
    const ip = m[1];
    const mac = m[2];
    if (ip.endsWith('.255') || ip.startsWith('224.') || ip.startsWith('239.')) continue;
    const info = lookupVendorFromMac(mac);
    if (info) {
      map.set(ip, info);
    }
  }
  return map;
}

class VendorLookup {
  constructor() {
    this.cache = new Map(); // ip -> { mac, vendor, isRandomized }
    this.lastRefreshed = 0;
    this.refreshing = false;
  }

  refresh() {
    if (process.platform !== 'win32' || this.refreshing) {
      return Promise.resolve(this.cache);
    }
    this.refreshing = true;
    return new Promise((resolve) => {
      execFile('arp', ['-a'], { windowsHide: true, timeout: 4000 }, (err, stdout) => {
        this.refreshing = false;
        this.lastRefreshed = Date.now();
        if (!err && stdout) {
          const parsed = parseArpOutput(stdout);
          for (const [ip, info] of parsed.entries()) {
            this.cache.set(ip, info);
          }
        }
        resolve(this.cache);
      });
    });
  }

  getByIp(ip) {
    if (!ip || ip === '127.0.0.1') return null;
    if (Date.now() - this.lastRefreshed > 15000 && !this.refreshing) {
      this.refresh().catch(() => {});
    }
    return this.cache.get(ip) || null;
  }
}

module.exports = {
  VendorLookup,
  lookupVendorFromMac,
  parseArpOutput,
  normalizeMac,
};
