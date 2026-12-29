export const types = {
  ip: { title: 'IP Address', path: '/ip.txt', sample: '198.51.100.77', initial: '203.0.113.45' },
  domain: { title: 'Domain Name', path: '/domain.txt', sample: 'phishing.example.test', initial: 'sinkhole.example.test' },
  hash: { title: 'Malware Hash', path: '/hash.txt', sample: 'b10a8db164e0754105b7a99be72e3fe5', initial: '900150983cd24fb0d6963f7d28e17f72' }
};

export function ipNumber(ip) {
  const parts = ip.split('.');
  return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)
    ? parts.reduce((value, part) => value * 256 + Number(part), 0) : null;
}

export function ipBounds(entry) {
  const range = entry.split('-');
  if (range.length === 2) {
    const [low, high] = range.map(ipNumber);
    return low !== null && high !== null && low <= high ? [low, high] : null;
  }
  const [ip, bits, extra] = entry.split('/');
  const number = ipNumber(ip);
  if (number === null || extra !== undefined) return null;
  if (bits === undefined) return [number, number];
  if (!/^(0|[1-9]\d?)$/.test(bits) || Number(bits) > 32) return null;
  const size = 2 ** (32 - Number(bits));
  const low = Math.floor(number / size) * size;
  return [low, low + size - 1];
}

export function normalize(type, entry) {
  let value = entry.trim().toLowerCase();
  if (type === 'ip') return ipBounds(value) ? value : null;
  if (type === 'hash') {
    value = value.split(/\s+/)[0];
    return /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/.test(value) ? value : null;
  }
  if (type === 'domain') {
    if (/^https?:\/\//i.test(value)) {
      try { value = new URL(value).hostname; } catch { return null; }
    }
    value = value.replace(/\.$/, '');
    const label = /^[a-z0-9*](?:[a-z0-9*-]{0,61}[a-z0-9*])?$/;
    return value.length <= 253 && value.includes('.') && ipNumber(value) === null
      && value.split('.').every(part => label.test(part)) ? value : null;
  }
  return null;
}

export function matches(type, entries, value) {
  return entries.find(entry => {
    if (type === 'ip') {
      const bounds = ipBounds(entry);
      const number = ipNumber(value);
      return bounds && number !== null && bounds[0] <= number && number <= bounds[1];
    }
    if (type === 'domain' && entry.includes('*')) {
      const pattern = entry.split('*').map(part => part.replaceAll('.', '\\.')).join('.*');
      return new RegExp('^' + pattern + '$', 'i').test(value);
    }
    return entry === value;
  });
}

export function evaluate(state, traffic) {
  const active = id => state.connectors.find(connector => connector.id === id && connector.enabled);
  function check(selector, address) {
    if (selector === 'any') return true;
    if (selector.startsWith('ip:')) return matches('ip', [selector.slice(3)], address);
    return matches('ip', active(selector)?.entries ?? [], address);
  }
  const policy = state.policies.find(rule => rule.enabled
    && rule.from === traffic.from && rule.to === traffic.to
    && (rule.service === 'ALL' || rule.service === traffic.service)
    && check(rule.source, traffic.src) && check(rule.destination, traffic.dst));
  const base = { policy: policy?.name ?? 'Implicit Deny', action: policy?.action ?? 'DENY', reason: 'Tidak ada policy yang cocok.', events: [], indicator: '' };
  if (!policy) return base;
  if (policy.action === 'DENY') {
    const indicator = matches('ip', active(policy.source)?.entries ?? [], traffic.src)
      ?? matches('ip', active(policy.destination)?.entries ?? [], traffic.dst) ?? '';
    return { ...base, indicator, reason: indicator ? 'Cocok dengan IP threat feed pada policy DENY.' : 'Cocok dengan policy DENY.' };
  }
  const result = { ...base, reason: 'Cocok dengan policy ACCEPT.' };
  for (const [kind, key, type] of [['dns', 'domain', 'DNS Filter'], ['av', 'hash', 'AntiVirus']]) {
    const profile = state.profiles.find(item => item.id === policy[kind] && item.kind === kind);
    const inspect = kind === 'dns' ? traffic.service === 'DNS' : ['HTTP', 'HTTPS'].includes(traffic.service)
      && (traffic.service !== 'HTTPS' || policy.inspection === 'deep');
    if (!profile?.enabled || !inspect || !traffic[key]) continue;
    const connector = active(profile.connector);
    const indicator = matches(key, connector?.entries ?? [], traffic[key]);
    if (!indicator) continue;
    const event = { type, profile: profile.name, action: profile.action, connector: connector.name, indicator };
    result.events.push(event);
    result.indicator = indicator;
    result.reason = type + ' · ' + profile.action + ' · ' + profile.name;
    if (profile.action === 'BLOCK') result.action = 'BLOCK';
  }
  if (traffic.hash && traffic.service === 'HTTPS' && policy.av && policy.inspection !== 'deep') {
    result.reason = 'HTTPS diterima. Pemeriksaan hash pada lab memerlukan Deep Inspection.';
  }
  return result;
}
