// Helpers for the company's own Asterisk PBX.
//
// The PBX posts call events to POST /api/pbx/events, signed with PBX_EVENT_SECRET
// (header X-PBX-Signature: sha256=<hex HMAC of the raw body>). Recordings stay on the PBX;
// the CRM fetches them with a short-lived signed link. SIP passwords are not stored anywhere:
// both the CRM and the PBX install script derive them from PBX_SIP_SECRET and the extension.
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export type PbxConfig = {
  eventSecret: string;
  sipSecret: string;
  wsUrl: string;
  sipDomain: string;
  recordingsUrl: string;
};

/** null until the PBX settings are filled in (cPanel environment variables). */
export function pbxConfig(): PbxConfig | null {
  const eventSecret = (process.env.PBX_EVENT_SECRET || '').trim();
  const sipSecret = (process.env.PBX_SIP_SECRET || '').trim();
  const wsUrl = (process.env.PBX_WS_URL || '').trim();
  const sipDomain = (process.env.PBX_SIP_DOMAIN || '').trim();
  const recordingsUrl = (process.env.PBX_RECORDINGS_URL || '').trim().replace(/\/+$/, '');
  if (eventSecret.length < 32 || sipSecret.length < 32 || !/^wss:\/\//.test(wsUrl) || !sipDomain) return null;
  return { eventSecret, sipSecret, wsUrl, sipDomain, recordingsUrl };
}

export function verifyPbxSignature(rawBody: Buffer | undefined, header: string, secret: string) {
  if (!Buffer.isBuffer(rawBody) || !header.startsWith('sha256=')) return false;
  const expected = Buffer.from('sha256=' + createHmac('sha256', secret).update(rawBody).digest('hex'));
  const given = Buffer.from(header);
  return expected.length === given.length && timingSafeEqual(expected, given);
}

/** Same formula as pbx/install.sh: 24 hex characters of HMAC(secret, "sip:<extension>"). */
export function sipPassword(secret: string, extension: string) {
  return createHmac('sha256', secret).update('sip:' + extension).digest('hex').slice(0, 24);
}

/**
 * A link to one recording on the PBX, valid for a few minutes. Checked by nginx's secure_link
 * module there: md5 = base64url(MD5("<expires><uri> <secret>")), see pbx/nginx-recordings.conf.
 */
export function recordingUrl(config: PbxConfig, file: string, ttlSeconds = 300) {
  const expires = Math.floor(Date.now() / 1000) + ttlSeconds;
  const uri = '/recordings/' + encodeURIComponent(file);
  const md5 = createHash('md5').update(`${expires}${uri} ${config.eventSecret}`).digest('base64url');
  const origin = config.recordingsUrl.replace(/\/recordings$/, '');
  return `${origin}${uri}?md5=${md5}&expires=${expires}`;
}

/** +998XXXXXXXXX for Uzbek numbers, +<digits> otherwise, '' for internal or hidden numbers. */
export function normalizePhone(value: string) {
  const digits = String(value || '').replace(/\D/g, '');
  if (digits.length === 9) return '+998' + digits;
  if (digits.length === 12 && digits.startsWith('998')) return '+' + digits;
  return digits.length >= 7 ? '+' + digits : '';
}

/** Last 9 digits: matches +998901234567, 998901234567 and 901234567 to the same customer. */
export function phoneKey(value: string) {
  return String(value || '').replace(/\D/g, '').slice(-9);
}

// Secrets kept in the database (operators' SIP passwords): AES-256-GCM with a key taken from
// SIP_CRED_KEY, or derived from JWT_SECRET when that is not set. Changing the key means the
// passwords have to be entered again.
function credentialKey() {
  const base = (process.env.SIP_CRED_KEY || process.env.JWT_SECRET || '').trim();
  if (base.length < 32) throw new Error('SIP_CRED_KEY or JWT_SECRET must contain at least 32 characters');
  return createHash('sha256').update('uat-crm sip credentials:' + base).digest();
}
export function sealSecret(value: string) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', credentialKey(), iv);
  const data = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return ['s1', iv.toString('base64'), cipher.getAuthTag().toString('base64'), data.toString('base64')].join(':');
}
/** null when the value cannot be opened (another key, damaged). */
export function openSecret(value: string): string | null {
  const parts = String(value || '').split(':');
  if (parts.length !== 4 || parts[0] !== 's1') return null;
  try {
    const decipher = createDecipheriv('aes-256-gcm', credentialKey(), Buffer.from(parts[1], 'base64'));
    decipher.setAuthTag(Buffer.from(parts[2], 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(parts[3], 'base64')), decipher.final()]).toString('utf8');
  } catch { return null; }
}

/** Browser phone settings for a provider account (CallFlow by default; SIP_PROVIDER_* override them). */
export function providerPhone() {
  return {
    wsUrl: (process.env.SIP_PROVIDER_WS_URL || 'wss://sip.callflow.uz/ws').trim(),
    domain: (process.env.SIP_PROVIDER_DOMAIN || 'sip.callflow.uz').trim(),
  };
}
