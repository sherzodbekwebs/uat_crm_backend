"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.pbxConfig = pbxConfig;
exports.verifyPbxSignature = verifyPbxSignature;
exports.sipPassword = sipPassword;
exports.recordingUrl = recordingUrl;
exports.normalizePhone = normalizePhone;
exports.phoneKey = phoneKey;
// Helpers for the company's own Asterisk PBX.
//
// The PBX posts call events to POST /api/pbx/events, signed with PBX_EVENT_SECRET
// (header X-PBX-Signature: sha256=<hex HMAC of the raw body>). Recordings stay on the PBX;
// the CRM fetches them with a short-lived signed link. SIP passwords are not stored anywhere:
// both the CRM and the PBX install script derive them from PBX_SIP_SECRET and the extension.
const node_crypto_1 = require("node:crypto");
/** null until the PBX settings are filled in (cPanel environment variables). */
function pbxConfig() {
    const eventSecret = (process.env.PBX_EVENT_SECRET || '').trim();
    const sipSecret = (process.env.PBX_SIP_SECRET || '').trim();
    const wsUrl = (process.env.PBX_WS_URL || '').trim();
    const sipDomain = (process.env.PBX_SIP_DOMAIN || '').trim();
    const recordingsUrl = (process.env.PBX_RECORDINGS_URL || '').trim().replace(/\/+$/, '');
    if (eventSecret.length < 32 || sipSecret.length < 32 || !/^wss:\/\//.test(wsUrl) || !sipDomain)
        return null;
    return { eventSecret, sipSecret, wsUrl, sipDomain, recordingsUrl };
}
function verifyPbxSignature(rawBody, header, secret) {
    if (!Buffer.isBuffer(rawBody) || !header.startsWith('sha256='))
        return false;
    const expected = Buffer.from('sha256=' + (0, node_crypto_1.createHmac)('sha256', secret).update(rawBody).digest('hex'));
    const given = Buffer.from(header);
    return expected.length === given.length && (0, node_crypto_1.timingSafeEqual)(expected, given);
}
/** Same formula as pbx/install.sh: 24 hex characters of HMAC(secret, "sip:<extension>"). */
function sipPassword(secret, extension) {
    return (0, node_crypto_1.createHmac)('sha256', secret).update('sip:' + extension).digest('hex').slice(0, 24);
}
/**
 * A link to one recording on the PBX, valid for a few minutes. Checked by nginx's secure_link
 * module there: md5 = base64url(MD5("<expires><uri> <secret>")), see pbx/nginx-recordings.conf.
 */
function recordingUrl(config, file, ttlSeconds = 300) {
    const expires = Math.floor(Date.now() / 1000) + ttlSeconds;
    const uri = '/recordings/' + encodeURIComponent(file);
    const md5 = (0, node_crypto_1.createHash)('md5').update(`${expires}${uri} ${config.eventSecret}`).digest('base64url');
    const origin = config.recordingsUrl.replace(/\/recordings$/, '');
    return `${origin}${uri}?md5=${md5}&expires=${expires}`;
}
/** +998XXXXXXXXX for Uzbek numbers, +<digits> otherwise, '' for internal or hidden numbers. */
function normalizePhone(value) {
    const digits = String(value || '').replace(/\D/g, '');
    if (digits.length === 9)
        return '+998' + digits;
    if (digits.length === 12 && digits.startsWith('998'))
        return '+' + digits;
    return digits.length >= 7 ? '+' + digits : '';
}
/** Last 9 digits: matches +998901234567, 998901234567 and 901234567 to the same customer. */
function phoneKey(value) {
    return String(value || '').replace(/\D/g, '').slice(-9);
}
