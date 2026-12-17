
import 'reflect-metadata';
import 'dotenv/config';

import {
  Module,
  Controller,
  Get,
  Post,
  Put,
  Delete,
  Body,
  Param,
  Query,
  Req,
  Res,
  HttpCode,
  UseGuards,
  Injectable,
  CanActivate,
  ExecutionContext,
  UnauthorizedException,
  ForbiddenException,
  BadRequestException,
  ConflictException,
  NotFoundException,
  ServiceUnavailableException,
  InternalServerErrorException,
  Inject,
  HttpException,
  Header,
} from '@nestjs/common';

import { NestFactory } from '@nestjs/core';
import { JwtModule, JwtService } from '@nestjs/jwt';
import { compare, hash } from 'bcryptjs';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

import { pool, migrate } from './database';
import { pbxConfig, verifyPbxSignature, sipPassword, recordingUrl, normalizePhone, phoneKey, sealSecret, openSecret, providerPhone } from './pbx';
import { leadSchema, normalizeProducts, matchSiteProduct } from './validation';
import { PRIVACY_HTML, DATA_DELETION_HTML } from './legal';

// ========================================
// 1. ENVIRONMENT VALIDATION
// ========================================

const isProduction = process.env.NODE_ENV === 'production';

const secret = process.env.JWT_SECRET;

if (
  !secret ||
  secret.length < 32 ||
  secret.startsWith('replace-')
) {
  throw new Error(
    'JWT_SECRET must contain at least 32 random characters',
  );
}

if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is required');
}

const allowedOrigins = (
  process.env.FRONTEND_ORIGIN || 'http://localhost:5173'
)
  .split(',')
  .map((origin) => origin.trim().replace(/\/$/, ''))
  .filter(Boolean);

if (isProduction) {
  if (
    !process.env.FRONTEND_ORIGIN ||
    allowedOrigins.includes('*')
  ) {
    throw new Error(
      'Set explicit FRONTEND_ORIGIN values in production',
    );
  }

  for (const origin of allowedOrigins) {
    if (!origin.startsWith('https://')) {
      throw new Error(
        'Production FRONTEND_ORIGIN must use HTTPS',
      );
    }
  }
}

// ========================================
// 2. VALIDATION HELPERS
// ========================================

function parse<T>(
  schema: z.ZodType<T>,
  value: unknown,
): T {
  const result = schema.safeParse(value);

  if (!result.success) {
    throw new BadRequestException(
      result.error.issues
        .map((issue) => {
          const path = issue.path.join('.') || 'body';
          return `${path}: ${issue.message}`;
        })
        .join('; '),
    );
  }

  return result.data;
}

const loginSchema = z.object({
  username: z.string().trim().min(1).max(100),
  password: z.string().min(1).max(200),
});

const idSchema = z.string().uuid();

const versionSchema = z.number().int().positive();


const INSTAGRAM_SINGLETON_ID = 1;
const INSTAGRAM_24_HOURS_MS = 24 * 60 * 60 * 1000;

// 'instagram': Instagram API with Instagram Login (the account owner signs in with Instagram; no business portfolio needed).
// 'unified': Instagram API with Unified Login through Facebook Login for Business (needs INSTAGRAM_CONFIG_ID).
type InstagramLoginMode = 'instagram' | 'unified';

function instagramLoginMode(): InstagramLoginMode {
  const value = (process.env.INSTAGRAM_LOGIN_MODE || '').trim().toLowerCase();
  if (value === 'instagram' || value === 'unified') return value;
  return process.env.INSTAGRAM_CONFIG_ID ? 'unified' : 'instagram';
}

// login_type stored with the token, so a token from the other flow is never used against the wrong API.
function instagramLoginType(mode = instagramLoginMode()) {
  return mode === 'instagram' ? 'instagram_login' : 'unified_login';
}

function instagramIsConfigured() {
  const key = process.env.INSTAGRAM_TOKEN_ENCRYPTION_KEY || '';
  return Boolean(process.env.INSTAGRAM_APP_ID && process.env.INSTAGRAM_APP_SECRET &&
    (instagramLoginMode() === 'instagram' || process.env.INSTAGRAM_CONFIG_ID) &&
    process.env.INSTAGRAM_REDIRECT_URI && process.env.INSTAGRAM_WEBHOOK_VERIFY_TOKEN &&
    /^[a-f0-9]{64}$/i.test(key));
}

function instagramConfig() {
  if (!instagramIsConfigured()) throw new ServiceUnavailableException('Instagram sozlamalari serverda to‘liq kiritilmagan');
  const apiVersion = process.env.INSTAGRAM_GRAPH_API_VERSION || 'v27.0';
  if (!/^v\d+\.\d+$/.test(apiVersion)) throw new ServiceUnavailableException('Instagram Graph API versiyasi noto‘g‘ri');
  const mode = instagramLoginMode();
  return {
    mode,
    graphBase: (mode === 'instagram' ? 'https://graph.instagram.com/' : 'https://graph.facebook.com/') + apiVersion,
    appId: process.env.INSTAGRAM_APP_ID!.trim(),
    appSecret: process.env.INSTAGRAM_APP_SECRET!.trim(),
    configId: (process.env.INSTAGRAM_CONFIG_ID || '').trim(),
    instagramAccountId: process.env.INSTAGRAM_ACCOUNT_ID?.trim() || '',
    redirectUri: process.env.INSTAGRAM_REDIRECT_URI!.trim(),
    verifyToken: process.env.INSTAGRAM_WEBHOOK_VERIFY_TOKEN!.trim(),
    encryptionKey: Buffer.from(process.env.INSTAGRAM_TOKEN_ENCRYPTION_KEY!, 'hex'),
    apiVersion,
  };
}

function constantTimeTextEqual(left: string, right: string) {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

function encryptInstagramToken(token: string) {
  const key = instagramConfig().encryptionKey;
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64'), cipher.getAuthTag().toString('base64'), encrypted.toString('base64')].join(':');
}

function decryptInstagramToken(value: string) {
  const parts = value.split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') throw new ServiceUnavailableException('Instagram token format noto‘g‘ri');
  try {
    const decipher = createDecipheriv('aes-256-gcm', instagramConfig().encryptionKey, Buffer.from(parts[1], 'base64'));
    decipher.setAuthTag(Buffer.from(parts[2], 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(parts[3], 'base64')), decipher.final()]).toString('utf8');
  } catch {
    throw new ServiceUnavailableException('Instagram tokenini ochib bo‘lmadi. Encryption key sozlamasini tekshiring.');
  }
}

async function instagramFetch(url: string, init: RequestInit = {}) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(20000) });
  const data: any = await response.json().catch(() => ({}));
  if (!response.ok || data?.error) {
    const message = typeof data?.error?.message === 'string' ? data.error.message :
      typeof data?.error_message === 'string' ? data.error_message : 'Meta API so‘rovi bajarilmadi';
    throw new Error(message.slice(0, 300));
  }
  return data;
}

async function instagramAccount() {
  const result = await pool.query(
    'SELECT id, ig_user_id, username, access_token_encrypted, token_expires_at, login_type, webhook_subscribed, connected_at FROM instagram_accounts WHERE id = $1',
    [INSTAGRAM_SINGLETON_ID],
  );
  return result.rows[0] || null;
}

// Webhooks carry only the customer's Instagram-scoped id. Look up the username and profile
// picture and keep them: names once, pictures again after a week (their links expire).
// Failures are retried at most every 30 minutes.
const instagramUsernameRetryAt = new Map<string, number>();
const PROFILE_REFRESH_MS = 7 * 24 * 60 * 60 * 1000;
type ProfileRow = { senderId: string; username?: string; profileCheckedAt?: string | Date | null };
async function lookupInstagramProfile(account: any, config: ReturnType<typeof instagramConfig>, token: string, senderId: string) {
  const url = new URL(config.graphBase + '/' + encodeURIComponent(senderId));
  url.searchParams.set('fields', 'username,profile_pic');
  const profile: any = await instagramFetch(url.toString(), { headers: { Authorization: 'Bearer ' + token } });
  const username = typeof profile?.username === 'string' ? profile.username.trim().slice(0, 100) : '';
  const pic = typeof profile?.profile_pic === 'string' && isMetaMediaUrl(profile.profile_pic) ? profile.profile_pic.slice(0, 2000) : null;
  if (!/^[A-Za-z0-9._]{1,100}$/.test(username) && !pic) throw new Error('no username or picture in profile');
  await pool.query(
    "UPDATE instagram_conversations SET sender_username = COALESCE(NULLIF($1::text, ''), sender_username), sender_profile_pic = $2::text, profile_checked_at = NOW() WHERE ig_user_id = $3::text AND sender_id = $4::text",
    [/^[A-Za-z0-9._]{1,100}$/.test(username) ? username : '', pic, account.ig_user_id, senderId],
  );
  return { username, pic };
}
async function fillInstagramUsernames(rows: ProfileRow[]) {
  const now = Date.now();
  const due = (row: ProfileRow) => !row.username || !row.profileCheckedAt || now - new Date(row.profileCheckedAt).getTime() > PROFILE_REFRESH_MS;
  const missing = [...new Set(rows.filter(row => row.senderId && due(row)).map(row => String(row.senderId)))]
    .filter(id => (instagramUsernameRetryAt.get(id) || 0) <= now)
    .slice(0, 10);
  if (!missing.length) return {} as Record<string, { username: string; pic: string | null }>;
  const account = await instagramAccount();
  if (!account || instagramNeedsReconnect(account)) return {};
  let config: ReturnType<typeof instagramConfig>;
  let token: string;
  try {
    config = instagramConfig();
    token = await instagramAccessToken(account);
  } catch {
    return {};
  }
  const found: Record<string, { username: string; pic: string | null }> = {};
  await Promise.all(missing.map(async senderId => {
    try {
      found[senderId] = await lookupInstagramProfile(account, config, token, senderId);
      instagramUsernameRetryAt.delete(senderId);
    } catch (error: any) {
      instagramUsernameRetryAt.set(senderId, now + 30 * 60 * 1000);
      console.error('[instagram] profile lookup failed:', String(error?.message || error).slice(0, 200));
    }
  }));
  return found;
}

const INSTAGRAM_MEDIA_MAX_BYTES = 60 * 1024 * 1024;
const META_MEDIA_HOSTS = ['fbsbx.com', 'fbcdn.net', 'cdninstagram.com', 'instagram.com'];
function isMetaMediaUrl(value: string) {
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase();
    return url.protocol === 'https:' && META_MEDIA_HOSTS.some(base => host === base || host.endsWith('.' + base));
  } catch {
    return false;
  }
}

function instagramNeedsReconnect(account: any) {
  if (!account) return false;
  const expiresAt = account.token_expires_at ? new Date(account.token_expires_at).getTime() : 0;
  return account.login_type !== instagramLoginType() || Boolean(expiresAt && expiresAt <= Date.now());
}

const INSTAGRAM_REFRESH_WINDOW_MS = 10 * 24 * 60 * 60 * 1000;

async function instagramAccessToken(account: any) {
  if (account.login_type && account.login_type !== instagramLoginType()) {
    throw new ServiceUnavailableException('Instagram ulanish usuli o‘zgargan. Akkauntni qayta ulang.');
  }
  let token = decryptInstagramToken(account.access_token_encrypted);
  const expiresAt = account.token_expires_at ? new Date(account.token_expires_at).getTime() : 0;
  if (expiresAt && expiresAt <= Date.now()) {
    throw new ServiceUnavailableException('Instagram sessiyasi tugagan. Akkauntni qayta ulang.');
  }
  // Instagram Login tokens last 60 days; refresh them while they are still valid.
  if (account.login_type === 'instagram_login' && expiresAt && expiresAt - Date.now() < INSTAGRAM_REFRESH_WINDOW_MS) {
    try {
      const url = new URL('https://graph.instagram.com/refresh_access_token');
      url.searchParams.set('grant_type', 'ig_refresh_token');
      url.searchParams.set('access_token', token);
      const refreshed: any = await instagramFetch(url.toString());
      if (typeof refreshed?.access_token === 'string') {
        token = refreshed.access_token;
        const seconds = Number(refreshed.expires_in) || 5184000;
        await pool.query(
          'UPDATE instagram_accounts SET access_token_encrypted = $1, token_expires_at = $2 WHERE id = $3',
          [encryptInstagramToken(token), new Date(Date.now() + seconds * 1000), INSTAGRAM_SINGLETON_ID],
        );
      }
    } catch (error: any) {
      // The current token still works until it expires; log and keep using it.
      console.error('[instagram] token refresh failed:', String(error?.message || error).slice(0, 300));
    }
  }
  return token;
}

function instagramFrontendRedirect(result: string, webhook: string, reason = '', detail = '') {
  const origin = (process.env.FRONTEND_ORIGIN || 'http://localhost:5173').split(',')[0].trim().replace(/\/+$/, '');
  const url = new URL('/', origin);
  url.searchParams.set('instagram', result);
  if (webhook) url.searchParams.set('webhook', webhook);
  if (reason) url.searchParams.set('reason', reason);
  if (detail) url.searchParams.set('detail', detail.slice(0, 300));
  return url.toString();
}

class InstagramCallbackError extends Error {
  constructor(readonly reason: string, message: string) { super(message); }
}

// Runs one callback step; any failure is tagged with a reason code the CRM can show.
async function instagramStep<T>(reason: string, run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error: any) {
    if (error instanceof InstagramCallbackError) throw error;
    throw new InstagramCallbackError(reason, String(error?.message || error));
  }
}

type InstagramConfig = ReturnType<typeof instagramConfig>;
type InstagramConnection = { accessToken: string; expiresAt: Date | null; igUserId: string; username: string };

// Instagram Login: short-lived code -> short token -> 60-day token, then the signed-in account itself.
async function instagramLoginExchange(config: InstagramConfig, code: string): Promise<InstagramConnection> {
  const tokenForm = new URLSearchParams({
    client_id: config.appId,
    client_secret: config.appSecret,
    grant_type: 'authorization_code',
    redirect_uri: config.redirectUri,
    code,
  });
  const shortToken: any = await instagramStep('token', () => instagramFetch('https://api.instagram.com/oauth/access_token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenForm.toString(),
  }));
  if (typeof shortToken?.access_token !== 'string') throw new InstagramCallbackError('token', 'Instagram access token exchange returned no token');

  const longTokenUrl = new URL('https://graph.instagram.com/access_token');
  longTokenUrl.searchParams.set('grant_type', 'ig_exchange_token');
  longTokenUrl.searchParams.set('client_secret', config.appSecret);
  longTokenUrl.searchParams.set('access_token', shortToken.access_token);
  const longToken: any = await instagramStep('token', () => instagramFetch(longTokenUrl.toString()));
  if (typeof longToken?.access_token !== 'string') throw new InstagramCallbackError('token', 'Instagram long-lived token exchange returned no token');

  const profileUrl = new URL(config.graphBase + '/me');
  profileUrl.searchParams.set('fields', 'user_id,username');
  profileUrl.searchParams.set('access_token', longToken.access_token);
  const profile: any = await instagramStep('accounts_api', () => instagramFetch(profileUrl.toString()));
  const igUserId = String(profile?.user_id || profile?.id || '');
  if (!igUserId) throw new InstagramCallbackError('accounts_none', 'Instagram did not return the account id');
  if (config.instagramAccountId && igUserId !== config.instagramAccountId) {
    throw new InstagramCallbackError('accounts_mismatch', 'Signed-in Instagram account id: ' + igUserId);
  }
  const expiresIn = Number(longToken.expires_in) || 5184000;
  return {
    accessToken: longToken.access_token,
    expiresAt: new Date(Date.now() + expiresIn * 1000),
    igUserId,
    username: String(profile?.username || 'Instagram account').slice(0, 100),
  };
}

// Unified Login: Business Integration System User token, then the Instagram account shared in the login.
async function unifiedLoginExchange(config: InstagramConfig, code: string): Promise<InstagramConnection> {
  const tokenUrl = new URL(config.graphBase + '/oauth/access_token');
  tokenUrl.searchParams.set('client_id', config.appId);
  tokenUrl.searchParams.set('client_secret', config.appSecret);
  tokenUrl.searchParams.set('redirect_uri', config.redirectUri);
  tokenUrl.searchParams.set('code', code);
  const tokenResult: any = await instagramStep('token', () => instagramFetch(tokenUrl.toString()));
  if (typeof tokenResult?.access_token !== 'string') throw new InstagramCallbackError('token', 'Meta access token exchange returned no token');
  const accessToken = tokenResult.access_token;

  const accountsUrl = new URL(config.graphBase + '/me/assigned_instagram_accounts');
  accountsUrl.searchParams.set('fields', 'id,username');
  accountsUrl.searchParams.set('access_token', accessToken);
  const accountResult: any = await instagramStep('accounts_api', () => instagramFetch(accountsUrl.toString()));
  const instagramAccounts = Array.isArray(accountResult?.data) ? accountResult.data : [];
  if (!instagramAccounts.length) throw new InstagramCallbackError('accounts_none', 'Meta login shared no Instagram account');
  const profile = config.instagramAccountId
    ? instagramAccounts.find((item: any) => String(item?.id || '') === config.instagramAccountId)
    : instagramAccounts.length === 1 ? instagramAccounts[0] : null;
  if (!profile?.id) {
    throw new InstagramCallbackError(config.instagramAccountId ? 'accounts_mismatch' : 'accounts_many',
      'Shared Instagram account ids: ' + instagramAccounts.map((item: any) => String(item?.id || '?')).join(','));
  }
  const expiresIn = Number(tokenResult.expires_in);
  return {
    accessToken,
    expiresAt: Number.isFinite(expiresIn) && expiresIn > 0 ? new Date(Date.now() + expiresIn * 1000) : null,
    igUserId: String(profile.id),
    username: String(profile.username || 'Instagram account').slice(0, 100),
  };
}

async function persistInstagramWebhookEvent(entry: any, event: any): Promise<string> {
  const accountId = String(entry?.id || '');
  const message = event?.message;
  if (!accountId) return 'no_entry_id';
  if (!message) return 'not_a_message';
  if (message.is_deleted || message.is_unsent) return 'deleted';
  const account = await pool.query('SELECT ig_user_id FROM instagram_accounts WHERE id = $1 AND ig_user_id = $2', [INSTAGRAM_SINGLETON_ID, accountId]);
  if (!account.rowCount) return 'account_mismatch';

  const senderId = String(event?.sender?.id || '');
  const recipientId = String(event?.recipient?.id || '');
  const echo = Boolean(message.is_echo) || senderId === accountId;
  const customerId = echo ? recipientId : senderId;
  if (!customerId || customerId === accountId) return 'no_customer';

  const direction = echo ? 'outbound' : 'inbound';
  const timestamp = Number(event.timestamp) || Date.now();
  const sentAt = new Date(timestamp);
  const text = typeof message.text === 'string' ? message.text.slice(0, 5000) : '';
  const attachments = (Array.isArray(message.attachments) ? message.attachments : []).slice(0, 10).map((item: any) => ({
    type: typeof item?.type === 'string' ? item.type.slice(0, 40) : 'file',
    url: typeof item?.payload?.url === 'string' && item.payload.url.startsWith('https://') ? item.payload.url.slice(0, 2000) : null,
    // Shared reels and posts carry their caption here; it is shown on the card.
    title: typeof item?.payload?.title === 'string' ? item.payload.title.slice(0, 300) : undefined,
  }));
  const fallback = attachments.length ? '[' + attachments.map((item: any) => item.type).join(', ') + ']' : '';
  const lastText = text || fallback;
  const externalId = String(message.mid || message.id || createHash('sha256').update([accountId, customerId, direction, timestamp, text].join(':')).digest('hex'));

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const conversation = await client.query(
      'INSERT INTO instagram_conversations (ig_user_id, sender_id, sender_username, last_message_text, last_message_at, last_inbound_at) ' +
      'VALUES ($1::text, $2::text, $3::text, $4::text, $5::timestamptz, CASE WHEN $6::text = \'inbound\' THEN $5::timestamptz ELSE NULL END) ' +
      'ON CONFLICT (ig_user_id, sender_id) DO UPDATE SET ' +
      'sender_username = COALESCE(NULLIF(EXCLUDED.sender_username, \'\'), instagram_conversations.sender_username), ' +
      'last_message_text = EXCLUDED.last_message_text, ' +
      'last_message_at = GREATEST(instagram_conversations.last_message_at, EXCLUDED.last_message_at), ' +
      'last_inbound_at = CASE WHEN $6::text = \'inbound\' THEN GREATEST(COALESCE(instagram_conversations.last_inbound_at, EXCLUDED.last_inbound_at), EXCLUDED.last_inbound_at) ELSE instagram_conversations.last_inbound_at END, ' +
      'updated_at = NOW() RETURNING id',
      [accountId, customerId, echo ? '' : String(event?.sender?.username || '').slice(0, 100), lastText, sentAt, direction],
    );
    const inserted = await client.query(
      'INSERT INTO instagram_messages (conversation_id, external_message_id, direction, message_text, attachments, sent_at) ' +
      'VALUES ($1, $2, $3, $4, $5::jsonb, $6) ON CONFLICT (external_message_id) DO NOTHING RETURNING id',
      [conversation.rows[0].id, externalId, direction, text, JSON.stringify(attachments), sentAt],
    );
    if (inserted.rowCount && direction === 'inbound') {
      await client.query('UPDATE instagram_conversations SET unread_count = unread_count + 1 WHERE id = $1', [conversation.rows[0].id]);
    }
    await client.query('COMMIT');
    return inserted.rowCount ? 'saved_' + direction : 'duplicate';
  } catch (error) {
    try { await client.query('ROLLBACK'); } catch {}
    throw error;
  } finally {
    client.release();
  }
}

async function persistInstagramWebhook(body: any): Promise<string[]> {
  const results: string[] = [];
  const entries = Array.isArray(body?.entry) ? body.entry : [];
  for (const entry of entries) {
    const events = Array.isArray(entry?.messaging) ? entry.messaging : [];
    const changes = Array.isArray(entry?.changes) ? entry.changes : [];
    if (!events.length && !changes.length) results.push('no_messaging');
    for (const event of events) results.push(await persistInstagramWebhookEvent(entry, event));
    for (const change of changes) {
      results.push(change?.field === 'comments' ? await persistInstagramCommentChange(entry, change) : 'change_' + String(change?.field || '').slice(0, 30));
    }
  }
  return results;
}

// ---------- Instagram comments (posts and Reels of the connected account) ----------
type IgCommentInput = { id: string; mediaId: string; parentId?: string | null; fromId?: string; username?: string; text?: string; createdAt?: string | number | Date; hidden?: boolean };
async function saveInstagramComment(account: any, c: IgCommentInput, client: any = pool) {
  if (!c.id || !c.mediaId) return false;
  const own = Boolean((c.fromId && c.fromId === String(account?.ig_user_id)) || (c.username && account?.username && c.username.toLowerCase() === String(account.username).toLowerCase()));
  const created = c.createdAt ? new Date(typeof c.createdAt === 'number' && c.createdAt < 1e12 ? c.createdAt * 1000 : c.createdAt) : new Date();
  const existed = await client.query('SELECT 1 FROM instagram_comments WHERE comment_id = $1', [String(c.id).slice(0, 100)]);
  await client.query(
    'INSERT INTO instagram_comments (comment_id, media_id, parent_id, from_id, username, text, is_own, hidden, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ' +
    'ON CONFLICT (comment_id) DO UPDATE SET text = EXCLUDED.text, hidden = EXCLUDED.hidden, ' +
    'username = COALESCE(NULLIF(EXCLUDED.username, \'\'), instagram_comments.username), from_id = COALESCE(EXCLUDED.from_id, instagram_comments.from_id)',
    [String(c.id).slice(0, 100), String(c.mediaId).slice(0, 100), c.parentId ? String(c.parentId).slice(0, 100) : null, c.fromId ? String(c.fromId).slice(0, 100) : null,
      String(c.username || '').slice(0, 100), String(c.text || '').slice(0, 2200), own, Boolean(c.hidden), Number.isNaN(created.getTime()) ? new Date() : created],
  );
  return !existed.rowCount;
}

async function saveInstagramMedia(m: any) {
  if (!m?.id) return;
  await pool.query(
    'INSERT INTO instagram_media (media_id, caption, media_type, product_type, permalink, thumbnail_url, posted_at, comments_count, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW()) ' +
    'ON CONFLICT (media_id) DO UPDATE SET caption = COALESCE(EXCLUDED.caption, instagram_media.caption), media_type = COALESCE(EXCLUDED.media_type, instagram_media.media_type), ' +
    'product_type = COALESCE(EXCLUDED.product_type, instagram_media.product_type), permalink = COALESCE(EXCLUDED.permalink, instagram_media.permalink), ' +
    'thumbnail_url = COALESCE(EXCLUDED.thumbnail_url, instagram_media.thumbnail_url), posted_at = COALESCE(EXCLUDED.posted_at, instagram_media.posted_at), ' +
    'comments_count = EXCLUDED.comments_count, updated_at = NOW()',
    [String(m.id).slice(0, 100), typeof m.caption === 'string' ? m.caption.slice(0, 2200) : null, m.media_type || null, m.media_product_type || null,
      typeof m.permalink === 'string' && m.permalink.startsWith('https://') ? m.permalink.slice(0, 500) : null,
      [m.thumbnail_url, m.media_url].find((u: any) => typeof u === 'string' && u.startsWith('https://'))?.slice(0, 2000) || null,
      m.timestamp ? new Date(m.timestamp) : null, Number(m.comments_count) || 0],
  );
}

// Webhook "comments" change: someone commented on our post or Reel.
async function persistInstagramCommentChange(entry: any, change: any) {
  const v = change?.value || {};
  const account = await instagramAccount();
  if (!account || String(entry?.id || '') !== String(account.ig_user_id)) return 'comment_other_account';
  const mediaId = String(v?.media?.id || '');
  if (!v?.id || !mediaId) return 'comment_invalid';
  await pool.query('INSERT INTO instagram_media (media_id, product_type) VALUES ($1, $2) ON CONFLICT (media_id) DO NOTHING', [mediaId.slice(0, 100), v?.media?.media_product_type || null]);
  const inserted = await saveInstagramComment(account, { id: v.id, mediaId, parentId: v.parent_id || null, fromId: v?.from?.id, username: v?.from?.username, text: v.text, createdAt: entry?.time });
  return inserted ? 'comment_saved' : 'comment_duplicate';
}

// Pull our posts and their comments (catch-up for anything the webhook missed).
// Every few hours (and the first time) all posts are walked page by page; in between only the
// newest page. Comments are fetched only for posts whose comment count changed since last time.
let instagramCommentsSyncedAt = 0;
// Fresh CDN links to posts / Reels, kept 30 minutes (Instagram's links live for hours).
const instagramMediaLinks = new Map<string, { url: string; video: boolean; at: number }>();
let instagramFullSyncAt = 0;
const IG_FULL_SYNC_MS = 6 * 60 * 60 * 1000;
function instagramNextPage(next: unknown) {
  if (typeof next !== 'string') return '';
  try { return new URL(next).hostname === 'graph.instagram.com' ? next : ''; } catch { return ''; }
}
async function syncInstagramComments(force = false) {
  if (!force && Date.now() - instagramCommentsSyncedAt < 60_000) return { skipped: true };
  const account = await instagramAccount();
  if (!account || instagramNeedsReconnect(account)) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
  const config = instagramConfig();
  const token = await instagramAccessToken(account);
  const auth = { headers: { Authorization: 'Bearer ' + token } };
  instagramCommentsSyncedAt = Date.now();
  const full = force || Date.now() - instagramFullSyncAt > IG_FULL_SYNC_MS;
  const media: any[] = [];
  try {
    const first = new URL(config.graphBase + '/' + encodeURIComponent(account.ig_user_id) + '/media');
    first.searchParams.set('fields', 'id,caption,media_type,media_product_type,thumbnail_url,media_url,permalink,timestamp,comments_count');
    first.searchParams.set('limit', full ? '50' : '25');
    let url = first.toString();
    for (let page = 0; url && page < (full ? 40 : 1); page++) {
      const result: any = await instagramFetch(url, auth);
      media.push(...(Array.isArray(result?.data) ? result.data : []));
      url = instagramNextPage(result?.paging?.next);
    }
  } catch (error: any) {
    instagramCommentsSyncedAt = 0;
    throw new ServiceUnavailableException(instagramCommentsError(error));
  }
  if (full) instagramFullSyncAt = Date.now();
  const known = await pool.query('SELECT media_id, comments_synced_count FROM instagram_media');
  const syncedCount = new Map(known.rows.map((r: any) => [r.media_id, r.comments_synced_count]));
  let saved = 0;
  for (const m of media) {
    await saveInstagramMedia(m);
    const count = Number(m.comments_count) || 0;
    if (!count || syncedCount.get(String(m.id)) === count) continue;
    try {
      const first = new URL(config.graphBase + '/' + encodeURIComponent(m.id) + '/comments');
      first.searchParams.set('fields', 'id,text,timestamp,username,from,hidden,replies{id,text,timestamp,username,from,hidden}');
      first.searchParams.set('limit', '50');
      let url = first.toString();
      for (let page = 0; url && page < 20; page++) {
        const comments: any = await instagramFetch(url, auth);
        for (const c of (Array.isArray(comments?.data) ? comments.data : [])) {
          if (await saveInstagramComment(account, { id: c.id, mediaId: m.id, fromId: c?.from?.id, username: c.username || c?.from?.username, text: c.text, createdAt: c.timestamp, hidden: c.hidden })) saved++;
          for (const r of (Array.isArray(c?.replies?.data) ? c.replies.data : [])) {
            if (await saveInstagramComment(account, { id: r.id, mediaId: m.id, parentId: c.id, fromId: r?.from?.id, username: r.username || r?.from?.username, text: r.text, createdAt: r.timestamp, hidden: r.hidden })) saved++;
          }
        }
        url = instagramNextPage(comments?.paging?.next);
      }
      await pool.query('UPDATE instagram_media SET comments_synced_count = $1 WHERE media_id = $2', [count, String(m.id)]);
    } catch (error: any) {
      console.error('[instagram] comments sync failed for media:', String(error?.message || error).slice(0, 200));
    }
  }
  return { saved, media: media.length, full };
}
function instagramCommentsError(error: any) {
  const text = String(error?.message || error);
  return /permission|scope|not authorized|OAuthException|\(#10\)|\(#200\)/i.test(text)
    ? 'Izohlar uchun Instagram ruxsati yo‘q. Administrator Instagram akkauntini qayta ulashi kerak.'
    : 'Instagram izohlarini olib bo‘lmadi: ' + text.slice(0, 160);
}

// Recent webhook deliveries, so an admin can see why messages do not arrive.
// Written to a file because Passenger runs several app processes that share no memory.
// Holds no message text or tokens: only times, outcomes and shortened account ids.
type InstagramWebhookTrace = { at: string; signature: string; object: string; entryIds: string[]; results: string[] };
const INSTAGRAM_TRACE_FILE = process.env.INSTAGRAM_TRACE_FILE || require('node:path').join(__dirname, '..', 'tmp', 'instagram-webhook-trace.log');
async function traceInstagramWebhook(trace: InstagramWebhookTrace) {
  console.log('[instagram] webhook', JSON.stringify(trace));
  try {
    const fs = require('node:fs/promises');
    await fs.appendFile(INSTAGRAM_TRACE_FILE, JSON.stringify(trace) + '\n');
    const stat = await fs.stat(INSTAGRAM_TRACE_FILE);
    if (stat.size > 64 * 1024) {
      const lines = (await fs.readFile(INSTAGRAM_TRACE_FILE, 'utf8')).trim().split('\n');
      await fs.writeFile(INSTAGRAM_TRACE_FILE, lines.slice(-50).join('\n') + '\n');
    }
  } catch (error: any) {
    console.error('[instagram] trace write failed:', String(error?.message || error).slice(0, 200));
  }
}
// Media fetch outcomes, so an admin can see why a photo or video does not open.
// Holds no links or tokens: only hosts, statuses and content types.
const INSTAGRAM_MEDIA_TRACE_FILE = INSTAGRAM_TRACE_FILE.replace(/\.log$/, '') + '-media.log';
async function traceInstagramMedia(entry: Record<string, unknown>) {
  const line = JSON.stringify({ at: new Date().toISOString(), ...entry });
  console.log('[instagram] media', line);
  try {
    const fs = require('node:fs/promises');
    await fs.appendFile(INSTAGRAM_MEDIA_TRACE_FILE, line + '\n');
    if ((await fs.stat(INSTAGRAM_MEDIA_TRACE_FILE)).size > 64 * 1024) {
      const lines = (await fs.readFile(INSTAGRAM_MEDIA_TRACE_FILE, 'utf8')).trim().split('\n');
      await fs.writeFile(INSTAGRAM_MEDIA_TRACE_FILE, lines.slice(-50).join('\n') + '\n');
    }
  } catch {}
}
async function readInstagramMediaTraces() {
  try {
    const text: string = await require('node:fs/promises').readFile(INSTAGRAM_MEDIA_TRACE_FILE, 'utf8');
    return text.trim().split('\n').filter(Boolean).slice(-20).reverse().map(line => JSON.parse(line));
  } catch {
    return [];
  }
}
function hostOf(value: string) {
  try { return new URL(value).hostname; } catch { return 'invalid'; }
}

async function readInstagramWebhookTraces(): Promise<InstagramWebhookTrace[]> {
  try {
    const text: string = await require('node:fs/promises').readFile(INSTAGRAM_TRACE_FILE, 'utf8');
    return text.trim().split('\n').filter(Boolean).slice(-20).reverse().map(line => JSON.parse(line));
  } catch {
    return [];
  }
}
function maskInstagramId(value: unknown) {
  const text = String(value || '');
  return text.length > 6 ? text.slice(0, 3) + '…' + text.slice(-3) : text;
}

// Meta signs Instagram Login webhooks with the Instagram app secret; some apps sign with the Meta app secret.
function instagramWebhookSecrets() {
  return [process.env.INSTAGRAM_APP_SECRET, ...(process.env.INSTAGRAM_WEBHOOK_SECRETS || '').split(',')]
    .map(value => (value || '').trim())
    .filter(Boolean);
}

// ========================================
// 3. TYPES
// ========================================

interface AuthUser {
  id: number;
  name: string;
  role: string;
}

interface AuthRequest {
  headers: {
    authorization?: string;
  };
  user: AuthUser;
}

// ========================================
// 4. JWT AUTH GUARD
// ========================================

@Injectable()
class AuthGuard implements CanActivate {
  constructor(
    @Inject(JwtService)
    private readonly jwt: JwtService,
  ) {}

  async canActivate(
    context: ExecutionContext,
  ): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthRequest>();

    const authorization = req.headers.authorization;

    if (
      !authorization ||
      !authorization.startsWith('Bearer ')
    ) {
      throw new UnauthorizedException(
        'Avtorizatsiya talab qilinadi',
      );
    }

    const token = authorization.slice(7).trim();

    if (!token) {
      throw new UnauthorizedException(
        'Token mavjud emas',
      );
    }

    let claims: { sub: number };

    try {
      claims = await this.jwt.verifyAsync<{
        sub: number;
      }>(token);
    } catch {
      throw new UnauthorizedException(
        'Sessiya tugagan. Qayta kiring.',
      );
    }

    if (
      !Number.isSafeInteger(claims.sub) ||
      claims.sub <= 0
    ) {
      throw new UnauthorizedException(
        'Token ma’lumotlari noto‘g‘ri',
      );
    }

    // DB errors are not authentication errors.
    const { rows } = await pool.query(
      'SELECT id, name, role FROM users WHERE id = $1 AND deleted_at IS NULL',
      [claims.sub],
    );

    if (!rows[0]) {
      throw new UnauthorizedException(
        'Foydalanuvchi topilmadi',
      );
    }

    req.user = rows[0];

    // Sales managers only work with the leads handed to them: everything else (Instagram,
    // calls, admin, statistics data of others) is closed to them.
    if (rows[0].role === 'sales') {
      const path = String((req as any).originalUrl || (req as any).url || '').split('?')[0];
      if (!SALES_ALLOWED.test(path)) throw new ForbiddenException('Bu bo‘lim sotuv menejeri uchun yopiq');
    }

    return true;
  }
}
const SALES_ALLOWED = /^\/api\/(leads(\/.*)?|users|products|catalog|pbx\/me|me|calls\/web|calls\/\d+\/audio)$/;

// A sales manager may only see and change leads whose salesManagerId is their own id.
function salesOwns(user: AuthUser, data: any) {
  return user.role !== 'sales' || Number(data?.salesManagerId) === Number(user.id);
}
const SALES_STAGE_LABELS: Record<string, string> = {
  assigned: 'Yo‘naltirildi', contacted: 'Bog‘lanildi', quote: 'Hisob / taklif', contract: 'Shartnoma',
  payment: 'To‘lov', closed: 'Yopildi', lost: 'Rad etildi',
};

// ========================================
// 5. RESPONSE MAPPER
// ========================================

function mapped(row: any) {
  return {
    ...row.data,
    id: row.id,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

// ========================================
// 6. API CONTROLLER
// ========================================

// ========================================
// PBX (own Asterisk) — shared helpers
// ========================================

// Give a new lead to the active user with the fewest open leads (admins only if no operators).
async function pickLeadOwner(client: any): Promise<{ id: number } | null> {
  return (await client.query(
    "SELECT u.id, u.role, count(l.id)::int AS open_leads FROM users u " +
    "LEFT JOIN leads l ON l.data->>'operatorId' = u.id::text AND l.data->>'status' NOT IN ('won','lost') " +
    "WHERE u.deleted_at IS NULL GROUP BY u.id, u.role ORDER BY (u.role = 'admin'), open_leads, u.id LIMIT 1",
  )).rows[0] || null;
}

// The customer's lead by phone: an open one first, then the newest.
async function findLeadByPhone(client: any, phone: string) {
  const key = phoneKey(phone);
  if (key.length !== 9) return null;
  const { rows } = await client.query("SELECT id, data, version FROM leads WHERE data->>'phone' LIKE $1 ORDER BY created_at DESC", ['%' + key]);
  return rows.find((row: any) => !['won', 'lost'].includes(row.data?.status)) || rows[0] || null;
}

const MISSED_STATUSES = new Set(['missed', 'busy', 'failed', 'after_hours', 'no_answer']);
const tashkentTime = (date: Date) => date.toLocaleString('ru-RU', { timeZone: 'Asia/Tashkent', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

// A missed inbound call must not be lost: the customer's lead gets a call-back reminder for now,
// or, for an unknown number, a new lead is created with that reminder.
async function recordMissedCall(client: any, call: { id: number; customer_phone: string; started_at: Date; status: string }) {
  const phone = call.customer_phone;
  if (phoneKey(phone).length !== 9) return null;
  const when = tashkentTime(new Date(call.started_at));
  const why = call.status === 'after_hours' ? 'ish vaqtidan tashqari' : 'javobsiz';
  const lead = await findLeadByPhone(client, phone);
  if (lead) {
    const notes = [lead.data.notes, `[Telefon] ${when} — ${why} qo‘ng‘iroq`].filter(Boolean).join('\n').slice(0, 5000);
    const reopen = ['won', 'lost'].includes(lead.data.status) ? {} : { followUpAt: new Date().toISOString() };
    await client.query('UPDATE leads SET data = $1, version = version + 1, updated_at = NOW() WHERE id = $2', [{ ...lead.data, ...reopen, notes }, lead.id]);
    await client.query('INSERT INTO lead_events (lead_id, actor_id, description) VALUES ($1, $2, $3)', [lead.id, lead.data.operatorId, `Javobsiz qo‘ng‘iroq (${when})`]);
    return lead.id;
  }
  const owner = await pickLeadOwner(client);
  if (!owner) return null;
  const { randomUUID } = require('node:crypto');
  const id = randomUUID();
  const data = {
    fullName: 'Qo‘ng‘iroq ' + phone, company: '', industry: '', region: '', city: '',
    customerType: '', products: [], paymentType: 'undecided', offerSent: 'no',
    rejectionReason: '', rejectionOther: '', phone, source: 'phone', sourceOther: '', operatorId: owner.id, status: 'new',
    notes: `[Telefon] ${when} — ${why} qo‘ng‘iroq`, followUpAt: new Date().toISOString(), amount: 0,
  };
  await client.query('INSERT INTO leads (id, data, created_by) VALUES ($1, $2, $3)', [id, data, owner.id]);
  await client.query('INSERT INTO lead_events (lead_id, actor_id, description) VALUES ($1, $2, $3)', [id, owner.id, 'Lead javobsiz qo‘ng‘iroqdan yaratildi']);
  return id;
}

const MISSED_SQL_STATUSES = ['missed', 'busy', 'failed', 'no_answer', 'after_hours'];
// Latest answered call time per customer (last 9 digits) for the numbers in these rows.
async function callbackIndex(rows: any[]) {
  const keys = new Set(rows.filter(r => r.direction === 'inbound' && MISSED_SQL_STATUSES.includes(r.status)).map(r => phoneKey(r.phone)).filter(k => k.length === 9));
  const latest = new Map<string, number>();
  if (!keys.size) return latest;
  const { rows: answered } = await pool.query(
    "SELECT customer_phone AS phone, started_at FROM calls WHERE status IN ('answered','forwarded') AND started_at > NOW() - interval '60 days'",
  );
  for (const r of answered) {
    const key = phoneKey(r.phone);
    if (!keys.has(key)) continue;
    const at = new Date(r.started_at).getTime();
    if (at > (latest.get(key) || 0)) latest.set(key, at);
  }
  return latest;
}
function needsCallback(row: any, answeredAfter: Map<string, number>) {
  if (row.direction !== 'inbound' || !MISSED_SQL_STATUSES.includes(row.status)) return false;
  return (answeredAfter.get(phoneKey(row.phone)) || 0) <= new Date(row.startedAt).getTime();
}

@Controller('api')
class ApiController {
  constructor(
    @Inject(JwtService)
    private readonly jwt: JwtService,
  ) {}

  // ----------------------------------------
  // HEALTH CHECK
  // GET /api/health
  // ----------------------------------------

  @Get('privacy')
  @Header('Content-Type', 'text/html; charset=utf-8')
  privacyPolicy() {
    return PRIVACY_HTML;
  }

  @Get('data-deletion')
  @Header('Content-Type', 'text/html; charset=utf-8')
  dataDeletion() {
    return DATA_DELETION_HTML;
  }

  @Get('health')
  async health() {
    try {
      await pool.query('SELECT 1');

      return {
        ok: true,
        service: 'uat-crm-api',
        database: 'connected',
      };
    } catch {
      throw new ServiceUnavailableException(
        'Database connection unavailable',
      );
    }
  }


  // ----------------------------------------
  // INSTAGRAM DIRECT
  // ----------------------------------------

  @Get('instagram/status')
  @UseGuards(AuthGuard)
  async instagramStatus() {
    const account = await instagramAccount();
    const needsReconnect = instagramNeedsReconnect(account);
    if (account && !needsReconnect) {
      try { await instagramAccessToken(account); } catch {}
    }
    return {
      connected: Boolean(account && !needsReconnect),
      setupReady: instagramIsConfigured(),
      needsReconnect,
      username: account && !needsReconnect ? account.username : null,
      igUserId: account && !needsReconnect ? account.ig_user_id : null,
      connectedAt: account?.connected_at || null,
      tokenExpiresAt: account?.token_expires_at || null,
      webhookSubscribed: Boolean(account?.webhook_subscribed && !needsReconnect),
    };
  }

  @Get('instagram/connect')
  @UseGuards(AuthGuard)
  async instagramConnect(@Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Instagram akkauntini faqat administrator ulashi mumkin');
    const config = instagramConfig();
    const state = await this.jwt.signAsync({ sub: req.user.id, purpose: 'instagram-connect' }, { expiresIn: '10m' });
    if (config.mode === 'instagram') {
      const url = new URL('https://www.instagram.com/oauth/authorize');
      url.searchParams.set('force_reauth', 'true');
      url.searchParams.set('client_id', config.appId);
      url.searchParams.set('redirect_uri', config.redirectUri);
      url.searchParams.set('response_type', 'code');
      url.searchParams.set('scope', 'instagram_business_basic,instagram_business_manage_messages,instagram_business_manage_comments');
      url.searchParams.set('state', state);
      return { url: url.toString() };
    }
    const url = new URL('https://www.facebook.com/dialog/oauth');
    url.searchParams.set('client_id', config.appId);
    url.searchParams.set('config_id', config.configId);
    url.searchParams.set('redirect_uri', config.redirectUri);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('display', 'popup');
    url.searchParams.set('prompt', 'login');
    url.searchParams.set('state', state);
    return { url: url.toString() };
  }

  @Get('instagram/callback')
  async instagramCallback(@Query('code') code: string, @Query('state') state: string, @Query('error') oauthError: string, @Query('error_reason') oauthErrorReason: string, @Query('error_description') oauthErrorDescription: string, @Res() res: any) {
    if (oauthError) {
      console.error('[instagram] Meta login returned an error:', String(oauthError).slice(0, 80), String(oauthErrorReason || '').slice(0, 80), String(oauthErrorDescription || '').slice(0, 300));
      return res.redirect(302, instagramFrontendRedirect('error', '', oauthErrorReason === 'user_denied' ? 'denied' : 'meta_login', String(oauthErrorDescription || oauthError)));
    }
    if (!code || !state) return res.redirect(302, instagramFrontendRedirect('error', '', 'missing_code'));
    try {
      const config = await instagramStep('config', async () => instagramConfig());
      const claims: any = await instagramStep('state', () => this.jwt.verifyAsync(state));
      const userId = Number(claims?.sub);
      if (claims?.purpose !== 'instagram-connect' || !Number.isSafeInteger(userId) || userId < 1) {
        throw new InstagramCallbackError('state', 'State is not an Instagram connect state');
      }
      const user = await instagramStep('state', () => pool.query('SELECT id FROM users WHERE id = $1', [userId]));
      if (!user.rowCount) throw new InstagramCallbackError('state', 'State user no longer exists');

      const { accessToken, expiresAt, igUserId, username } = config.mode === 'instagram'
        ? await instagramLoginExchange(config, code)
        : await unifiedLoginExchange(config, code);
      let webhookSubscribed = false;
      try {
        const subscribeUrl = new URL(config.graphBase + '/' + encodeURIComponent(igUserId) + '/subscribed_apps');
        subscribeUrl.searchParams.set('subscribed_fields', 'messages,comments');
        const subscription: any = await instagramFetch(subscribeUrl.toString(), {
          method: 'POST',
          headers: { Authorization: 'Bearer ' + accessToken },
        });
        webhookSubscribed = subscription.success === true || subscription.success === 'true';
      } catch {
        webhookSubscribed = false;
      }

      await instagramStep('save', () => pool.query(
        'INSERT INTO instagram_accounts (id, ig_user_id, username, access_token_encrypted, token_expires_at, login_type, webhook_subscribed, connected_by, connected_at) ' +
        'VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW()) ' +
        'ON CONFLICT (id) DO UPDATE SET ig_user_id = EXCLUDED.ig_user_id, username = EXCLUDED.username, ' +
        'access_token_encrypted = EXCLUDED.access_token_encrypted, token_expires_at = EXCLUDED.token_expires_at, ' +
        'login_type = EXCLUDED.login_type, webhook_subscribed = EXCLUDED.webhook_subscribed, connected_by = EXCLUDED.connected_by, connected_at = NOW()',
        [INSTAGRAM_SINGLETON_ID, igUserId, username, encryptInstagramToken(accessToken), expiresAt, instagramLoginType(config.mode), webhookSubscribed, userId],
      ));
      return res.redirect(302, instagramFrontendRedirect('connected', webhookSubscribed ? '' : 'check'));
    } catch (error: any) {
      const reason = error instanceof InstagramCallbackError ? error.reason : 'unknown';
      // Meta error texts carry no tokens; they are what an admin needs to fix the app setup.
      const detail = String(error?.message || error).slice(0, 300);
      console.error('[instagram] callback failed at', reason + ':', detail);
      return res.redirect(302, instagramFrontendRedirect('error', '', reason, detail));
    }
  }

  @Post('instagram/disconnect')
  @UseGuards(AuthGuard)
  async instagramDisconnect(@Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Instagram akkauntini faqat administrator uzishi mumkin');
    await pool.query('DELETE FROM instagram_accounts WHERE id = $1', [INSTAGRAM_SINGLETON_ID]);
    return { ok: true };
  }

  @Get('instagram/conversations')
  @UseGuards(AuthGuard)
  async instagramConversations() {
    const { rows } = await pool.query(
      'SELECT id, sender_id AS "senderId", sender_username AS username, last_message_text AS "lastMessage", ' +
      'last_message_at AS "lastMessageAt", last_inbound_at AS "lastInboundAt", unread_count AS "unreadCount", ' +
      '(sender_profile_pic IS NOT NULL) AS "hasAvatar", profile_checked_at AS "profileCheckedAt" ' +
      'FROM instagram_conversations ORDER BY last_message_at DESC LIMIT 200',
    );
    const found = await fillInstagramUsernames(rows);
    return rows.map(({ profileCheckedAt, ...row }: any) => {
      const fresh = found[row.senderId];
      return fresh ? { ...row, username: fresh.username || row.username, hasAvatar: Boolean(fresh.pic) || row.hasAvatar } : row;
    });
  }

  // The customer's profile picture, streamed from Meta (their links cannot be embedded and expire).
  // An expired link is looked up again once.
  @Get('instagram/conversations/:id/avatar')
  @UseGuards(AuthGuard)
  async instagramAvatar(@Param('id') rawId: string, @Res() res: any) {
    const id = parse(z.coerce.number().int().positive(), rawId);
    const row = (await pool.query('SELECT sender_id, sender_profile_pic FROM instagram_conversations WHERE id = $1', [id])).rows[0];
    if (!row) throw new NotFoundException('Instagram suhbati topilmadi');
    const fetchPic = async (url: string | null) => {
      if (!url || !isMetaMediaUrl(url)) return null;
      try {
        const r = await fetch(url, { signal: AbortSignal.timeout(15000) });
        const type = r.headers.get('content-type') || '';
        return r.ok && type.startsWith('image/') && isMetaMediaUrl(r.url) ? r : null;
      } catch { return null; }
    };
    let upstream = await fetchPic(row.sender_profile_pic);
    if (!upstream) {
      const account = await instagramAccount();
      if (account && !instagramNeedsReconnect(account)) {
        try {
          const fresh = await lookupInstagramProfile(account, instagramConfig(), await instagramAccessToken(account), row.sender_id);
          upstream = await fetchPic(fresh.pic);
        } catch { /* fall through to 404 */ }
      }
    }
    if (!upstream?.body) throw new NotFoundException('Profil rasmi yo‘q');
    res.setHeader('Content-Type', upstream.headers.get('content-type'));
    res.setHeader('Cache-Control', 'private, max-age=86400');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const { Readable } = require('node:stream');
    Readable.fromWeb(upstream.body as any).on('error', () => res.destroy()).pipe(res);
  }

  @Get('instagram/conversations/:id/messages')
  @UseGuards(AuthGuard)
  async instagramMessages(@Param('id') rawId: string) {
    const id = parse(z.coerce.number().int().positive(), rawId);
    const conversation = await pool.query('UPDATE instagram_conversations SET unread_count = 0 WHERE id = $1 RETURNING id', [id]);
    if (!conversation.rowCount) throw new NotFoundException('Instagram suhbati topilmadi');
    const { rows } = await pool.query(
      'SELECT id, direction, message_text AS text, attachments, sent_at AS "sentAt" ' +
      'FROM instagram_messages WHERE conversation_id = $1 ORDER BY sent_at DESC, id DESC LIMIT 200',
      [id],
    );
    return rows.reverse();
  }

  // Meta's media hosts refuse to be embedded in other sites, so the inbox loads photos and
  // videos through here. Only Meta hosts are fetched, and only links stored with a message.
  @Get('instagram/messages/:id/attachments/:index')
  @UseGuards(AuthGuard)
  async instagramAttachment(@Param('id') rawId: string, @Param('index') rawIndex: string, @Res() res: any) {
    const id = parse(z.coerce.number().int().positive(), rawId);
    const index = parse(z.coerce.number().int().min(0).max(9), rawIndex);
    const { rows } = await pool.query('SELECT attachments FROM instagram_messages WHERE id = $1', [id]);
    if (!rows[0]) throw new NotFoundException('Instagram xabari topilmadi');
    const attachments = Array.isArray(rows[0].attachments) ? rows[0].attachments : [];
    const url = attachments[index]?.url;
    const base = { messageId: id, index, type: attachments[index]?.type || null, host: typeof url === 'string' ? hostOf(url) : null };
    if (typeof url !== 'string' || !isMetaMediaUrl(url)) {
      await traceInstagramMedia({ ...base, result: 'not_meta_url' });
      throw new NotFoundException('Media topilmadi');
    }
    let upstream: Response;
    try {
      upstream = await fetch(url, { signal: AbortSignal.timeout(30000), headers: { 'User-Agent': 'Mozilla/5.0 (UzAuto CRM media)' } });
    } catch (error: any) {
      await traceInstagramMedia({ ...base, result: 'fetch_error', error: String(error?.message || error).slice(0, 120) });
      throw new ServiceUnavailableException('Media Meta serveridan yuklanmadi');
    }
    const size = Number(upstream.headers.get('content-length') || 0);
    const type = upstream.headers.get('content-type') || 'application/octet-stream';
    const seen = { ...base, status: upstream.status, contentType: type, size, finalHost: hostOf(upstream.url) };
    if (!upstream.ok || !upstream.body || !isMetaMediaUrl(upstream.url)) {
      await traceInstagramMedia({ ...seen, result: 'upstream_refused' });
      throw new HttpException('Media muddati tugagan yoki o‘chirilgan', 410);
    }
    if (size > INSTAGRAM_MEDIA_MAX_BYTES) {
      await traceInstagramMedia({ ...seen, result: 'too_large' });
      throw new HttpException('Media juda katta', 413);
    }
    if (!/^(image|video|audio)\//.test(type)) {
      await traceInstagramMedia({ ...seen, result: 'not_media' });
      throw new HttpException('Bu turdagi media ko‘rsatilmaydi', 415);
    }
    await traceInstagramMedia({ ...seen, result: 'streamed' });
    res.setHeader('Content-Type', type);
    if (size) res.setHeader('Content-Length', String(size));
    res.setHeader('Cache-Control', 'private, max-age=3600');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const { Readable } = require('node:stream');
    Readable.fromWeb(upstream.body as any).on('error', () => res.destroy()).pipe(res);
  }

  @Post('instagram/conversations/:id/messages')
  @UseGuards(AuthGuard)
  async instagramSendMessage(@Param('id') rawId: string, @Body() body: unknown) {
    const id = parse(z.coerce.number().int().positive(), rawId);
    const data = parse(z.object({ text: z.string().trim().min(1).max(1000) }).strict(), body);
    const { rows } = await pool.query(
      'SELECT c.id, c.sender_id, c.last_inbound_at, a.ig_user_id ' +
      'FROM instagram_conversations c JOIN instagram_accounts a ON a.ig_user_id = c.ig_user_id AND a.id = $2 ' +
      'WHERE c.id = $1',
      [id, INSTAGRAM_SINGLETON_ID],
    );
    const conversation = rows[0];
    if (!conversation) throw new NotFoundException('Instagram suhbati topilmadi');
    const lastInboundAt = conversation.last_inbound_at ? new Date(conversation.last_inbound_at).getTime() : 0;
    if (!lastInboundAt || Date.now() - lastInboundAt > INSTAGRAM_24_HOURS_MS) {
      throw new BadRequestException('24 soatlik javob oynasi tugagan. Instagram orqali javob yuborib bo‘lmaydi.');
    }

    const account = await instagramAccount();
    if (!account) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
    const config = instagramConfig();
    const accessToken = await instagramAccessToken(account);
    const sendUrl = config.graphBase + '/' + encodeURIComponent(conversation.ig_user_id) + '/messages';
    let sent: any;
    try {
      sent = await instagramFetch(sendUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + accessToken },
        body: JSON.stringify({ recipient: { id: conversation.sender_id }, message: { text: data.text } }),
      });
    } catch {
      throw new ServiceUnavailableException('Instagram xabarni yubormadi. Ulanishni yoki Meta ruxsatlarini tekshiring.');
    }

    const sentAt = new Date();
    const externalId = String(sent.message_id || sent.id || 'crm:' + randomUUID());
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(
        'INSERT INTO instagram_messages (conversation_id, external_message_id, direction, message_text, attachments, sent_at) ' +
        'VALUES ($1, $2, \'outbound\', $3, \'[]\'::jsonb, $4) ON CONFLICT (external_message_id) DO NOTHING',
        [id, externalId, data.text, sentAt],
      );
      await client.query(
        'UPDATE instagram_conversations SET last_message_text = $1, last_message_at = $2, updated_at = NOW() WHERE id = $3',
        [data.text, sentAt, id],
      );
      await client.query('COMMIT');
    } catch (error) {
      try { await client.query('ROLLBACK'); } catch {}
      throw error;
    } finally {
      client.release();
    }
    return { ok: true, messageId: externalId, sentAt };
  }

  // ---------- Comments on our posts and Reels ----------
  // Posts with their comment threads; "answered" = we replied publicly or in Direct.
  @Get('instagram/comments')
  @UseGuards(AuthGuard)
  async instagramComments(@Query('sync') sync: string) {
    let syncError = '';
    if (sync === '1') {
      try { await syncInstagramComments(); } catch (error: any) { syncError = String(error?.message || error); }
    }
    const { rows } = await pool.query(
      'SELECT comment_id, media_id, parent_id, username, text, is_own, hidden, private_replied_at, created_at FROM instagram_comments ORDER BY created_at DESC LIMIT 10000',
    );
    const media = await pool.query('SELECT media_id, caption, media_type, product_type, permalink, thumbnail_url, posted_at, comments_count FROM instagram_media');
    const mediaById = new Map(media.rows.map((m: any) => [m.media_id, m]));
    const repliesOf = new Map<string, any[]>();
    for (const r of rows) if (r.parent_id) (repliesOf.get(r.parent_id) || repliesOf.set(r.parent_id, []).get(r.parent_id)!).push(r);
    const groups = new Map<string, any>();
    const groupOf = (mediaId: string) => {
      if (!groups.has(mediaId)) {
        const m: any = mediaById.get(mediaId) || {};
        groups.set(mediaId, {
          mediaId, caption: m.caption || '', mediaType: m.media_type || '', productType: m.product_type || '', permalink: m.permalink || '',
          postedAt: m.posted_at || null, hasThumbnail: Boolean(m.thumbnail_url), commentsCount: Number(m.comments_count) || 0, unanswered: 0, lastCommentAt: null, comments: [],
        });
      }
      return groups.get(mediaId);
    };
    for (const m of media.rows) groupOf(m.media_id);
    // Only comments from the last 30 days wait for an answer; older unanswered ones are just old.
    const waitSince = Date.now() - 30 * 24 * 60 * 60 * 1000;
    let unanswered = 0;
    for (const c of rows) {
      if (c.parent_id || c.is_own) continue;
      const replies = (repliesOf.get(c.comment_id) || []).sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime());
      const answered = Boolean(c.private_replied_at) || replies.some(r => r.is_own);
      const waiting = !answered && !c.hidden && new Date(c.created_at).getTime() >= waitSince;
      const group = groupOf(c.media_id);
      if (waiting) { unanswered++; group.unanswered++; }
      if (!group.lastCommentAt) group.lastCommentAt = c.created_at;
      group.comments.push({
        id: c.comment_id, username: c.username || '', text: c.text, createdAt: c.created_at, hidden: c.hidden, answered, waiting,
        privateRepliedAt: c.private_replied_at,
        replies: replies.map(r => ({ id: r.comment_id, username: r.username || '', text: r.text, createdAt: r.created_at, own: r.is_own })),
      });
    }
    const time = (v: any) => (v ? new Date(v).getTime() : 0);
    const list = [...groups.values()].sort((a, b) => (b.unanswered > 0 ? 1 : 0) - (a.unanswered > 0 ? 1 : 0)
      || (a.unanswered > 0 ? time(b.lastCommentAt) - time(a.lastCommentAt) : time(b.postedAt || b.lastCommentAt) - time(a.postedAt || a.lastCommentAt)));
    return { unanswered, media: list, syncError };
  }

  @Post('instagram/comments/:id/reply')
  @UseGuards(AuthGuard)
  async instagramCommentReply(@Req() req: AuthRequest, @Param('id') rawId: string, @Body() body: unknown) {
    const id = parse(z.string().regex(/^\d{1,40}$/), rawId);
    const data = parse(z.object({ text: z.string().trim().min(1).max(1000) }).strict(), body);
    const { rows } = await pool.query('SELECT comment_id, media_id, parent_id FROM instagram_comments WHERE comment_id = $1', [id]);
    if (!rows[0]) throw new NotFoundException('Izoh topilmadi');
    const target = rows[0].parent_id || rows[0].comment_id; // Instagram replies are one level deep
    const account = await instagramAccount();
    if (!account) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
    const config = instagramConfig();
    const token = await instagramAccessToken(account);
    let sent: any;
    try {
      const url = new URL(config.graphBase + '/' + encodeURIComponent(target) + '/replies');
      sent = await instagramFetch(url.toString(), { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: JSON.stringify({ message: data.text }) });
    } catch (error: any) {
      throw new ServiceUnavailableException(instagramCommentsError(error));
    }
    const replyId = String(sent?.id || 'crm:' + randomUUID());
    await saveInstagramComment(account, { id: replyId, mediaId: rows[0].media_id, parentId: target, fromId: account.ig_user_id, username: account.username, text: data.text });
    await pool.query('UPDATE instagram_comments SET replied_by = $1 WHERE comment_id = $2', [req.user.id, replyId]);
    return { ok: true, id: replyId };
  }

  // Private reply: one Direct message to the commenter (Instagram allows it within 7 days).
  @Post('instagram/comments/:id/private-reply')
  @UseGuards(AuthGuard)
  async instagramCommentPrivateReply(@Req() req: AuthRequest, @Param('id') rawId: string, @Body() body: unknown) {
    const id = parse(z.string().regex(/^\d{1,40}$/), rawId);
    const data = parse(z.object({ text: z.string().trim().min(1).max(1000) }).strict(), body);
    const { rows } = await pool.query('SELECT comment_id, created_at, private_replied_at FROM instagram_comments WHERE comment_id = $1 AND is_own = FALSE', [id]);
    if (!rows[0]) throw new NotFoundException('Izoh topilmadi');
    if (rows[0].private_replied_at) throw new ConflictException('Bu izohga Direct orqali allaqachon javob yuborilgan');
    if (Date.now() - new Date(rows[0].created_at).getTime() > 7 * 24 * 60 * 60 * 1000) throw new BadRequestException('Izohga 7 kundan keyin Direct orqali javob yuborib bo‘lmaydi');
    const account = await instagramAccount();
    if (!account) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
    const config = instagramConfig();
    const token = await instagramAccessToken(account);
    try {
      await instagramFetch(config.graphBase + '/' + encodeURIComponent(account.ig_user_id) + '/messages', {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
        body: JSON.stringify({ recipient: { comment_id: id }, message: { text: data.text } }),
      });
    } catch (error: any) {
      throw new ServiceUnavailableException(instagramCommentsError(error));
    }
    await pool.query('UPDATE instagram_comments SET private_replied_at = NOW(), replied_by = $1 WHERE comment_id = $2', [req.user.id, id]);
    return { ok: true };
  }

  @Post('instagram/comments/:id/hide')
  @UseGuards(AuthGuard)
  async instagramCommentHide(@Param('id') rawId: string, @Body() body: unknown) {
    const id = parse(z.string().regex(/^\d{1,40}$/), rawId);
    const data = parse(z.object({ hidden: z.boolean() }).strict(), body);
    const { rowCount } = await pool.query('SELECT 1 FROM instagram_comments WHERE comment_id = $1', [id]);
    if (!rowCount) throw new NotFoundException('Izoh topilmadi');
    const account = await instagramAccount();
    if (!account) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
    const config = instagramConfig();
    const token = await instagramAccessToken(account);
    try {
      const url = new URL(config.graphBase + '/' + encodeURIComponent(id));
      url.searchParams.set('hide', String(data.hidden));
      await instagramFetch(url.toString(), { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
    } catch (error: any) {
      throw new ServiceUnavailableException(instagramCommentsError(error));
    }
    await pool.query('UPDATE instagram_comments SET hidden = $1 WHERE comment_id = $2', [data.hidden, id]);
    return { ok: true };
  }

  // A fresh Instagram CDN link to the post / Reel, so the browser can play it straight from the
  // CDN (fast, with seeking). The streamed /content endpoint below is the fallback.
  @Get('instagram/media/:id/link')
  @UseGuards(AuthGuard)
  async instagramMediaLink(@Param('id') rawId: string) {
    const id = parse(z.string().regex(/^\d{1,40}$/), rawId);
    const cached = instagramMediaLinks.get(id);
    if (cached && Date.now() - cached.at < 30 * 60 * 1000) return { url: cached.url, video: cached.video };
    const { rowCount } = await pool.query('SELECT 1 FROM instagram_media WHERE media_id = $1', [id]);
    if (!rowCount) throw new NotFoundException('Post topilmadi');
    const account = await instagramAccount();
    if (!account) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
    const config = instagramConfig();
    const token = await instagramAccessToken(account);
    let fresh: any;
    try {
      const url = new URL(config.graphBase + '/' + encodeURIComponent(id));
      url.searchParams.set('fields', 'media_type,media_url');
      fresh = await instagramFetch(url.toString(), { headers: { Authorization: 'Bearer ' + token } });
    } catch (error: any) {
      throw new ServiceUnavailableException(instagramCommentsError(error));
    }
    const link = typeof fresh?.media_url === 'string' ? fresh.media_url : '';
    if (!link || !isMetaMediaUrl(link)) throw new NotFoundException('Media topilmadi');
    const result = { url: link, video: fresh.media_type === 'VIDEO' };
    if (instagramMediaLinks.size > 500) instagramMediaLinks.clear();
    instagramMediaLinks.set(id, { ...result, at: Date.now() });
    return result;
  }

  // The post / Reel itself (video or picture), streamed through the API so it plays inside the
  // CRM even when instagram.com is rate-limiting the operator's browser. The CDN link is asked
  // for fresh each time (they expire).
  @Get('instagram/media/:id/content')
  @UseGuards(AuthGuard)
  async instagramMediaContent(@Param('id') rawId: string, @Res() res: any) {
    const id = parse(z.string().regex(/^\d{1,40}$/), rawId);
    const { rowCount } = await pool.query('SELECT 1 FROM instagram_media WHERE media_id = $1', [id]);
    if (!rowCount) throw new NotFoundException('Post topilmadi');
    const account = await instagramAccount();
    if (!account) throw new ServiceUnavailableException('Instagram akkaunti ulanmagan');
    const config = instagramConfig();
    const token = await instagramAccessToken(account);
    let link = '';
    try {
      const url = new URL(config.graphBase + '/' + encodeURIComponent(id));
      url.searchParams.set('fields', 'media_type,media_url');
      const fresh: any = await instagramFetch(url.toString(), { headers: { Authorization: 'Bearer ' + token } });
      link = typeof fresh.media_url === 'string' ? fresh.media_url : '';
    } catch (error: any) {
      throw new ServiceUnavailableException(instagramCommentsError(error));
    }
    if (!link || !isMetaMediaUrl(link)) throw new NotFoundException('Media topilmadi');
    let upstream: Response;
    try {
      upstream = await fetch(link, { signal: AbortSignal.timeout(60000), headers: { 'User-Agent': 'Mozilla/5.0 (UzAuto CRM media)' } });
    } catch {
      throw new ServiceUnavailableException('Media Instagram serveridan yuklanmadi');
    }
    const size = Number(upstream.headers.get('content-length') || 0);
    const type = upstream.headers.get('content-type') || '';
    if (!upstream.ok || !upstream.body || !isMetaMediaUrl(upstream.url || link)) throw new HttpException('Media muddati tugagan yoki o‘chirilgan', 410);
    if (size > INSTAGRAM_MEDIA_MAX_BYTES) throw new HttpException('Media juda katta', 413);
    if (!/^(image|video)\//.test(type)) throw new HttpException('Bu turdagi media ko‘rsatilmaydi', 415);
    res.setHeader('Content-Type', type);
    if (size) res.setHeader('Content-Length', String(size));
    res.setHeader('Cache-Control', 'private, max-age=600');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const { Readable } = require('node:stream');
    Readable.fromWeb(upstream.body as any).on('error', () => res.destroy()).pipe(res);
  }

  // Post / Reel cover, streamed through the API (Instagram CDN links expire; refreshed on failure).
  @Get('instagram/media/:id/thumbnail')
  @UseGuards(AuthGuard)
  async instagramMediaThumbnail(@Param('id') rawId: string, @Res() res: any) {
    const id = parse(z.string().regex(/^\d{1,40}$/), rawId);
    const { rows } = await pool.query('SELECT thumbnail_url FROM instagram_media WHERE media_id = $1', [id]);
    if (!rows[0]) throw new NotFoundException('Post topilmadi');
    const allowed = (u: string) => { try { const h = new URL(u).hostname; return /(^|\.)(cdninstagram\.com|fbcdn\.net)$/.test(h); } catch { return false; } };
    let link = rows[0].thumbnail_url || '';
    let upstream = link && allowed(link) ? await fetch(link, { signal: AbortSignal.timeout(15000) }).catch(() => null) : null;
    if (!upstream || !upstream.ok) {
      try {
        const account = await instagramAccount();
        const config = instagramConfig();
        const token = await instagramAccessToken(account);
        const url = new URL(config.graphBase + '/' + encodeURIComponent(id));
        url.searchParams.set('fields', 'thumbnail_url,media_url');
        const fresh: any = await instagramFetch(url.toString(), { headers: { Authorization: 'Bearer ' + token } });
        link = [fresh.thumbnail_url, fresh.media_url].find((u: any) => typeof u === 'string' && u.startsWith('https://')) || '';
        if (link) await pool.query('UPDATE instagram_media SET thumbnail_url = $1 WHERE media_id = $2', [link.slice(0, 2000), id]);
        upstream = link && allowed(link) ? await fetch(link, { signal: AbortSignal.timeout(15000) }).catch(() => null) : null;
      } catch { upstream = null; }
    }
    const type = upstream?.headers.get('content-type') || '';
    if (!upstream || !upstream.ok || !upstream.body || !type.startsWith('image/')) throw new NotFoundException('Rasm topilmadi');
    res.setHeader('Content-Type', type);
    res.setHeader('Cache-Control', 'private, max-age=3600');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const { Readable } = require('node:stream');
    Readable.fromWeb(upstream.body as any).on('error', () => res.destroy()).pipe(res);
  }

  @Get('instagram/webhook')
  async instagramWebhookVerify(@Query('hub.mode') mode: string, @Query('hub.verify_token') verifyToken: string, @Query('hub.challenge') challenge: string, @Res() res: any) {
    const expected = process.env.INSTAGRAM_WEBHOOK_VERIFY_TOKEN || '';
    if (!expected || mode !== 'subscribe' || !constantTimeTextEqual(verifyToken || '', expected)) {
      return res.status(403).type('text/plain').send('Forbidden');
    }
    return res.status(200).type('text/plain').send(challenge || '');
  }

  @Post('instagram/webhook')
  @HttpCode(200)
  async instagramWebhook(@Req() req: any) {
    const secrets = instagramWebhookSecrets();
    const rawBody = req.rawBody;
    const signature = String(req.headers?.['x-hub-signature-256'] || '');
    const trace: InstagramWebhookTrace = {
      at: new Date().toISOString(),
      signature: 'ok',
      object: String(req.body?.object || '').slice(0, 40),
      entryIds: (Array.isArray(req.body?.entry) ? req.body.entry : []).slice(0, 5).map((entry: any) => maskInstagramId(entry?.id)),
      results: [],
    };
    if (!secrets.length || !Buffer.isBuffer(rawBody) || !signature.startsWith('sha256=')) {
      trace.signature = !secrets.length ? 'no_secret' : !signature ? 'missing' : 'no_raw_body';
      await traceInstagramWebhook(trace);
      throw new UnauthorizedException('Instagram webhook imzosi noto‘g‘ri');
    }
    const matched = secrets.findIndex(secret => constantTimeTextEqual(signature, 'sha256=' + createHmac('sha256', secret).update(rawBody).digest('hex')));
    if (matched < 0) {
      trace.signature = 'mismatch';
      await traceInstagramWebhook(trace);
      throw new UnauthorizedException('Instagram webhook imzosi noto‘g‘ri');
    }
    trace.signature = matched === 0 ? 'ok' : 'ok_extra_secret';
    try {
      trace.results = await persistInstagramWebhook(req.body);
    } catch (error: any) {
      trace.results = ['error: ' + String(error?.message || error).slice(0, 120)];
      await traceInstagramWebhook(trace);
      throw error;
    }
    await traceInstagramWebhook(trace);
    return { received: true };
  }

  // Admin diagnostics: recent webhook deliveries and the connected account id, without message content.
  @Get('instagram/webhook-trace')
  async instagramWebhookTrace(@Query('token') token: string) {
    const expected = process.env.INSTAGRAM_WEBHOOK_VERIFY_TOKEN || '';
    if (!expected || !constantTimeTextEqual(token || '', expected)) throw new ForbiddenException('Forbidden');
    const account = await instagramAccount();
    return {
      now: new Date().toISOString(),
      connectedAccountId: maskInstagramId(account?.ig_user_id),
      loginType: account?.login_type || null,
      webhookSubscribed: Boolean(account?.webhook_subscribed),
      extraSecrets: instagramWebhookSecrets().length - 1,
      deliveries: await readInstagramWebhookTraces(),
      media: await readInstagramMediaTraces(),
    };
  }

  // ----------------------------------------
  // LOGIN
  // POST /api/auth/login
  // ----------------------------------------

  // ----------------------------------------
  // PBX: events from Asterisk, call log, recordings, the browser phone's settings
  // ----------------------------------------

  @Post('pbx/events')
  @HttpCode(200)
  async pbxEvent(@Req() req: any, @Body() body: unknown) {
    const config = pbxConfig();
    if (!config) throw new ServiceUnavailableException('ATS sozlanmagan');
    if (!verifyPbxSignature(req.rawBody, String(req.headers?.['x-pbx-signature'] || ''), config.eventSecret)) {
      throw new UnauthorizedException('ATS imzosi noto‘g‘ri');
    }
    const e = parse(z.object({
      event: z.enum(['start', 'answer', 'end']),
      callId: z.string().trim().min(1).max(120),
      direction: z.enum(['inbound', 'outbound']),
      phone: z.string().trim().max(40).optional().default(''),
      extension: z.string().trim().max(20).optional().default(''),
      status: z.enum(['answered', 'missed', 'busy', 'failed', 'no_answer', 'after_hours', 'forwarded']).optional(),
      duration: z.coerce.number().int().min(0).max(86400).optional(),
      recording: z.string().regex(/^[A-Za-z0-9._-]{1,200}$/).optional(),
    }).passthrough(), body);
    const phone = normalizePhone(e.phone || "");
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const userId = e.extension ? (await client.query('SELECT id FROM users WHERE sip_extension = $1 AND deleted_at IS NULL', [e.extension])).rows[0]?.id ?? null : null;
      let call = (await client.query('SELECT * FROM calls WHERE pbx_id = $1 FOR UPDATE', [e.callId])).rows[0];
      if (!call) {
        const lead = phone ? await findLeadByPhone(client, phone) : null;
        call = (await client.query(
          'INSERT INTO calls (pbx_id, direction, customer_phone, extension, user_id, status, lead_id) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *',
          [e.callId, e.direction, phone, e.extension, userId, 'ringing', lead?.id ?? null],
        )).rows[0];
      }
      if (e.event === 'answer') {
        call = (await client.query(
          "UPDATE calls SET status = 'answered', answered_at = COALESCE(answered_at, NOW()), extension = COALESCE(NULLIF($2::text, ''), extension), user_id = COALESCE($3::int, user_id) WHERE id = $1 RETURNING *",
          [call.id, e.extension, userId],
        )).rows[0];
      }
      if (e.event === 'end') {
        const status = e.status || (call.answered_at ? 'answered' : 'missed');
        call = (await client.query(
          'UPDATE calls SET status = $2, ended_at = NOW(), duration_sec = $3, recording = COALESCE($4::text, recording), extension = COALESCE(NULLIF($5::text, \'\'), extension), user_id = COALESCE($6::int, user_id) WHERE id = $1 RETURNING *',
          [call.id, status, e.duration ?? 0, e.recording ?? null, e.extension, userId],
        )).rows[0];
        if (call.direction === 'inbound' && MISSED_STATUSES.has(status)) {
          const leadId = await recordMissedCall(client, call);
          if (leadId && !call.lead_id) await client.query('UPDATE calls SET lead_id = $2 WHERE id = $1', [call.id, leadId]);
        }
      }
      await client.query('COMMIT');
      return { ok: true, id: call.id };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  // What the browser phone needs to register: only for users with an extension.
  // A user with a provider account (CallFlow login and password, entered by the admin) registers
  // straight with the provider; otherwise the own PBX is used when it is configured.
  @Get('pbx/me')
  @UseGuards(AuthGuard)
  @Header('Cache-Control', 'no-store')
  async pbxMe(@Req() req: AuthRequest) {
    const user = (await pool.query('SELECT sip_extension, sip_login, sip_password_enc FROM users WHERE id = $1', [req.user.id])).rows[0];
    if (user?.sip_login && user?.sip_password_enc) {
      const password = openSecret(user.sip_password_enc);
      if (!password) return { enabled: false, reason: 'bad_secret' };
      return { enabled: true, provider: 'callflow', ...providerPhone(), extension: user.sip_login, password, record: true };
    }
    const config = pbxConfig();
    if (!config) return { enabled: false, reason: 'not_configured' };
    const ext = user?.sip_extension;
    if (!ext) return { enabled: false, reason: 'no_extension' };
    return { enabled: true, wsUrl: config.wsUrl, domain: config.sipDomain, extension: ext, password: sipPassword(config.sipSecret, ext) };
  }

  // Call log. Filters: leadId, phone (any digits), direction, missed=1, from/to (YYYY-MM-DD), limit.
  // A missed inbound call is "needsCallback" until a later answered call with that number exists.
  @Get('calls')
  @UseGuards(AuthGuard)
  async callList(@Query() q: Record<string, string>) {
    const limit = Math.min(Math.max(Number(q.limit) || 100, 1), 500);
    const where: string[] = [];
    const params: any[] = [];
    const placeholder = (value: any) => { params.push(value); return '$' + params.length; };
    const leadClause: string[] = [];
    if (q.leadId) leadClause.push('c.lead_id = ' + placeholder(parse(idSchema, q.leadId)));
    const digits = String(q.phone || '').replace(/\D/g, '');
    if (digits.length >= 3) leadClause.push('c.customer_phone LIKE ' + placeholder('%' + digits.slice(-9) + '%'));
    if (leadClause.length) where.push('(' + leadClause.join(' OR ') + ')');
    if (q.direction === 'inbound' || q.direction === 'outbound') where.push('c.direction = ' + placeholder(q.direction));
    if (q.missed === '1') where.push("c.direction = 'inbound' AND c.status IN ('missed','busy','failed','no_answer','after_hours')");
    if (/^\d{4}-\d{2}-\d{2}$/.test(q.from || '')) where.push('c.started_at >= ' + placeholder(q.from) + '::date');
    if (/^\d{4}-\d{2}-\d{2}$/.test(q.to || '')) where.push('c.started_at < (' + placeholder(q.to) + '::date + 1)');
    const limitRef = placeholder(limit);
    const { rows } = await pool.query(
      'SELECT c.id, c.direction, c.customer_phone AS phone, c.extension, c.status, c.started_at AS "startedAt", c.answered_at AS "answeredAt", ' +
      'c.ended_at AS "endedAt", c.duration_sec AS duration, (c.recording IS NOT NULL) AS "hasRecording", c.lead_id AS "leadId", u.name AS operator, ' +
      "l.data->>'fullName' AS \"leadName\" " +
      'FROM calls c LEFT JOIN users u ON u.id = c.user_id LEFT JOIN leads l ON l.id = c.lead_id ' +
      (where.length ? 'WHERE ' + where.join(' AND ') + ' ' : '') + 'ORDER BY c.started_at DESC LIMIT ' + limitRef,
      params,
    );
    const answeredAfter = await callbackIndex(rows);
    return rows.map((row: any) => ({ ...row, needsCallback: needsCallback(row, answeredAfter) }));
  }

  // A call made or taken in the browser phone (provider account): the browser reports it when it
  // ends. Missed inbound calls become call-backs, as with the own PBX.
  @Post('calls/web')
  @UseGuards(AuthGuard)
  async webCall(@Body() body: unknown, @Req() req: AuthRequest) {
    const e = parse(z.object({
      sipCallId: z.string().trim().min(1).max(200),
      direction: z.enum(['inbound', 'outbound']),
      phone: z.string().trim().max(40).default(''),
      status: z.enum(['answered', 'missed', 'busy', 'failed', 'no_answer']),
      startedAt: z.string().datetime({ offset: true }).optional(),
      durationSec: z.coerce.number().int().min(0).max(86400).default(0),
    }).strict(), body);
    const phone = normalizePhone(e.phone || "");
    const started = e.startedAt && Math.abs(Date.now() - Date.parse(e.startedAt)) < 86400000 ? new Date(e.startedAt) : new Date();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const me = (await client.query('SELECT sip_login, sip_extension FROM users WHERE id = $1', [req.user.id])).rows[0];
      const pbxId = `web:${req.user.id}:${e.sipCallId}`;
      const old = (await client.query('SELECT id FROM calls WHERE pbx_id = $1', [pbxId])).rows[0];
      if (old) { await client.query('COMMIT'); return { id: old.id }; }
      // A call ringing several operators at once is reported missed by each of them: keep one.
      if (e.direction === 'inbound' && e.status !== 'answered' && phone) {
        const twin = (await client.query("SELECT id FROM calls WHERE pbx_id LIKE 'web:%' AND direction = 'inbound' AND customer_phone = $1 AND started_at > $2", [phone, new Date(started.getTime() - 120000)])).rows[0];
        if (twin) { await client.query('COMMIT'); return { id: twin.id, duplicate: true }; }
      }
      const lead = phone ? await findLeadByPhone(client, phone) : null;
      const answered = e.status === 'answered';
      const call = (await client.query(
        `INSERT INTO calls (pbx_id, direction, customer_phone, extension, user_id, status, started_at, answered_at, ended_at, duration_sec, lead_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), $9, $10) RETURNING *`,
        [pbxId, e.direction, phone, me?.sip_login || me?.sip_extension || '', req.user.id, e.status, started, answered ? new Date(Math.max(started.getTime(), Date.now() - (e.durationSec ?? 0) * 1000)) : null, answered ? (e.durationSec ?? 0) : 0, lead?.id ?? null],
      )).rows[0];
      if (call.direction === 'inbound' && MISSED_STATUSES.has(e.status)) {
        const leadId = await recordMissedCall(client, call);
        if (leadId && !call.lead_id) await client.query('UPDATE calls SET lead_id = $2 WHERE id = $1', [call.id, leadId]);
      }
      await client.query('COMMIT');
      return { id: call.id };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  // The recording of a browser-phone call (both voices), sent once by the operator who had the call.
  @Post('calls/:id/audio')
  @UseGuards(AuthGuard)
  async uploadCallAudio(@Param('id') rawId: string, @Req() req: any) {
    const id = parse(z.coerce.number().int().positive(), rawId);
    const mime = String(req.headers?.['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (!['audio/webm', 'audio/ogg', 'audio/mp4'].includes(mime)) throw new BadRequestException('Audio formati noto‘g‘ri');
    const data: Buffer = req.body;
    if (!Buffer.isBuffer(data) || data.length < 100) throw new BadRequestException('Audio bo‘sh');
    const call = (await pool.query('SELECT id, user_id, recording FROM calls WHERE id = $1', [id])).rows[0];
    if (!call || (call.user_id !== req.user.id && req.user.role !== 'admin')) throw new NotFoundException('Qo‘ng‘iroq topilmadi');
    if (call.recording) return { ok: true, duplicate: true };
    await pool.query('INSERT INTO call_audio (call_id, mime, size, data) VALUES ($1, $2, $3, $4) ON CONFLICT (call_id) DO NOTHING', [id, mime, data.length, data]);
    await pool.query("UPDATE calls SET recording = 'web' WHERE id = $1", [id]);
    return { ok: true };
  }

  // Missed inbound calls of the last 7 days still waiting for a call back (sidebar badge).
  @Get('calls/missed-count')
  @UseGuards(AuthGuard)
  async missedCount() {
    const { rows } = await pool.query(
      "SELECT id, direction, customer_phone AS phone, status, started_at AS \"startedAt\" FROM calls WHERE direction = 'inbound' AND status IN ('missed','busy','failed','no_answer','after_hours') AND started_at > NOW() - interval '7 days' ORDER BY started_at DESC LIMIT 500",
    );
    const answeredAfter = await callbackIndex(rows);
    const seen = new Set<string>();
    let count = 0;
    for (const row of rows) {
      const key = phoneKey(row.phone);
      if (!key || seen.has(key)) continue;
      seen.add(key);
      if (needsCallback(row, answeredAfter)) count++;
    }
    return { count };
  }

  @Get('calls/:id/recording')
  @UseGuards(AuthGuard)
  async callRecording(@Param('id') rawId: string, @Res() res: any) {
    const id = parse(z.coerce.number().int().positive(), rawId);
    const file = (await pool.query('SELECT recording FROM calls WHERE id = $1', [id])).rows[0]?.recording;
    if (!file) throw new NotFoundException('Yozuv yo‘q');
    if (file === 'web') {
      const audio = (await pool.query('SELECT mime, data FROM call_audio WHERE call_id = $1', [id])).rows[0];
      if (!audio) throw new NotFoundException('Yozuv topilmadi');
      const data: Buffer = Buffer.isBuffer(audio.data) ? audio.data : Buffer.from(audio.data);
      res.setHeader('Content-Type', audio.mime);
      res.setHeader('Content-Length', String(data.length));
      res.setHeader('Cache-Control', 'private, max-age=3600');
      return res.end(data);
    }
    const config = pbxConfig();
    if (!config?.recordingsUrl) throw new ServiceUnavailableException('ATS sozlanmagan');
    let upstream: Response;
    try {
      upstream = await fetch(recordingUrl(config, file), { signal: AbortSignal.timeout(30000) });
    } catch {
      throw new ServiceUnavailableException('ATS serveri javob bermadi');
    }
    if (!upstream.ok || !upstream.body) throw new NotFoundException('Yozuv topilmadi');
    res.setHeader('Content-Type', upstream.headers.get('content-type') || 'audio/mpeg');
    const size = upstream.headers.get('content-length');
    if (size) res.setHeader('Content-Length', size);
    res.setHeader('Cache-Control', 'private, max-age=3600');
    const { Readable } = require('node:stream');
    Readable.fromWeb(upstream.body as any).on('error', () => res.destroy()).pipe(res);
  }

  // Leads from the public website (uzautotrailer.uz forms). No login: the site posts here
  // from the visitor's browser. Guarded by a per-IP rate limit (see start()), a honeypot field,
  // strict validation and de-duplication: a repeat from the same phone within 24 hours is added
  // to the existing lead's notes instead of creating a new lead.
  @Post('public/site-leads')
  @HttpCode(201)
  async siteLead(@Body() body: unknown) {
    const data = parse(z.object({
      name: z.string().trim().min(2).max(120),
      phone: z.string().trim().max(32),
      message: z.string().trim().max(2000).optional().default(''),
      source: z.string().trim().max(40).optional().default(''),
      page: z.string().trim().max(300).optional().default(''),
      product: z.string().trim().max(250).optional().default(''),
      website: z.string().max(200).optional().default(''), // honeypot: people leave it empty
    }).passthrough(), body);
    if (data.website) return { ok: true }; // a bot filled the hidden field; pretend success
    const digits = data.phone.replace(/\D/g, '');
    const phone = digits.length === 9 ? '+998' + digits : digits.length === 12 && digits.startsWith('998') ? '+' + digits : '';
    if (!/^\+998\d{9}$/.test(phone)) throw new BadRequestException('Telefon raqami noto‘g‘ri');
    const kind = ({ callback: 'Qayta qo‘ng‘iroq so‘rovi', home_application: 'Bosh sahifadagi ariza', contact: 'Aloqa formasi', price: 'Narx so‘rovi' } as Record<string, string>)[data.source || ''] || 'Saytdan ariza';
    const note = [`[Sayt] ${kind}`, data.product && `Mahsulot: ${data.product}`, data.message, data.page && `Sahifa: ${data.page}`].filter(Boolean).join('\n').slice(0, 3000);
    const product = matchSiteProduct(await siteCatalog(), [data.product, data.message, data.page].join('\n'));

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(8241003)');
      const recent = (await client.query(
        "SELECT id, data FROM leads WHERE data->>'phone' = $1 AND created_at > NOW() - interval '24 hours' ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
        [phone],
      )).rows[0];
      if (recent) {
        const notes = [recent.data.notes, note].filter(Boolean).join('\n\n').slice(0, 5000);
        const had = Array.isArray(recent.data.products) ? recent.data.products : [];
        const products = product && !had.some((p: any) => p.id === product.id) ? [...had, product].slice(0, 30) : had;
        await client.query('UPDATE leads SET data = $1, version = version + 1, updated_at = NOW() WHERE id = $2', [{ ...recent.data, notes, products }, recent.id]);
        await client.query('INSERT INTO lead_events (lead_id, actor_id, description) VALUES ($1, $2, $3)', [recent.id, recent.data.operatorId, 'Saytdan qayta murojaat']);
        await client.query('COMMIT');
        return { ok: true, duplicate: true };
      }
      const owner = await pickLeadOwner(client);
      if (!owner) throw new ServiceUnavailableException('CRM foydalanuvchisi yo‘q');
      const lead = {
        fullName: data.name, company: '', industry: '', region: '', city: '',
        customerType: '', products: product ? [product] : [],
        paymentType: 'undecided', offerSent: 'no', rejectionReason: '', rejectionOther: '',
        phone, source: 'website', sourceOther: '', operatorId: owner.id, status: 'new', notes: note, followUpAt: null, amount: 0,
      };
      const id = randomUUID();
      await client.query('INSERT INTO leads (id, data, created_by) VALUES ($1, $2, $3)', [id, lead, owner.id]);
      await client.query('INSERT INTO lead_events (lead_id, actor_id, description) VALUES ($1, $2, $3)', [id, owner.id, 'Lead saytdan keldi']);
      await client.query('COMMIT');
      return { ok: true };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  @Post('auth/login')
  async login(@Body() body: unknown) {
    const data = parse(loginSchema, body);

    const username = data.username.toLowerCase();

    const { rows } = await pool.query(
      `SELECT id, name, role, password_hash
       FROM users
       WHERE username = $1 AND deleted_at IS NULL`,
      [username],
    );

    const user = rows[0];

    if (
      !user ||
      !(await compare(data.password, user.password_hash))
    ) {
      throw new UnauthorizedException(
        'Login yoki parol noto‘g‘ri',
      );
    }

    const token = await this.jwt.signAsync({
      sub: user.id,
    });

    return {
      token,
      user: {
        id: user.id,
        name: user.name,
        role: user.role,
        username: user.username,
      },
    };
  }

  // ----------------------------------------
  // USERS
  // GET /api/users
  // ----------------------------------------

  @Get('admin/users')
  @UseGuards(AuthGuard)
  async adminUsers(@Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Administrator huquqi talab qilinadi');
    return (await pool.query("SELECT u.id, u.username, u.name, u.role, u.sip_extension AS \"sipExtension\", u.sip_login AS \"sipLogin\", (u.sip_password_enc IS NOT NULL) AS \"hasSipPassword\", count(l.id)::int AS \"leadCount\" FROM users u LEFT JOIN leads l ON l.data->>'operatorId' = u.id::text WHERE u.deleted_at IS NULL GROUP BY u.id, u.username, u.name, u.role, u.sip_extension, u.sip_login, u.sip_password_enc ORDER BY u.id")).rows;
  }

  @Post('admin/users')
  @UseGuards(AuthGuard)
  async createUser(@Body() body: unknown, @Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Administrator huquqi talab qilinadi');
    const data = parse(z.object({
      username: z.string().trim().toLowerCase().regex(/^[a-z0-9._-]{3,60}$/),
      name: z.string().trim().min(2).max(120),
      role: z.enum(['admin', 'operator', 'sales']),
      password: z.string().min(12).max(72).refine(value => Buffer.byteLength(value, 'utf8') <= 72, 'Password must not exceed 72 UTF-8 bytes'),
    }).strict(), body);
    const passwordHash = await hash(data.password, 12);
    try {
      return (await pool.query('INSERT INTO users(username,name,role,password_hash) VALUES($1,$2,$3,$4) RETURNING id,username,name,role', [data.username,data.name,data.role,passwordHash])).rows[0];
    } catch (error: any) {
      if (error.code === '23505') throw new ConflictException('Bu login band');
      throw error;
    }
  }

  @Put('admin/users/:id')
  @UseGuards(AuthGuard)
  async updateUser(@Param('id') rawId: string, @Body() body: unknown, @Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Administrator huquqi talab qilinadi');
    const id = parse(z.coerce.number().int().positive(), rawId);
    const data = parse(z.object({ name:z.string().trim().min(2).max(120), role:z.enum(['admin','operator','sales']), password:z.string().min(12).max(72).refine(value => Buffer.byteLength(value, 'utf8') <= 72, 'Password must not exceed 72 UTF-8 bytes').optional(), sipExtension:z.string().trim().regex(/^\d{3,5}$/, 'Ichki raqam 3–5 ta raqamdan iborat bo‘lsin').nullable().optional().or(z.literal('').transform(() => null)), sipLogin:z.string().trim().regex(/^[A-Za-z0-9._@-]{2,80}$/, 'SIP login noto‘g‘ri').nullable().optional().or(z.literal('').transform(() => null)), sipPassword:z.string().min(4, 'SIP parol juda qisqa').max(128).optional().or(z.literal('').transform(() => undefined)) }).strict(),body);
    if (id === req.user.id && data.role !== 'admin') throw new BadRequestException('O‘z administrator huquqingizni olib tashlay olmaysiz');
    const passwordHash = data.password ? await hash(data.password,12) : null;
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(8241002)');
      const actor = (await client.query('SELECT role FROM users WHERE id=$1',[req.user.id])).rows[0];
      if (actor?.role !== 'admin') throw new ForbiddenException('Administrator huquqi talab qilinadi');
      if (data.sipExtension) {
        const taken = await client.query('SELECT 1 FROM users WHERE sip_extension = $1 AND id <> $2 AND deleted_at IS NULL', [data.sipExtension, id]);
        if (taken.rowCount) throw new ConflictException('Bu ichki raqam boshqa foydalanuvchiga biriktirilgan');
      }
      if (data.sipLogin) {
        const taken = await client.query('SELECT 1 FROM users WHERE sip_login = $1 AND id <> $2 AND deleted_at IS NULL', [data.sipLogin, id]);
        if (taken.rowCount) throw new ConflictException('Bu SIP login boshqa foydalanuvchiga biriktirilgan');
      }
      // Clearing the login also forgets the password; a new password needs a login.
      if (data.sipLogin === null) await client.query('UPDATE users SET sip_login = NULL, sip_password_enc = NULL WHERE id = $1', [id]);
      else {
        if (data.sipLogin) await client.query('UPDATE users SET sip_login = $2 WHERE id = $1', [id, data.sipLogin]);
        if (data.sipPassword) await client.query('UPDATE users SET sip_password_enc = $2 WHERE id = $1', [id, sealSecret(data.sipPassword)]);
      }
      const result = await client.query(
        'UPDATE users SET name=$1,role=$2,password_hash=COALESCE($3,password_hash),sip_extension=CASE WHEN $5::boolean THEN $6::text ELSE sip_extension END WHERE id=$4 AND deleted_at IS NULL RETURNING id,username,name,role,sip_extension AS "sipExtension",sip_login AS "sipLogin",(sip_password_enc IS NOT NULL) AS "hasSipPassword"',
        [data.name,data.role,passwordHash,id,data.sipExtension!==undefined,data.sipExtension ?? null]);
      if (!result.rowCount) throw new NotFoundException('Foydalanuvchi topilmadi');
      await client.query('COMMIT');
      return result.rows[0];
    } catch(error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  }

  // Removes a user: their leads go to another active user, the account can no longer sign in,
  // and the login name is freed. The row stays (soft delete) so lead history keeps its author.
  @Delete('admin/users/:id')
  @UseGuards(AuthGuard)
  async deleteUser(@Param('id') rawId: string, @Body() body: unknown, @Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Administrator huquqi talab qilinadi');
    const id = parse(z.coerce.number().int().positive(), rawId);
    const data = parse(z.object({ transferTo: z.number().int().positive().optional() }).strict(), body ?? {});
    if (id === req.user.id) throw new BadRequestException('O‘zingizni o‘chira olmaysiz');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock(8241002)');
      const target = (await client.query('SELECT id, username, name, role FROM users WHERE id = $1 AND deleted_at IS NULL FOR UPDATE', [id])).rows[0];
      if (!target) throw new NotFoundException('Foydalanuvchi topilmadi');
      if (target.role === 'admin') {
        const admins = await client.query("SELECT count(*)::int AS n FROM users WHERE role = 'admin' AND deleted_at IS NULL AND id <> $1", [id]);
        if (!admins.rows[0].n) throw new BadRequestException('Oxirgi administratorni o‘chirib bo‘lmaydi');
      }
      const owned = await client.query("SELECT id, data FROM leads WHERE data->>'operatorId' = $1 FOR UPDATE", [String(id)]);
      const salesOwned = await client.query("SELECT id, data FROM leads WHERE data->>'salesManagerId' = $1 FOR UPDATE", [String(id)]);
      let heir: any = null;
      if (owned.rowCount || salesOwned.rowCount) {
        if (!data.transferTo || data.transferTo === id) throw new BadRequestException('Leadlarni qaysi foydalanuvchiga o‘tkazishni tanlang');
        heir = (await client.query('SELECT id, name, role FROM users WHERE id = $1 AND deleted_at IS NULL', [data.transferTo])).rows[0];
        if (!heir) throw new BadRequestException('Leadlar o‘tkaziladigan foydalanuvchi topilmadi');
        // A sales manager's leads go to the chosen sales manager, or back to the call centre.
        for (const lead of salesOwned.rows) {
          const toSales = heir.role === 'sales';
          const next = toSales ? { ...lead.data, salesManagerId: heir.id } : { ...lead.data, salesManagerId: null, salesStage: null, handedOffAt: null, handedOffBy: null, salesLostReason: '' };
          await client.query('UPDATE leads SET data = $1, version = version + 1, updated_at = NOW() WHERE id = $2', [next, lead.id]);
          await client.query('INSERT INTO lead_events (lead_id, actor_id, description) VALUES ($1, $2, $3)',
            [lead.id, req.user.id, toSales ? `Sotuv menejeri: ${target.name} → ${heir.name} (foydalanuvchi o‘chirildi)` : `Sotuv bo‘limidan qaytarildi (${target.name} o‘chirildi)`]);
        }
      }
      if (owned.rowCount) {
        // re-read: a lead can be both theirs as operator and as sales manager
        owned.rows = (await client.query("SELECT id, data FROM leads WHERE data->>'operatorId' = $1", [String(id)])).rows;
        if (!heir) throw new BadRequestException('Leadlar o‘tkaziladigan foydalanuvchi topilmadi');
        for (const lead of owned.rows) {
          await client.query('UPDATE leads SET data = $1, version = version + 1, updated_at = NOW() WHERE id = $2', [{ ...lead.data, operatorId: heir.id }, lead.id]);
          await client.query('INSERT INTO lead_events (lead_id, actor_id, description) VALUES ($1, $2, $3)',
            [lead.id, req.user.id, `Mas’ul operator: ${target.name} → ${heir.name} (foydalanuvchi o‘chirildi)`]);
        }
      }
      await client.query('UPDATE users SET deleted_at = NOW(), username = $1, sip_extension = NULL, sip_login = NULL, sip_password_enc = NULL WHERE id = $2', [`${target.username}#deleted-${id}`, id]);
      await client.query('COMMIT');
      return { ok: true, transferred: owned.rowCount || 0, transferTo: heir?.id ?? null };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  @Get('catalog')
  @UseGuards(AuthGuard)
  async catalog() {
    try {
      const response = await fetch(process.env.PRODUCTS_API_URL || 'https://api.uzautotrailer.uz/products', {signal:AbortSignal.timeout(15000)});
      if (!response.ok) throw new Error('Catalog unavailable');
      const rows = await response.json();
      if (!Array.isArray(rows)) throw new Error('Invalid catalog');
      return rows.filter((p: any) => p.isActive !== false);
    } catch { throw new ServiceUnavailableException('Katalogni yuklab bo‘lmadi'); }
  }

  // The signed-in user's own profile: read it, change the name, change the password (needs the current one).
  @Get('me')
  @UseGuards(AuthGuard)
  async me(@Req() req: AuthRequest) {
    const { rows } = await pool.query('SELECT id, username, name, role, sip_extension AS "sipExtension" FROM users WHERE id = $1 AND deleted_at IS NULL', [req.user.id]);
    if (!rows[0]) throw new NotFoundException('Foydalanuvchi topilmadi');
    return rows[0];
  }

  @Put('me')
  @UseGuards(AuthGuard)
  async updateMe(@Body() body: unknown, @Req() req: AuthRequest) {
    const password = z.string().min(12, 'Yangi parol kamida 12 belgidan iborat bo‘lsin').max(72).refine(value => Buffer.byteLength(value, 'utf8') <= 72, 'Parol juda uzun');
    const data = parse(z.object({
      name: z.string().trim().min(2, 'Ism kamida 2 harf bo‘lsin').max(120).optional(),
      currentPassword: z.string().max(200).optional(),
      newPassword: password.optional(),
    }).strict(), body);
    if (data.name === undefined && data.newPassword === undefined) throw new BadRequestException('O‘zgartirish yo‘q');
    let passwordHash: string | null = null;
    if (data.newPassword !== undefined) {
      const row = (await pool.query('SELECT password_hash FROM users WHERE id = $1 AND deleted_at IS NULL', [req.user.id])).rows[0];
      if (!row || !data.currentPassword || !(await compare(data.currentPassword, row.password_hash))) throw new BadRequestException('Joriy parol noto‘g‘ri');
      if (data.currentPassword === data.newPassword) throw new BadRequestException('Yangi parol eskisidan farq qilsin');
      passwordHash = await hash(data.newPassword, 12);
    }
    const { rows } = await pool.query(
      'UPDATE users SET name = COALESCE($1, name), password_hash = COALESCE($2, password_hash) WHERE id = $3 AND deleted_at IS NULL RETURNING id, username, name, role, sip_extension AS "sipExtension"',
      [data.name ?? null, passwordHash, req.user.id]);
    if (!rows[0]) throw new NotFoundException('Foydalanuvchi topilmadi');
    console.log('[users] profile updated', JSON.stringify({ id: req.user.id, name: data.name !== undefined, password: passwordHash !== null, at: new Date().toISOString() }));
    return rows[0];
  }

  @Get('users')
  @UseGuards(AuthGuard)
  async users() {
    const { rows } = await pool.query(
      `SELECT id, name, role
       FROM users
       WHERE deleted_at IS NULL
       ORDER BY id`,
    );

    return rows;
  }

  // ----------------------------------------
  // PRODUCTS
  // GET /api/products
  // ----------------------------------------

  @Get('products')
  @UseGuards(AuthGuard)
  async products() {
    const productsUrl =
      process.env.PRODUCTS_API_URL ||
      'https://api.uzautotrailer.uz/products';

    try {
      const response = await fetch(productsUrl, {
        method: 'GET',
        headers: {
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(12000),
      });

      if (!response.ok) {
        throw new Error(
          `Products API returned ${response.status}`,
        );
      }

      const json = await response.json();

      const result = normalizeProducts(json);

      if (!result.length) {
        throw new Error('Products API returned no products');
      }

      return result;
    } catch (error) {
      console.error('Products API error:', error);

      throw new ServiceUnavailableException(
        'Mahsulot API’siga ulanib bo‘lmadi. Qayta urinib ko‘ring.',
      );
    }
  }

  // ----------------------------------------
  // LEADS LIST
  // GET /api/leads
  // ----------------------------------------

  @Get('leads')
  @UseGuards(AuthGuard)
  async leads(@Req() req: AuthRequest) {
    const { rows } = req.user.role === 'sales'
      ? await pool.query(`SELECT * FROM leads WHERE data->>'salesManagerId' = $1 ORDER BY created_at DESC`, [String(req.user.id)])
      : await pool.query(
      `SELECT *
       FROM leads
       ORDER BY created_at DESC`,
    );

    return rows.map(mapped);
  }

  // ----------------------------------------
  // LEAD HISTORY
  // GET /api/leads/:id/events
  // ----------------------------------------

  @Get('leads/:id/events')
  @UseGuards(AuthGuard)
  async events(@Param('id') rawId: string, @Req() req: AuthRequest) {
    const id = parse(idSchema, rawId);
    if (req.user.role === 'sales') {
      const lead = await pool.query('SELECT data FROM leads WHERE id = $1', [id]);
      if (!lead.rows[0] || !salesOwns(req.user, lead.rows[0].data)) throw new NotFoundException('Lead topilmadi');
    }

    const { rows } = await pool.query(
      `SELECT
         e.id,
         e.description,
         e.created_at AS "createdAt",
         u.name AS actor
       FROM lead_events e
       JOIN users u ON u.id = e.actor_id
       WHERE e.lead_id = $1
       ORDER BY e.id DESC`,
      [id],
    );

    return rows;
  }

  // ----------------------------------------
  // CREATE LEAD
  // POST /api/leads
  // ----------------------------------------

  @Post('leads')
  @UseGuards(AuthGuard)
  async create(
    @Body() body: unknown,
    @Req() req: AuthRequest,
  ) {
    return this.save(body, req.user);
  }

  // ----------------------------------------
  // UPDATE LEAD
  // PUT /api/leads/:id
  // ----------------------------------------

  // Permanently removes a lead and its history. Administrators only.
  @Delete('leads/:id')
  @UseGuards(AuthGuard)
  async removeLead(@Param('id') rawId: string, @Req() req: AuthRequest) {
    if (req.user.role !== 'admin') throw new ForbiddenException('Leadni faqat administrator o‘chira oladi');
    const id = parse(idSchema, rawId);
    const { rows } = await pool.query('DELETE FROM leads WHERE id = $1 RETURNING id, data', [id]);
    if (!rows[0]) throw new NotFoundException('Lead topilmadi');
    // There is no audit table; keep a trace in the server log.
    console.log('[leads] deleted', JSON.stringify({ id, by: req.user.id, name: rows[0].data?.fullName, at: new Date().toISOString() }));
    return { ok: true };
  }

  @Put('leads/:id')
  @UseGuards(AuthGuard)
  async update(
    @Param('id') rawId: string,
    @Body() body: unknown,
    @Req() req: AuthRequest,
  ) {
    const id = parse(idSchema, rawId);

    const payload = parse(
      z.object({
        version: versionSchema,
      }).passthrough(),
      body,
    );

    const { version, ...data } = payload;

    return this.save(
      data,
      req.user,
      id,
      version,
    );
  }

  // ----------------------------------------
  // SAVE LEAD
  // PostgreSQL transaction
  // ----------------------------------------

  // Sales handover rules. Keeps stored sales fields that the body leaves out, then:
  // - call centre (operator/admin) hands a lead to a sales manager (role 'sales'); stage starts at 'assigned';
  // - only the sales manager and admins move the sales stage; operators see it read-only;
  // - a sales manager cannot pass the lead to someone else; leads they create are their own.
  // Returns a history line, or '' when nothing about the handover changed.
  private async applySales(client: any, user: AuthUser, data: any, old: any) {
    for (const key of ['salesManagerId', 'salesStage', 'salesLostReason', 'handedOffAt', 'handedOffBy']) {
      if (data[key] === undefined) data[key] = old[key] ?? (key === 'salesLostReason' ? '' : null);
    }
    if (user.role === 'sales') {
      if (old.salesManagerId == null) { data.salesManagerId = user.id; data.handedOffAt = new Date().toISOString(); data.handedOffBy = user.id; data.salesStage = data.salesStage || 'assigned'; }
      else { data.salesManagerId = old.salesManagerId; data.handedOffAt = old.handedOffAt ?? null; data.handedOffBy = old.handedOffBy ?? null; }
    } else {
      if (user.role !== 'admin') { data.salesStage = old.salesStage ?? null; data.salesLostReason = old.salesLostReason ?? ''; }
      if (data.salesManagerId != null && Number(data.salesManagerId) !== Number(old.salesManagerId)) {
        const target = await client.query("SELECT id, name FROM users WHERE id = $1 AND role = 'sales' AND deleted_at IS NULL", [data.salesManagerId]);
        if (!target.rowCount) throw new BadRequestException('Sotuv menejeri topilmadi');
        data.handedOffAt = new Date().toISOString(); data.handedOffBy = user.id;
        data.salesStage = 'assigned'; data.salesLostReason = '';
        return 'Sotuv bo‘limiga yo‘naltirildi: ' + target.rows[0].name;
      }
      if (data.salesManagerId == null && old.salesManagerId != null) {
        if (user.role !== 'admin') { data.salesManagerId = old.salesManagerId; data.handedOffAt = old.handedOffAt ?? null; data.handedOffBy = old.handedOffBy ?? null; }
        else { data.salesStage = null; data.handedOffAt = null; data.handedOffBy = null; data.salesLostReason = ''; return 'Sotuv bo‘limidan qaytarildi'; }
      }
      data.handedOffAt = data.salesManagerId == null ? null : (old.handedOffAt ?? data.handedOffAt ?? null);
      data.handedOffBy = data.salesManagerId == null ? null : (old.handedOffBy ?? data.handedOffBy ?? null);
    }
    if (data.salesManagerId == null) { data.salesStage = null; return ''; }
    if (!data.salesStage) data.salesStage = 'assigned';
    if (data.salesStage === 'lost' && !String(data.salesLostReason || '').trim()) throw new BadRequestException('Sotuvda rad etilish sababini yozing');
    if (data.salesStage !== 'lost') data.salesLostReason = '';
    if (old.salesStage && old.salesStage !== data.salesStage) return 'Sotuv bosqichi: ' + (SALES_STAGE_LABELS[old.salesStage] || old.salesStage) + ' → ' + (SALES_STAGE_LABELS[data.salesStage] || data.salesStage);
    return '';
  }

  private async save(
    body: unknown,
    user: AuthUser,
    id?: string,
    version?: number,
  ) {
    const actor = user.id;
    const data: any = parse(leadSchema, body);

    const client = await pool.connect();

    let transactionStarted = false;

    try {
      await client.query('BEGIN');
      transactionStarted = true;

      // Verify operator.
      const operator = await client.query(
        'SELECT id FROM users WHERE id = $1 AND deleted_at IS NULL',
        [data.operatorId],
      );

      if (!operator.rowCount) {
        throw new BadRequestException(
          'Operator topilmadi',
        );
      }

      let result;
      let description = 'Lead yaratildi';

      if (id) {
        // Lock existing lead.
        const existing = await client.query(
          `SELECT *
           FROM leads
           WHERE id = $1
           FOR UPDATE`,
          [id],
        );

        const old = existing.rows[0];

        if (!old) {
          throw new NotFoundException(
            'Lead topilmadi',
          );
        }

        // Optimistic concurrency control.
        if (old.version !== version) {
          throw new ConflictException(
            'Lead boshqa operator tomonidan yangilandi. ' +
            'Oynani yopib, yangilangan kartani oching.',
          );
        }

        if (!salesOwns(user, old.data)) throw new NotFoundException('Lead topilmadi');

        description =
          old.data.status !== data.status
            ? `Status: ${old.data.status} → ${data.status}`
            : 'Lead ma’lumotlari yangilandi';
        const sales = await this.applySales(client, user, data, old.data);
        if (sales) description = sales + (old.data.status !== data.status ? '; ' + description : '');

        result = await client.query(
          `UPDATE leads
           SET
             data = $1,
             version = version + 1,
             updated_at = NOW()
           WHERE id = $2
           RETURNING *`,
          [data, id],
        );
      } else {
        const sales = await this.applySales(client, user, data, {});
        if (sales) description += '; ' + sales;
        id = randomUUID();

        result = await client.query(
          `INSERT INTO leads (
             id,
             data,
             created_by
           )
           VALUES ($1, $2, $3)
           RETURNING *`,
          [id, data, actor],
        );
      }

      // Add activity history.
      await client.query(
        `INSERT INTO lead_events (
           lead_id,
           actor_id,
           description
         )
         VALUES ($1, $2, $3)`,
        [id, actor, description],
      );

      await client.query('COMMIT');
      transactionStarted = false;

      return mapped(result.rows[0]);
    } catch (error) {
      if (transactionStarted) {
        try {
          await client.query('ROLLBACK');
        } catch (rollbackError) {
          console.error(
            'Transaction rollback failed:',
            rollbackError,
          );
        }
      }

      if (error instanceof HttpException) {
        throw error;
      }

      console.error('Lead save error:', error);

      throw new InternalServerErrorException(
        'Lead saqlashda server xatosi yuz berdi',
      );
    } finally {
      client.release();
    }
  }
}

// ========================================
// 7. APP MODULE
// ========================================

@Module({
  imports: [
    JwtModule.register({
      secret,
      signOptions: {
        expiresIn: '8h',
        algorithm: 'HS256',
      },
    }),
  ],
  controllers: [ApiController],
  providers: [AuthGuard],
})
class AppModule {}

// ========================================
// 8. START APPLICATION
// ========================================

const meLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false,
  message: { statusCode: 429, message: 'Juda ko‘p urinish. 15 daqiqadan keyin qayta urinib ko‘ring.' },
});

// The website's raw catalog (with slugs and uz/ru/en titles), cached for 10 minutes; [] when unreachable.
let siteCatalogCache: { at: number; rows: any[] } = { at: 0, rows: [] };
async function siteCatalog(): Promise<any[]> {
  if (Date.now() - siteCatalogCache.at < 10 * 60_000 && siteCatalogCache.rows.length) return siteCatalogCache.rows;
  try {
    const response = await fetch(process.env.PRODUCTS_API_URL || 'https://api.uzautotrailer.uz/products', { signal: AbortSignal.timeout(5000) });
    const rows = response.ok ? await response.json() : null;
    if (Array.isArray(rows) && rows.length) siteCatalogCache = { at: Date.now(), rows };
  } catch { /* keep the old cache */ }
  return siteCatalogCache.rows;
}

// Older website leads carry a placeholder product "Saytdan so‘rov" (id 'site'): replace it with the
// product named in the lead's notes, or drop it. Safe to run on every start.
async function fixSitePlaceholderProducts() {
  const { rows } = await pool.query(`SELECT id, data FROM leads WHERE data->'products' @> '[{"id":"site"}]'::jsonb`);
  if (!rows.length) return;
  const catalog = await siteCatalog();
  if (!catalog.length) return;
  let fixed = 0;
  for (const row of rows) {
    const rest = (row.data.products || []).filter((p: any) => p.id !== 'site');
    const hit = matchSiteProduct(catalog, String(row.data.notes || ''));
    const products = hit && !rest.some((p: any) => p.id === hit.id) ? [hit, ...rest] : rest;
    const r = await pool.query(`UPDATE leads SET data = jsonb_set(data, '{products}', $1::jsonb) WHERE id = $2 AND data->'products' @> '[{"id":"site"}]'::jsonb`, [JSON.stringify(products), row.id]);
    fixed += r.rowCount || 0;
  }
  console.log('[site-leads] placeholder products fixed', JSON.stringify({ fixed }));
}

export async function start() {
  const app = await NestFactory.create(AppModule, {
    rawBody: true,
  });

  // Hide NestJS fingerprinting header.
  app.getHttpAdapter()
    .getInstance()
    .disable('x-powered-by');

  // Security headers.
  app.use(helmet());
  // Call recordings arrive as raw audio (up to ~25 MB, about two hours of speech).
  app.use(/^\/api\/calls\/\d+\/audio$/, require('express').raw({ type: ['audio/webm', 'audio/ogg', 'audio/mp4'], limit: '25mb' }));

  // Trust only the explicitly configured proxy hops.
  // Configure this only after checking the hosting setup.
  const proxyHops = Number(
    process.env.TRUST_PROXY_HOPS || '0',
  );

  if (
    !Number.isInteger(proxyHops) ||
    proxyHops < 0
  ) {
    throw new Error('Invalid TRUST_PROXY_HOPS');
  }

  if (proxyHops > 0) {
    app.getHttpAdapter()
      .getInstance()
      .set('trust proxy', proxyHops);
  }

  // Rate limit login attempts.
  app.use(
    '/api/auth/login',
    rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: 15,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      message: {
        statusCode: 429,
        message:
          'Juda ko‘p urinish. 15 daqiqadan keyin qayta urinib ko‘ring.',
      },
    }),
  );

  // Profile changes check the current password: limit guessing.
  app.use('/api/me', (req: any, res: any, next: any) => req.method === 'PUT' ? meLimiter(req, res, next) : next());

  // Website forms: at most 10 submissions per IP per 10 minutes.
  app.use(
    '/api/public/',
    rateLimit({
      windowMs: 10 * 60 * 1000,
      limit: 10,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      message: { statusCode: 429, message: 'Juda ko‘p so‘rov. Birozdan keyin qayta urinib ko‘ring.' },
    }),
  );

  // Cross-origin access. The CRM front may call everything; the public website
  // (SITE_ORIGINS) may only post its forms to /api/public/.
  const siteOrigins = (process.env.SITE_ORIGINS || 'https://uzautotrailer.uz,https://www.uzautotrailer.uz')
    .split(',').map(origin => origin.trim().replace(/\/$/, '')).filter(Boolean);
  app.enableCors((req: any, callback: any) => {
    const isPublic = String(req.originalUrl || req.url || '').startsWith('/api/public/');
    callback(null, {
      origin: isPublic ? [...allowedOrigins, ...siteOrigins] : allowedOrigins,
      methods: isPublic ? ['POST', 'OPTIONS'] : ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization'],
      credentials: false,
    });
  });

  app.enableShutdownHooks();

  // Verify database before starting.
  try {
    await pool.query('SELECT 1');
    console.log('PostgreSQL connected successfully');
    if (process.env.SKIP_MIGRATIONS !== 'true') {
      try {
        await migrate();
      } catch (error: any) {
        // Keep serving: a failed migration only affects the features that need new columns.
        console.error('Database migration failed:', String(error?.message || error).slice(0, 300));
      }
      if (process.env.NODE_ENV !== 'test') fixSitePlaceholderProducts().catch(error => console.error('Site product fix failed:', String(error?.message || error).slice(0, 300)));
    }
  } catch (error) {
    console.error('PostgreSQL connection failed:', error);
    throw error;
  }

  const port = Number(process.env.PORT || 3001);

  if (
    !Number.isInteger(port) ||
    (port < 1 && !(process.env.NODE_ENV === 'test' && port === 0)) ||
    port > 65535
  ) {
    throw new Error('Invalid PORT');
  }

  await app.listen(port, '0.0.0.0');

  console.log(
    `CRM API started on port ${port}`,
  );

  return app;
}

// ========================================
// 9. DIRECT EXECUTION
// ========================================

if (require.main === module) {
  start().catch((error) => {
    console.error('Application startup failed:', error);
    process.exitCode = 1;
  });
}

