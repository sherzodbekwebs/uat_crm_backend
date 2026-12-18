CREATE TABLE IF NOT EXISTS users (
 id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','operator','sales'))
);
CREATE TABLE IF NOT EXISTS leads (
 id UUID PRIMARY KEY, data JSONB NOT NULL, created_by INTEGER NOT NULL REFERENCES users(id),
 version INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS leads_created_idx ON leads(created_at DESC);
CREATE INDEX IF NOT EXISTS leads_status_idx ON leads((data->>'status'));
CREATE INDEX IF NOT EXISTS leads_phone_idx ON leads((data->>'phone'));
CREATE TABLE IF NOT EXISTS lead_events (
 id BIGSERIAL PRIMARY KEY, lead_id UUID NOT NULL REFERENCES leads(id) ON DELETE CASCADE,
 actor_id INTEGER NOT NULL REFERENCES users(id), description TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);


CREATE TABLE IF NOT EXISTS instagram_accounts (
 id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
 ig_user_id TEXT NOT NULL UNIQUE,
 username TEXT NOT NULL,
 access_token_encrypted TEXT NOT NULL,
 token_expires_at TIMESTAMPTZ,
 login_type TEXT NOT NULL DEFAULT 'unified_login',
 webhook_subscribed BOOLEAN NOT NULL DEFAULT FALSE,
 connected_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
 connected_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE instagram_accounts ADD COLUMN IF NOT EXISTS login_type TEXT NOT NULL DEFAULT 'unified_login';

CREATE TABLE IF NOT EXISTS instagram_conversations (
 id BIGSERIAL PRIMARY KEY,
 ig_user_id TEXT NOT NULL REFERENCES instagram_accounts(ig_user_id) ON DELETE CASCADE ON UPDATE CASCADE,
 sender_id TEXT NOT NULL,
 sender_username TEXT NOT NULL DEFAULT '',
 last_message_text TEXT NOT NULL DEFAULT '',
 last_message_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 last_inbound_at TIMESTAMPTZ,
 unread_count INTEGER NOT NULL DEFAULT 0 CHECK (unread_count >= 0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE (ig_user_id, sender_id)
);
CREATE INDEX IF NOT EXISTS instagram_conversations_recent_idx ON instagram_conversations(last_message_at DESC);
CREATE INDEX IF NOT EXISTS instagram_conversations_sender_idx ON instagram_conversations(sender_id);

CREATE TABLE IF NOT EXISTS instagram_messages (
 id BIGSERIAL PRIMARY KEY,
 conversation_id BIGINT NOT NULL REFERENCES instagram_conversations(id) ON DELETE CASCADE,
 external_message_id TEXT NOT NULL UNIQUE,
 direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
 message_text TEXT NOT NULL DEFAULT '',
 attachments JSONB NOT NULL DEFAULT '[]'::jsonb,
 sent_at TIMESTAMPTZ NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS instagram_messages_conversation_idx ON instagram_messages(conversation_id, sent_at DESC, id DESC);
-- Users are soft-deleted so lead history keeps its authors.
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
-- Instagram profile picture of the customer, refreshed at most weekly.
ALTER TABLE instagram_conversations ADD COLUMN IF NOT EXISTS sender_profile_pic TEXT;
ALTER TABLE instagram_conversations ADD COLUMN IF NOT EXISTS profile_checked_at TIMESTAMPTZ;
-- Calls through the company's own PBX (Asterisk). pbx_id is the PBX's unique call id.
CREATE TABLE IF NOT EXISTS calls (
 id BIGSERIAL PRIMARY KEY,
 pbx_id TEXT NOT NULL UNIQUE,
 direction TEXT NOT NULL CHECK (direction IN ('inbound','outbound')),
 customer_phone TEXT NOT NULL DEFAULT '',
 extension TEXT NOT NULL DEFAULT '',
 user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
 status TEXT NOT NULL DEFAULT 'ringing',
 started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 answered_at TIMESTAMPTZ,
 ended_at TIMESTAMPTZ,
 duration_sec INTEGER NOT NULL DEFAULT 0,
 recording TEXT,
 lead_id UUID REFERENCES leads(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS calls_started_idx ON calls(started_at DESC);
CREATE INDEX IF NOT EXISTS calls_phone_idx ON calls(customer_phone);
CREATE INDEX IF NOT EXISTS calls_lead_idx ON calls(lead_id);
-- The PBX extension (e.g. 1001) of each CRM user who takes calls.
ALTER TABLE users ADD COLUMN IF NOT EXISTS sip_extension TEXT;

-- Instagram post / Reels comments (own account's media)
CREATE TABLE IF NOT EXISTS instagram_media (
  media_id TEXT PRIMARY KEY,
  caption TEXT,
  media_type TEXT,
  product_type TEXT,
  permalink TEXT,
  thumbnail_url TEXT,
  posted_at TIMESTAMPTZ,
  comments_count INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS instagram_comments (
  id BIGSERIAL PRIMARY KEY,
  comment_id TEXT NOT NULL UNIQUE,
  media_id TEXT NOT NULL,
  parent_id TEXT,
  from_id TEXT,
  username TEXT,
  text TEXT NOT NULL DEFAULT '',
  is_own BOOLEAN NOT NULL DEFAULT FALSE,
  hidden BOOLEAN NOT NULL DEFAULT FALSE,
  private_replied_at TIMESTAMPTZ,
  replied_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS instagram_comments_media_idx ON instagram_comments(media_id, created_at DESC);
CREATE INDEX IF NOT EXISTS instagram_comments_parent_idx ON instagram_comments(parent_id);
ALTER TABLE instagram_media ADD COLUMN IF NOT EXISTS comments_synced_count INTEGER;

-- Sales managers ('sales') receive leads handed over by the call centre and see only those.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('admin','operator','sales'));
CREATE INDEX IF NOT EXISTS leads_sales_manager_idx ON leads((data->>'salesManagerId'));

-- The CallFlow browser phone was removed (CallFlow's WebSocket does not take browser audio).
-- Forget the SIP logins and encrypted passwords entered for it, its test calls and their audio.
DROP TABLE IF EXISTS call_audio;
DELETE FROM calls WHERE pbx_id LIKE 'web:%';
ALTER TABLE users DROP COLUMN IF EXISTS sip_password_enc;
ALTER TABLE users DROP COLUMN IF EXISTS sip_login;

-- Administrators' notification feed: changes that are not a lead's own history
-- (a lead deleted, users added, changed or removed). Lead changes come from lead_events.
CREATE TABLE IF NOT EXISTS admin_events (
 id BIGSERIAL PRIMARY KEY, actor_id INTEGER REFERENCES users(id), lead_id UUID, lead_name TEXT,
 description TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS admin_events_created_idx ON admin_events(created_at);
CREATE INDEX IF NOT EXISTS lead_events_created_idx ON lead_events(created_at);
-- When the administrator last opened the notifications; newer changes by others count as unread.
ALTER TABLE users ADD COLUMN IF NOT EXISTS activity_seen_at TIMESTAMPTZ;
