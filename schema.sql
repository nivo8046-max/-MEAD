CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY,
  username TEXT NOT NULL,
  email TEXT,
  email_verified BOOLEAN NOT NULL DEFAULT TRUE,
  verification_code_hash TEXT,
  verification_expires_at TIMESTAMPTZ,
  verification_sent_at TIMESTAMPTZ,
  verification_attempts INTEGER NOT NULL DEFAULT 0,
  privacy_policy_version TEXT,
  privacy_policy_accepted_at TIMESTAMPTZ,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_code_hash TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_expires_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_sent_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS privacy_policy_version TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS privacy_policy_accepted_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique
  ON users (LOWER(username));

CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_unique
  ON users (LOWER(email))
  WHERE email IS NOT NULL;

CREATE TABLE IF NOT EXISTS login_challenges (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  sent_at TIMESTAMPTZ NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  consumed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS login_challenges_expires_idx ON login_challenges (expires_at);

CREATE TABLE IF NOT EXISTS friendships (
  user_low UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_high UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_low, user_high),
  CHECK (user_low < user_high)
);

CREATE TABLE IF NOT EXISTS friend_invitations (
  id UUID PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  inviter_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  uses_remaining INTEGER NOT NULL CHECK (uses_remaining >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS communities (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS community_members (
  community_id UUID NOT NULL REFERENCES communities(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'MEMBER')),
  joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (community_id, user_id)
);

CREATE TABLE IF NOT EXISTS community_invitations (
  id UUID PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  community_id UUID NOT NULL REFERENCES communities(id) ON DELETE CASCADE,
  inviter_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TIMESTAMPTZ NOT NULL,
  uses_remaining INTEGER NOT NULL CHECK (uses_remaining >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alarms (
  id UUID PRIMARY KEY,
  owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('PERSONAL', 'FRIEND', 'COMMUNITY')),
  title TEXT NOT NULL,
  alarm_time TEXT NOT NULL,
  timezone TEXT NOT NULL,
  recurrence TEXT NOT NULL CHECK (recurrence IN ('ONCE', 'DAILY', 'WEEKDAYS', 'WEEKENDS')),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'PAUSED', 'CANCELLED')),
  version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
  community_id UUID REFERENCES communities(id) ON DELETE CASCADE,
  message TEXT,
  sound_id TEXT NOT NULL DEFAULT 'default',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK ((type = 'COMMUNITY' AND community_id IS NOT NULL) OR (type <> 'COMMUNITY' AND community_id IS NULL))
);

CREATE INDEX IF NOT EXISTS alarms_owner_created_idx ON alarms (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS alarms_community_created_idx ON alarms (community_id, created_at DESC);

CREATE TABLE IF NOT EXISTS alarm_participants (
  alarm_id UUID NOT NULL REFERENCES alarms(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  response TEXT NOT NULL CHECK (response IN ('PENDING', 'ACCEPTED', 'REJECTED')),
  accepted_version INTEGER,
  responded_at TIMESTAMPTZ,
  PRIMARY KEY (alarm_id, user_id)
);

CREATE TABLE IF NOT EXISTS alarm_events (
  id UUID PRIMARY KEY,
  alarm_id UUID NOT NULL REFERENCES alarms(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  occurrence_id TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK (event_type IN ('DISMISSED', 'SNOOZED', 'CONFIRMED')),
  idempotency_key TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (user_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS alarm_events_alarm_created_idx ON alarm_events (alarm_id, created_at DESC);
