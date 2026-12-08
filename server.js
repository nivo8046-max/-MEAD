import { createHash, createHmac, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import bcrypt from 'bcryptjs';
import cors from 'cors';
import express from 'express';
import { rateLimit } from 'express-rate-limit';
import helmet from 'helmet';
import jwt from 'jsonwebtoken';
import nodemailer from 'nodemailer';
import pg from 'pg';

const { Pool } = pg;
const port = Number(process.env.PORT || 4000);
const databaseUrl = process.env.DATABASE_URL;
const jwtSecret = process.env.JWT_SECRET;
const tokenLifetime = '30d';
const verificationLifetimeMs = 10 * 60 * 1000;
const verificationResendDelayMs = 60 * 1000;
const maxVerificationAttempts = 5;
const loginOtpResendDelayMs = 60 * 1000;
const maxLoginOtpAttempts = 5;
const validRecurrences = new Set(['ONCE', 'DAILY', 'WEEKDAYS', 'WEEKENDS']);
const validEventTypes = new Set(['DISMISSED', 'SNOOZED', 'CONFIRMED']);

if (!databaseUrl) throw new Error('DATABASE_URL must be set.');
if (!jwtSecret || Buffer.byteLength(jwtSecret) < 32) {
  throw new Error('JWT_SECRET must be set to a random value of at least 32 bytes.');
}

const pool = new Pool({
  connectionString: databaseUrl,
  ssl: process.env.PGSSL === 'true' ? { rejectUnauthorized: true } : undefined,
  max: Number(process.env.PG_POOL_SIZE || 10),
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000,
});

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet());

const allowedOrigins = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
      callback(null, true);
      return;
    }
    callback(new ApiError(403, 'ORIGIN_NOT_ALLOWED', 'هذا المصدر غير مسموح له بالاتصال بالخادم.'));
  },
}));
app.use(express.json({ limit: '32kb' }));

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'RATE_LIMITED', message: 'محاولات كثيرة. حاول مرة أخرى بعد قليل.' },
});

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'RATE_LIMITED', message: 'طلبات كثيرة. حاول مرة أخرى بعد قليل.' },
});

app.get('/health', async (_request, response, next) => {
  try {
    await pool.query('SELECT 1');
    response.json({ status: 'ok', database: 'ok' });
  } catch (error) {
    next(error);
  }
});

app.use('/api', apiLimiter);
app.post('/api/auth/login', authLimiter, login);
app.post('/api/auth/register', authLimiter, register);
app.post('/api/auth/verify-login', authLimiter, verifyLogin);
app.post('/api/auth/resend-login-code', authLimiter, resendLoginCode);
app.post('/api/auth/verify-email', authLimiter, verifyEmail);
app.post('/api/auth/resend-verification', authLimiter, resendVerification);
app.delete('/api/account', authenticate, deleteAccount);
app.get('/api/alarms', authenticate, listAlarms);
app.post('/api/alarms', authenticate, createAlarm);
app.patch('/api/alarms/:alarmId', authenticate, updateAlarm);
app.post('/api/alarms/:alarmId/cancel', authenticate, cancelAlarm);
app.patch('/api/alarms/:alarmId/enabled', authenticate, setAlarmEnabled);
app.post('/api/alarms/:alarmId/respond', authenticate, respondToAlarm);
app.post('/api/alarms/:alarmId/events', authenticate, recordOccurrenceEvent);
app.post('/api/friends/invitations', authenticate, createFriendInvitation);
app.get('/api/friends', authenticate, listFriends);
app.post('/api/friends/invitations/:token/accept', authenticate, acceptFriendInvitation);
app.post('/api/communities', authenticate, createCommunity);
app.get('/api/communities', authenticate, listCommunities);
app.post('/api/communities/:communityId/invitations', authenticate, createCommunityInvitation);
app.post('/api/community-invitations/:token/accept', authenticate, acceptCommunityInvitation);

app.use((_request, response) => {
  response.status(404).json({ error: 'NOT_FOUND', message: 'المسار المطلوب غير موجود.' });
});

app.use((error, _request, response, _next) => {
  if (response.headersSent) return;
  if (error instanceof ApiError) {
    response.status(error.status).json({ error: error.code, message: error.message });
    return;
  }
  if (error?.type === 'entity.parse.failed') {
    response.status(400).json({ error: 'INVALID_JSON', message: 'صيغة البيانات غير صحيحة.' });
    return;
  }
  console.error('Unhandled API error:', error);
  response.status(500).json({ error: 'INTERNAL_ERROR', message: 'حدث خطأ في الخادم. حاول مرة أخرى.' });
});

function authenticate(request, _response, next) {
  const authorization = request.get('authorization') || '';
  const match = authorization.match(/^Bearer ([^\s]+)$/);
  if (!match) {
    next(new ApiError(401, 'UNAUTHORIZED', 'سجّل الدخول للمتابعة.'));
    return;
  }
  try {
    const payload = jwt.verify(match[1], jwtSecret);
    if (typeof payload !== 'object' || typeof payload.sub !== 'string') {
      throw new Error('Invalid token subject');
    }
    request.userId = payload.sub;
    next();
  } catch {
    next(new ApiError(401, 'UNAUTHORIZED', 'انتهت صلاحية الجلسة. سجّل الدخول مرة أخرى.'));
  }
}

async function register(request, response, next) {
  try {
    const name = cleanText(request.body?.name, 80);
    const email = normalizeEmail(request.body?.email);
    const password = request.body?.password;
    if (!name || name.length < 2) throw new ApiError(400, 'INVALID_NAME', 'اكتب اسمًا من حرفين على الأقل.');
    if (!email) throw new ApiError(400, 'INVALID_EMAIL', 'اكتب بريدًا إلكترونيًا صحيحًا.');
    if (request.body?.privacyPolicyVersion !== '2026-11-26') {
      throw new ApiError(400, 'PRIVACY_POLICY_REQUIRED', 'اقرأ سياسة الخصوصية ووافق عليها للمتابعة.');
    }
    if (typeof password !== 'string' || password.length < 10 || password.length > 128) {
      throw new ApiError(400, 'INVALID_PASSWORD', 'كلمة المرور يجب أن تحتوي 10 أحرف على الأقل.');
    }

    const id = randomUUID();
    const user = { id, name };
    const username = `mead_${id.replaceAll('-', '').slice(0, 20)}`;
    const passwordHash = await bcrypt.hash(password, 12);
    const code = createVerificationCode();
    try {
      await pool.query(
        `INSERT INTO users
          (id, username, email, email_verified, verification_code_hash, verification_expires_at, verification_sent_at,
           privacy_policy_version, privacy_policy_accepted_at, name, password_hash)
         VALUES ($1, $2, $3, FALSE, $4, NOW() + INTERVAL '10 minutes', NOW(), $5, NOW(), $6, $7)`,
        [id, username, email, hashVerificationCode(email, code), '2026-11-26', name, passwordHash],
      );
    } catch (error) {
      if (error.code === '23505') throw new ApiError(409, 'EMAIL_TAKEN', 'هذا البريد الإلكتروني مسجل بالفعل.');
      throw error;
    }
    response.status(201).json({ verificationRequired: true, email });
    void sendVerificationEmail(email, code).catch(async (error) => {
      console.error('Verification email delivery failed:', error.message);
      try {
        await pool.query('UPDATE users SET verification_sent_at = NULL WHERE id = $1 AND email_verified = FALSE', [id]);
      } catch (databaseError) {
        console.error('Failed to reset verification email cooldown:', databaseError);
      }
    });
  } catch (error) {
    next(error);
  }
}

async function login(request, response, next) {
  try {
    const identifier = typeof request.body?.email === 'string' ? request.body.email : request.body?.username;
    const email = normalizeEmail(identifier);
    const legacyUsername = normalizeUsername(identifier);
    const password = request.body?.password;
    if ((!email && !legacyUsername) || typeof password !== 'string' || !password || password.length > 128) {
      throw new ApiError(400, 'INVALID_CREDENTIALS', 'اكتب بريدك الإلكتروني وكلمة المرور.');
    }
    const result = await pool.query(
      `SELECT id, name, email, password_hash, email_verified FROM users
       WHERE ($1 <> '' AND LOWER(email) = $1)
          OR ($2 <> '' AND LOWER(username) = $2)
       LIMIT 1`,
      [email, legacyUsername],
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      throw new ApiError(401, 'INVALID_CREDENTIALS', 'البريد الإلكتروني أو كلمة المرور غير صحيحة.');
    }
    if (!user.email_verified) {
      throw new ApiError(403, 'EMAIL_NOT_VERIFIED', 'أكد بريدك الإلكتروني باستخدام الرمز المرسل إليك.');
    }
    const loginEmail = normalizeEmail(user.email);
    if (!loginEmail) {
      throw new ApiError(403, 'LOGIN_OTP_EMAIL_REQUIRED', 'لا يمكن إرسال رمز الدخول لهذا الحساب. استخدم بريدًا إلكترونيًا مؤكدًا.');
    }

    const challengeId = randomUUID();
    const code = createVerificationCode();
    await inTransaction(async (client) => {
      await client.query('DELETE FROM login_challenges WHERE expires_at <= NOW() OR consumed_at IS NOT NULL');
      await client.query('DELETE FROM login_challenges WHERE user_id = $1', [user.id]);
      await client.query(
        `INSERT INTO login_challenges (id, user_id, code_hash, expires_at, sent_at)
         VALUES ($1, $2, $3, NOW() + INTERVAL '10 minutes', NOW())`,
        [challengeId, user.id, hashLoginCode(user.id, challengeId, code)],
      );
    });

    try {
      await sendEmailCode(loginEmail, code, 'login');
    } catch (error) {
      try {
        await pool.query('DELETE FROM login_challenges WHERE id = $1', [challengeId]);
      } catch (cleanupError) {
        console.error('Failed to remove undelivered login OTP:', cleanupError);
      }
      console.error('Login OTP email delivery failed:', error.message);
      throw new ApiError(503, 'LOGIN_OTP_DELIVERY_UNAVAILABLE', 'تعذر إرسال رمز تسجيل الدخول. حاول مرة أخرى بعد قليل.');
    }

    response.status(202).json({ loginOtpRequired: true, challengeId, email: loginEmail });
  } catch (error) {
    next(error);
  }
}

async function verifyLogin(request, response, next) {
  try {
    const challengeId = typeof request.body?.challengeId === 'string' ? request.body.challengeId : '';
    const code = request.body?.code;
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(challengeId)
      || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
      throw new ApiError(400, 'INVALID_LOGIN_CODE', 'اكتب رمز تسجيل الدخول المكوّن من 6 أرقام.');
    }

    const outcome = await inTransaction(async (client) => {
      const { rows } = await client.query(
        `SELECT c.id, c.user_id, c.code_hash, c.expires_at, c.attempts, c.consumed_at, u.name
         FROM login_challenges c JOIN users u ON u.id = c.user_id
         WHERE c.id = $1 FOR UPDATE OF c`,
        [challengeId],
      );
      const challenge = rows[0];
      if (!challenge || challenge.consumed_at || challenge.expires_at <= new Date() || challenge.attempts >= maxLoginOtpAttempts) {
        return { error: 'EXPIRED' };
      }
      if (!safeEqualHex(challenge.code_hash, hashLoginCode(challenge.user_id, challenge.id, code))) {
        const attempts = challenge.attempts + 1;
        await client.query('UPDATE login_challenges SET attempts = $1 WHERE id = $2', [attempts, challenge.id]);
        return { error: attempts >= maxLoginOtpAttempts ? 'EXPIRED' : 'INVALID' };
      }
      await client.query('UPDATE login_challenges SET consumed_at = NOW() WHERE id = $1', [challenge.id]);
      return { user: { id: challenge.user_id, name: challenge.name } };
    });

    if (outcome.error === 'EXPIRED') {
      throw new ApiError(400, 'LOGIN_CODE_EXPIRED', 'انتهت صلاحية الرمز أو تجاوزت عدد المحاولات. سجّل الدخول مجددًا لطلب رمز جديد.');
    }
    if (!outcome.user) {
      throw new ApiError(400, 'INVALID_LOGIN_CODE', 'رمز تسجيل الدخول غير صحيح.');
    }
    response.json(makeSession(outcome.user));
  } catch (error) {
    next(error);
  }
}

async function resendLoginCode(request, response, next) {
  try {
    const challengeId = typeof request.body?.challengeId === 'string' ? request.body.challengeId : '';
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(challengeId)) {
      throw new ApiError(400, 'INVALID_LOGIN_CHALLENGE', 'تعذر العثور على طلب تسجيل الدخول. ابدأ تسجيل الدخول مرة أخرى.');
    }

    const outcome = await inTransaction(async (client) => {
      const { rows } = await client.query(
        `SELECT c.id, c.user_id, c.expires_at, c.sent_at, c.attempts, c.consumed_at, u.email
         FROM login_challenges c JOIN users u ON u.id = c.user_id
         WHERE c.id = $1 FOR UPDATE OF c`,
        [challengeId],
      );
      const challenge = rows[0];
      if (!challenge || challenge.consumed_at || challenge.expires_at <= new Date() || challenge.attempts >= maxLoginOtpAttempts) {
        return { error: 'EXPIRED' };
      }
      if (Date.now() - new Date(challenge.sent_at).getTime() < loginOtpResendDelayMs) {
        return { error: 'TOO_SOON' };
      }
      const email = normalizeEmail(challenge.email);
      if (!email) return { error: 'EMAIL_UNAVAILABLE' };
      const code = createVerificationCode();
      await client.query(
        `UPDATE login_challenges
         SET code_hash = $1, expires_at = NOW() + INTERVAL '10 minutes', sent_at = NOW()
         WHERE id = $2`,
        [hashLoginCode(challenge.user_id, challenge.id, code), challenge.id],
      );
      return { email, code };
    });

    if (outcome.error === 'TOO_SOON') {
      throw new ApiError(429, 'LOGIN_OTP_RESEND_TOO_SOON', 'انتظر دقيقة قبل طلب رمز جديد.');
    }
    if (outcome.error === 'EMAIL_UNAVAILABLE') {
      throw new ApiError(503, 'LOGIN_OTP_EMAIL_REQUIRED', 'تعذر إرسال الرمز لهذا الحساب.');
    }
    if (outcome.error === 'EXPIRED') {
      throw new ApiError(400, 'LOGIN_CODE_EXPIRED', 'انتهت صلاحية طلب تسجيل الدخول. سجّل الدخول مجددًا لطلب رمز جديد.');
    }

    try {
      await sendEmailCode(outcome.email, outcome.code, 'login');
    } catch (error) {
      try {
        await pool.query('DELETE FROM login_challenges WHERE id = $1', [challengeId]);
      } catch (cleanupError) {
        console.error('Failed to remove undelivered login OTP:', cleanupError);
      }
      console.error('Login OTP email delivery failed:', error.message);
      throw new ApiError(503, 'LOGIN_OTP_DELIVERY_UNAVAILABLE', 'تعذر إرسال رمز تسجيل الدخول. ابدأ تسجيل الدخول مجددًا.');
    }
    response.json({ message: 'أرسلنا رمز تسجيل دخول جديدًا إلى بريدك الإلكتروني.' });
  } catch (error) {
    next(error);
  }
}

async function verifyEmail(request, response, next) {
  try {
    const email = normalizeEmail(request.body?.email);
    const code = request.body?.code;
    if (!email || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
      throw new ApiError(400, 'INVALID_VERIFICATION_CODE', 'اكتب البريد الإلكتروني ورمز التأكيد المكوّن من 6 أرقام.');
    }
    const outcome = await inTransaction(async (client) => {
      const { rows } = await client.query(
        `SELECT id, name, email_verified, verification_code_hash, verification_expires_at, verification_attempts
         FROM users WHERE LOWER(email) = $1 FOR UPDATE`,
        [email],
      );
      const user = rows[0];
      if (!user) return { error: 'INVALID' };
      if (user.email_verified) return { user: { id: user.id, name: user.name } };
      if (!user.verification_code_hash || user.verification_expires_at <= new Date() || user.verification_attempts >= maxVerificationAttempts) {
        return { error: 'EXPIRED' };
      }
      if (!safeEqualHex(user.verification_code_hash, hashVerificationCode(email, code))) {
        await client.query('UPDATE users SET verification_attempts = verification_attempts + 1 WHERE id = $1', [user.id]);
        return { error: 'INVALID' };
      }
      await client.query(
        `UPDATE users SET email_verified = TRUE, verification_code_hash = NULL,
          verification_expires_at = NULL, verification_sent_at = NULL, verification_attempts = 0
         WHERE id = $1`,
        [user.id],
      );
      return { user: { id: user.id, name: user.name } };
    });
    if (outcome.error === 'EXPIRED') throw new ApiError(400, 'VERIFICATION_CODE_EXPIRED', 'انتهت صلاحية الرمز أو تجاوزت عدد المحاولات. أرسل رمزًا جديدًا.');
    if (!outcome.user) throw new ApiError(400, 'INVALID_VERIFICATION_CODE', 'رمز التأكيد غير صحيح.');
    response.json(makeSession(outcome.user));
  } catch (error) {
    next(error);
  }
}

async function resendVerification(request, response, next) {
  try {
    const email = normalizeEmail(request.body?.email);
    if (!email) throw new ApiError(400, 'INVALID_EMAIL', 'اكتب بريدًا إلكترونيًا صحيحًا.');
    const { rows } = await pool.query(
      'SELECT id, email_verified, verification_sent_at FROM users WHERE LOWER(email) = $1',
      [email],
    );
    const user = rows[0];
    if (!user || user.email_verified) {
      response.json({ message: 'إذا كان الحساب بحاجة إلى التأكيد، فسيصلك رمز جديد.' });
      return;
    }
    if (user.verification_sent_at && Date.now() - new Date(user.verification_sent_at).getTime() < verificationResendDelayMs) {
      throw new ApiError(429, 'VERIFICATION_RESEND_TOO_SOON', 'انتظر دقيقة قبل طلب رمز جديد.');
    }
    const code = createVerificationCode();
    await pool.query(
      `UPDATE users SET verification_code_hash = $1, verification_expires_at = NOW() + INTERVAL '10 minutes',
        verification_sent_at = NOW(), verification_attempts = 0 WHERE id = $2`,
      [hashVerificationCode(email, code), user.id],
    );
    try {
      await sendVerificationEmail(email, code);
    } catch (error) {
      await pool.query('UPDATE users SET verification_sent_at = NULL WHERE id = $1 AND email_verified = FALSE', [user.id]);
      console.error('Verification email delivery failed:', error.message);
      throw new ApiError(503, 'EMAIL_DELIVERY_UNAVAILABLE', 'تعذر إرسال رمز التأكيد. حاول مرة أخرى بعد قليل.');
    }
    response.json({ message: 'إذا كان الحساب بحاجة إلى التأكيد، فسيصلك رمز جديد.' });
  } catch (error) {
    next(error);
  }
}

function makeSession(user) {
  return {
    token: jwt.sign({}, jwtSecret, { subject: user.id, expiresIn: tokenLifetime }),
    user: { id: user.id, name: user.name },
  };
}

async function deleteAccount(request, response, next) {
  try {
    const result = await pool.query('DELETE FROM users WHERE id = $1 RETURNING id', [request.userId]);
    if (!result.rowCount) throw new ApiError(404, 'ACCOUNT_NOT_FOUND', 'الحساب غير موجود أو تم حذفه بالفعل.');
    response.json({ deleted: true });
  } catch (error) {
    next(error);
  }
}

function createVerificationCode() {
  return String(randomInt(0, 1_000_000)).padStart(6, '0');
}

function hashVerificationCode(email, code) {
  return createHmac('sha256', jwtSecret).update(`${email}:${code}`).digest('hex');
}

function hashLoginCode(userId, challengeId, code) {
  return createHmac('sha256', jwtSecret).update(`${userId}:${challengeId}:${code}`).digest('hex');
}

function safeEqualHex(expected, actual) {
  const expectedBuffer = Buffer.from(expected, 'hex');
  const actualBuffer = Buffer.from(actual, 'hex');
  return expectedBuffer.length === actualBuffer.length && timingSafeEqual(expectedBuffer, actualBuffer);
}

async function sendVerificationEmail(email, code) {
  await sendEmailCode(email, code, 'verification');
}

async function sendEmailCode(email, code, purpose) {
  const isLogin = purpose === 'login';
  const subject = isLogin ? 'رمز تسجيل الدخول إلى ميعاد' : 'رمز تأكيد بريدك في ميعاد';
  const text = isLogin
    ? `رمز تسجيل الدخول إلى ميعاد هو: ${code}\nالرمز صالح لمدة 10 دقائق. إذا لم تطلبه فتجاهل هذه الرسالة.`
    : `رمز تأكيد بريدك الإلكتروني هو: ${code}\nالرمز صالح لمدة 10 دقائق. إذا لم تطلبه فتجاهل هذه الرسالة.`;
  const html = isLogin
    ? `<p>رمز تسجيل الدخول إلى ميعاد:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">${code}</p><p>الرمز صالح لمدة 10 دقائق. إذا لم تطلبه فتجاهل هذه الرسالة.</p>`
    : `<p>رمز تأكيد بريدك الإلكتروني في ميعاد:</p><p style="font-size:28px;font-weight:bold;letter-spacing:6px">${code}</p><p>الرمز صالح لمدة 10 دقائق. إذا لم تطلبه فتجاهل هذه الرسالة.</p>`;
  const from = process.env.MAIL_FROM;
  if (!from) throw new Error('MAIL_FROM must be set.');
  if (/\r|\n/.test(from)) throw new Error('MAIL_FROM contains invalid header characters.');

  const resendApiKey = process.env.RESEND_API_KEY;
  if (resendApiKey) {
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${resendApiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ from, to: [email], subject, text, html }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) throw new Error(`Resend API request failed with status ${response.status}.`);
    return;
  }

  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT);
  const username = process.env.SMTP_USER;
  const password = process.env.SMTP_PASS;
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !username || !password || !from) {
    throw new Error('SMTP settings are incomplete.');
  }
  const transporter = nodemailer.createTransport({
    host,
    port,
    secure: process.env.SMTP_SECURE === 'true',
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 15_000,
    auth: { user: username, pass: password },
  });
  await transporter.sendMail({
    from,
    to: email,
    subject,
    text,
    html,
  });
}

async function listAlarms(request, response, next) {
  try {
    const { rows } = await pool.query(
      `SELECT a.*, owner.name AS owner_name,
              p.response AS my_response, p.accepted_version
       FROM alarms a
       JOIN users owner ON owner.id = a.owner_id
       LEFT JOIN alarm_participants p
         ON p.alarm_id = a.id AND p.user_id = $1
       WHERE a.status <> 'CANCELLED'
         AND (a.owner_id = $1 OR p.user_id = $1)
       ORDER BY a.created_at DESC`,
      [request.userId],
    );
    response.json({ alarms: rows.map((alarm) => presentAlarm(alarm, request.userId)) });
  } catch (error) {
    next(error);
  }
}

async function createAlarm(request, response, next) {
  try {
    const input = validateAlarm(request.body);
    const alarmId = randomUUID();
    const status = input.enabled === false ? 'PAUSED' : 'ACTIVE';

    const alarm = await inTransaction(async (client) => {
      if (input.type === 'FRIEND') {
        const participants = [...new Set(input.participantIds || [])];
        if (participants.length !== 1 || participants.includes(request.userId)) {
          throw new ApiError(400, 'INVALID_PARTICIPANTS', 'اختر صديقًا واحدًا للمنبه المشترك.');
        }
        const { rows } = await client.query(
          `SELECT 1 FROM friendships
           WHERE user_low = LEAST($1::uuid, $2::uuid)
             AND user_high = GREATEST($1::uuid, $2::uuid)`,
          [request.userId, participants[0]],
        );
        if (!rows.length) throw new ApiError(403, 'NOT_FRIENDS', 'يمكنك إرسال منبه إلى أصدقائك فقط.');
      } else if (input.type === 'COMMUNITY') {
        if (!input.communityId) throw new ApiError(400, 'INVALID_COMMUNITY', 'اختر مجتمعًا للمنبه.');
        const { rows } = await client.query(
          `SELECT community.id FROM communities community
           JOIN community_members member ON member.community_id = community.id
           WHERE community.id = $1 AND member.user_id = $2`,
          [input.communityId, request.userId],
        );
        if (!rows.length) throw new ApiError(403, 'NOT_COMMUNITY_MEMBER', 'يجب أن تكون عضوًا في المجتمع.');
      }

      const { rows } = await client.query(
        `INSERT INTO alarms
           (id, owner_id, type, title, alarm_time, timezone, recurrence, status, community_id, message)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING *`,
        [
          alarmId, request.userId, input.type, input.title, input.time,
          input.timezone, input.recurrence, status,
          input.type === 'COMMUNITY' ? input.communityId : null,
          input.message || null,
        ],
      );

      if (input.type === 'FRIEND') {
        await client.query(
          `INSERT INTO alarm_participants (alarm_id, user_id, response)
           VALUES ($1, $2, 'PENDING')`,
          [alarmId, input.participantIds[0]],
        );
      } else if (input.type === 'COMMUNITY') {
        await client.query(
          `INSERT INTO alarm_participants (alarm_id, user_id, response)
           SELECT $1, user_id, 'PENDING'
           FROM community_members
           WHERE community_id = $2 AND user_id <> $3`,
          [alarmId, input.communityId, request.userId],
        );
      }
      return rows[0];
    });

    response.status(201).json({ alarm: presentAlarm(alarm, request.userId) });
  } catch (error) {
    next(error);
  }
}

async function updateAlarm(request, response, next) {
  try {
    const input = validateAlarm({
      ...request.body,
      type: 'PERSONAL',
      recurrence: request.body?.recurrence,
    });

    const result = await inTransaction(async (client) => {
      const current = await client.query(
        'SELECT * FROM alarms WHERE id = $1 AND owner_id = $2 FOR UPDATE',
        [request.params.alarmId, request.userId],
      );
      const alarm = current.rows[0];
      if (!alarm || alarm.type !== 'PERSONAL' || alarm.status === 'CANCELLED') {
        throw new ApiError(404, 'ALARM_NOT_FOUND', 'المنبه غير موجود أو لا تملك صلاحية تعديله.');
      }
      const version = alarm.version + 1;
      const { rows } = await client.query(
        `UPDATE alarms
         SET title = $1, alarm_time = $2, timezone = $3, recurrence = $4,
             version = $5, updated_at = NOW()
         WHERE id = $6
         RETURNING *`,
        [input.title, input.time, input.timezone, input.recurrence, version, alarm.id],
      );
      await client.query(
        `UPDATE alarm_participants
         SET response = 'PENDING', accepted_version = NULL, responded_at = NULL
         WHERE alarm_id = $1`,
        [alarm.id],
      );
      return rows[0];
    });
    response.json({
      alarm: {
        version: result.version,
        title: result.title,
        time: result.alarm_time,
        timezone: result.timezone,
        recurrence: result.recurrence,
        soundId: result.sound_id,
        message: result.message,
        renewedConsentRequired: false,
      },
    });
  } catch (error) {
    next(error);
  }
}

async function cancelAlarm(request, response, next) {
  try {
    const { rowCount } = await pool.query(
      `UPDATE alarms SET status = 'CANCELLED', updated_at = NOW()
       WHERE id = $1 AND owner_id = $2 AND status <> 'CANCELLED'`,
      [request.params.alarmId, request.userId],
    );
    if (!rowCount) throw new ApiError(404, 'ALARM_NOT_FOUND', 'المنبه غير موجود أو لا تملك صلاحية إزالته.');
    response.json({ cancelled: true });
  } catch (error) {
    next(error);
  }
}

async function setAlarmEnabled(request, response, next) {
  try {
    if (typeof request.body?.enabled !== 'boolean') {
      throw new ApiError(400, 'INVALID_ENABLED', 'قيمة تفعيل المنبه غير صحيحة.');
    }
    const status = request.body.enabled ? 'ACTIVE' : 'PAUSED';
    const { rows } = await pool.query(
      `UPDATE alarms SET status = $1, updated_at = NOW()
       WHERE id = $2 AND owner_id = $3 AND type = 'PERSONAL' AND status <> 'CANCELLED'
       RETURNING id`,
      [status, request.params.alarmId, request.userId],
    );
    if (!rows.length) throw new ApiError(404, 'ALARM_NOT_FOUND', 'المنبه غير موجود أو لا تملك صلاحية تعديله.');
    response.json({ status, localRescheduleRequired: true });
  } catch (error) {
    next(error);
  }
}

async function respondToAlarm(request, response, next) {
  try {
    const { version, response: answer } = request.body || {};
    if (!Number.isInteger(version) || !['ACCEPTED', 'REJECTED'].includes(answer)) {
      throw new ApiError(400, 'INVALID_RESPONSE', 'رد الموافقة غير صحيح.');
    }

    const result = await inTransaction(async (client) => {
      const alarmResult = await client.query(
        'SELECT id, version, status FROM alarms WHERE id = $1 FOR UPDATE',
        [request.params.alarmId],
      );
      const alarm = alarmResult.rows[0];
      if (!alarm || alarm.status !== 'ACTIVE') throw new ApiError(404, 'ALARM_NOT_FOUND', 'المنبه غير موجود أو غير نشط.');
      if (alarm.version !== version) throw new ApiError(409, 'ALARM_VERSION_CHANGED', 'تغير المنبه. حدّث القائمة ثم أعد المحاولة.');
      const participantResult = await client.query(
        `UPDATE alarm_participants
         SET response = $1, accepted_version = CASE WHEN $1 = 'ACCEPTED' THEN $2 ELSE NULL END,
             responded_at = NOW()
         WHERE alarm_id = $3 AND user_id = $4
         RETURNING response, accepted_version`,
        [answer, version, alarm.id, request.userId],
      );
      if (!participantResult.rows.length) throw new ApiError(403, 'NOT_INVITED', 'لم تتم دعوتك إلى هذا المنبه.');

      const counts = await client.query(
        `SELECT COUNT(*)::int AS total,
                COUNT(*) FILTER (WHERE response = 'ACCEPTED' AND accepted_version = $2)::int AS accepted
         FROM alarm_participants WHERE alarm_id = $1`,
        [alarm.id, version],
      );
      return { participant: participantResult.rows[0], counts: counts.rows[0] };
    });

    response.json({
      participant: result.participant,
      localScheduleEligible: answer === 'ACCEPTED'
        && result.participant.accepted_version === version
        && result.counts.total === result.counts.accepted,
    });
  } catch (error) {
    next(error);
  }
}

async function recordOccurrenceEvent(request, response, next) {
  try {
    const occurrenceId = cleanText(request.body?.occurrenceId, 160);
    const eventType = request.body?.eventType;
    const idempotencyKey = cleanText(request.get('Idempotency-Key'), 160);
    if (!occurrenceId || !validEventTypes.has(eventType) || !idempotencyKey) {
      throw new ApiError(400, 'INVALID_EVENT', 'بيانات حدث المنبه غير مكتملة أو غير صحيحة.');
    }
    const access = await pool.query(
      `SELECT 1 FROM alarms a
       LEFT JOIN alarm_participants p ON p.alarm_id = a.id AND p.user_id = $2
       WHERE a.id = $1 AND a.status <> 'CANCELLED'
         AND (a.owner_id = $2 OR (p.user_id = $2 AND p.response = 'ACCEPTED' AND p.accepted_version = a.version))`,
      [request.params.alarmId, request.userId],
    );
    if (!access.rows.length) throw new ApiError(403, 'NOT_ALARM_PARTICIPANT', 'لا تملك صلاحية تسجيل حدث لهذا المنبه.');
    const { rows } = await pool.query(
      `INSERT INTO alarm_events (id, alarm_id, user_id, occurrence_id, event_type, idempotency_key)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (user_id, idempotency_key) DO NOTHING
       RETURNING alarm_id, occurrence_id, event_type`,
      [randomUUID(), request.params.alarmId, request.userId, occurrenceId, eventType, idempotencyKey],
    );
    response.json({
      event: {
        alarmId: request.params.alarmId,
        occurrenceId,
        eventType,
        recorded: rows.length > 0,
      },
    });
  } catch (error) {
    next(error);
  }
}

async function createFriendInvitation(request, response, next) {
  try {
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000);
    await pool.query(
      `INSERT INTO friend_invitations (id, token_hash, inviter_id, expires_at, uses_remaining)
       VALUES ($1, $2, $3, $4, 1)`,
      [randomUUID(), hashToken(token), request.userId, expiresAt],
    );
    response.status(201).json({ invitation: `mead://invite/${token}`, expiresAt: expiresAt.toISOString(), uses: 1 });
  } catch (error) {
    next(error);
  }
}

async function acceptFriendInvitation(request, response, next) {
  try {
    const tokenHash = hashToken(request.params.token);
    const friendship = await inTransaction(async (client) => {
      const invitationResult = await client.query(
        'SELECT * FROM friend_invitations WHERE token_hash = $1 FOR UPDATE',
        [tokenHash],
      );
      const invitation = invitationResult.rows[0];
      if (!invitation || invitation.uses_remaining < 1 || invitation.expires_at <= new Date()) {
        throw new ApiError(404, 'INVITATION_EXPIRED', 'الدعوة غير موجودة أو انتهت صلاحيتها.');
      }
      if (invitation.inviter_id === request.userId) throw new ApiError(400, 'SELF_INVITATION', 'لا يمكنك قبول دعوتك بنفسك.');

      const [userLow, userHigh] = [invitation.inviter_id, request.userId].sort();
      await client.query(
        `INSERT INTO friendships (user_low, user_high)
         VALUES ($1, $2) ON CONFLICT DO NOTHING`,
        [userLow, userHigh],
      );
      await client.query('UPDATE friend_invitations SET uses_remaining = 0 WHERE id = $1', [invitation.id]);
      return { userA: userLow, userB: userHigh };
    });
    response.json({ friendship });
  } catch (error) {
    next(error);
  }
}

async function listFriends(request, response, next) {
  try {
    const { rows } = await pool.query(
      `SELECT user_record.id, user_record.name
       FROM friendships friendship
       JOIN users user_record
         ON user_record.id = CASE
           WHEN friendship.user_low = $1 THEN friendship.user_high
           ELSE friendship.user_low
         END
       WHERE friendship.user_low = $1 OR friendship.user_high = $1
       ORDER BY LOWER(user_record.name)`,
      [request.userId],
    );
    response.json({ friends: rows });
  } catch (error) {
    next(error);
  }
}

async function createCommunity(request, response, next) {
  try {
    const name = cleanText(request.body?.name, 80);
    if (!name || name.length < 2) throw new ApiError(400, 'INVALID_COMMUNITY_NAME', 'اكتب اسمًا من حرفين على الأقل.');
    const community = await inTransaction(async (client) => {
      const id = randomUUID();
      const { rows } = await client.query(
        'INSERT INTO communities (id, name, owner_id) VALUES ($1, $2, $3) RETURNING id, name',
        [id, name, request.userId],
      );
      await client.query(
        `INSERT INTO community_members (community_id, user_id, role)
         VALUES ($1, $2, 'OWNER')`,
        [id, request.userId],
      );
      return rows[0];
    });
    response.status(201).json({ community: { ...community, role: 'OWNER' } });
  } catch (error) {
    next(error);
  }
}

async function listCommunities(request, response, next) {
  try {
    const { rows } = await pool.query(
      `SELECT community.id, community.name, membership.role,
              COUNT(all_members.user_id)::int AS member_count
       FROM community_members membership
       JOIN communities community ON community.id = membership.community_id
       LEFT JOIN community_members all_members ON all_members.community_id = community.id
       WHERE membership.user_id = $1
       GROUP BY community.id, membership.role
       ORDER BY community.created_at DESC`,
      [request.userId],
    );
    response.json({
      communities: rows.map(({ id, name, role, member_count }) => ({
        id, name, role, memberCount: member_count,
      })),
    });
  } catch (error) {
    next(error);
  }
}

async function createCommunityInvitation(request, response, next) {
  try {
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(Date.now() + 48 * 60 * 60 * 1000);
    const { rows } = await pool.query(
      `INSERT INTO community_invitations
         (id, token_hash, community_id, inviter_id, expires_at, uses_remaining)
       SELECT $1, $2, membership.community_id, $3, $4, 100
       FROM community_members membership
       WHERE membership.community_id = $5 AND membership.user_id = $3
         AND membership.role IN ('OWNER', 'ADMIN')
       RETURNING id`,
      [randomUUID(), hashToken(token), request.userId, expiresAt, request.params.communityId],
    );
    if (!rows.length) throw new ApiError(403, 'NOT_COMMUNITY_ADMIN', 'لا تملك صلاحية دعوة أعضاء لهذا المجتمع.');
    response.status(201).json({ invitation: `mead://community/${token}`, expiresAt: expiresAt.toISOString(), uses: 100 });
  } catch (error) {
    next(error);
  }
}

async function acceptCommunityInvitation(request, response, next) {
  try {
    const tokenHash = hashToken(request.params.token);
    const membership = await inTransaction(async (client) => {
      const invitationResult = await client.query(
        'SELECT * FROM community_invitations WHERE token_hash = $1 FOR UPDATE',
        [tokenHash],
      );
      const invitation = invitationResult.rows[0];
      if (!invitation || invitation.uses_remaining < 1 || invitation.expires_at <= new Date()) {
        throw new ApiError(404, 'INVITATION_EXPIRED', 'الدعوة غير موجودة أو انتهت صلاحيتها.');
      }
      const { rows } = await client.query(
        `INSERT INTO community_members (community_id, user_id, role)
         VALUES ($1, $2, 'MEMBER')
         ON CONFLICT (community_id, user_id) DO UPDATE SET role = community_members.role
         RETURNING community_id`,
        [invitation.community_id, request.userId],
      );
      await client.query(
        'UPDATE community_invitations SET uses_remaining = uses_remaining - 1 WHERE id = $1',
        [invitation.id],
      );
      const communityResult = await client.query(
        'SELECT id, name FROM communities WHERE id = $1',
        [rows[0].community_id],
      );
      return communityResult.rows[0];
    });
    response.json({ membership });
  } catch (error) {
    next(error);
  }
}

function presentAlarm(alarm, viewerId) {
  const ownerId = alarm.owner_id;
  const myResponse = ownerId === viewerId ? 'ACCEPTED' : alarm.my_response || 'PENDING';
  return {
    id: alarm.id,
    title: alarm.title,
    time: alarm.alarm_time,
    type: alarm.type,
    status: alarm.status,
    version: alarm.version,
    acceptedVersion: alarm.accepted_version,
    timezone: alarm.timezone,
    recurrence: alarm.recurrence,
    ownerId,
    ownerName: alarm.owner_name,
    myResponse,
  };
}

function validateAlarm(body) {
  const title = cleanText(body?.title, 80);
  const time = typeof body?.time === 'string' ? body.time : '';
  const timezone = typeof body?.timezone === 'string' ? body.timezone.trim() : '';
  const recurrence = typeof body?.recurrence === 'string' ? body.recurrence : '';
  const type = typeof body?.type === 'string' ? body.type : '';
  if (!title) throw new ApiError(400, 'INVALID_TITLE', 'اكتب عنوانًا للمنبه.');
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(time)) throw new ApiError(400, 'INVALID_TIME', 'اكتب الوقت بصيغة 24 ساعة.');
  if (timezone.length > 80 || !isValidTimezone(timezone)) throw new ApiError(400, 'INVALID_TIMEZONE', 'المنطقة الزمنية غير صحيحة.');
  if (!validRecurrences.has(recurrence)) throw new ApiError(400, 'INVALID_RECURRENCE', 'تكرار المنبه غير صحيح.');
  if (!['PERSONAL', 'FRIEND', 'COMMUNITY'].includes(type)) throw new ApiError(400, 'INVALID_ALARM_TYPE', 'نوع المنبه غير صحيح.');
  if (type !== 'PERSONAL' && body?.enabled !== undefined) throw new ApiError(400, 'INVALID_ENABLED', 'حالة المنبه المشترك غير صالحة.');
  return {
    title,
    time,
    timezone,
    recurrence,
    type,
    enabled: body?.enabled,
    participantIds: Array.isArray(body?.participantIds) ? body.participantIds.filter((id) => typeof id === 'string') : [],
    communityId: typeof body?.communityId === 'string' ? body.communityId : '',
    message: cleanText(body?.message, 500),
  };
}

function isValidTimezone(timezone) {
  if (!timezone) return false;
  try {
    new Intl.DateTimeFormat('en', { timeZone: timezone });
    return true;
  } catch {
    return false;
  }
}

function cleanText(value, maxLength) {
  return typeof value === 'string' ? value.trim().slice(0, maxLength) : '';
}

function normalizeUsername(value) {
  if (typeof value !== 'string') return '';
  const username = value.trim().toLowerCase();
  return /^[a-z0-9_]{3,30}$/.test(username) ? username : '';
}

function normalizeEmail(value) {
  if (typeof value !== 'string') return '';
  const email = value.trim().toLowerCase();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : '';
}

function hashToken(token) {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{40,60}$/.test(token)) {
    throw new ApiError(404, 'INVITATION_EXPIRED', 'الدعوة غير موجودة أو انتهت صلاحيتها.');
  }
  return createHash('sha256').update(token).digest('hex');
}

async function inTransaction(action) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await action(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function start() {
  const schemaUrl = new URL('./schema.sql', import.meta.url);
  await pool.query(await readFile(fileURLToPath(schemaUrl), 'utf8'));
  const server = app.listen(port, '0.0.0.0', () => {
    console.log(`MEAD API listening on port ${port}`);
  });

  const shutdown = (signal) => {
    console.log(`Received ${signal}; shutting down.`);
    server.close(async (error) => {
      await pool.end();
      if (error) {
        console.error('Server shutdown failed:', error);
        process.exitCode = 1;
      }
    });
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
}

start().catch(async (error) => {
  console.error('Failed to start MEAD API:', error);
  await pool.end();
  process.exitCode = 1;
});
