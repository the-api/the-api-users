import { Routings } from 'the-api-routings';
import type { AppContext } from 'the-api-routings';
import {
  clearOAuthCodeVerifier,
  getOAuthCodeVerifier,
  getOAuthAuthorizationUrl,
  OAUTH_SERVICES,
  getOAuthServiceSummaries,
  getOAuthServices,
  normalizeOAuthProviders,
  rememberOAuthCodeVerifier,
  rememberOAuthState,
  resolveOAuthIdentity,
  verifiedOAuthIdentity,
  validateOAuthState,
  findUserByOAuthService,
  withOAuthProvider,
  withoutOAuthProvider,
  isOAuthServiceConfigured,
  type OAuthIdentity,
  type OAuthServiceName,
} from '../lib/oauth';
import {
  TEMPORARY_PASSWORD_PREFIX,
  isTemporaryPassword,
  getExpiresAt,
  hashPassword,
  isExpired,
  normalizeEmail,
  normalizePhone,
  randomCode,
  randomSalt,
  randomToken,
  signJwt,
  verifyPassword,
} from '../lib/auth';
import {
  getAuthUserId,
  getDb,
  getDbWrite,
  getRequestUser,
  getUserRoles,
  isUserIdentityVerified,
  requireAuth,
  sendEmail,
  sendSms,
  type UserRecord,
} from '../lib/runtime';
import {
  USER_HIDDEN_FIELDS,
  USER_OWNER_PERMISSIONS,
  USER_VISIBLE_FOR,
  USER_SELF_EDITABLE_FIELDS,
} from '../lib/user-config';

const login = new Routings();

const CODE_EXPIRES_IN = process.env.AUTH_CODE_EXPIRES_IN || '30m';
const configuredRecoverCodeLength = Number(process.env.AUTH_RECOVER_CODE_LENGTH || 24);
const RECOVER_CODE_LENGTH = Number.isSafeInteger(configuredRecoverCodeLength)
  ? Math.max(24, configuredRecoverCodeLength)
  : 24;
const RECOVER_CODE_EXPIRES_IN = process.env.AUTH_RECOVER_CODE_EXPIRES_IN || CODE_EXPIRES_IN;
const REFRESH_EXPIRES_IN = process.env.AUTH_REFRESH_EXPIRES_IN || '30d';
const VERIFIED_ROLE = process.env.AUTH_VERIFIED_ROLE || process.env.AUTH_DEFAULT_ROLE || 'registered';
const UNVERIFIED_ROLE = process.env.AUTH_UNVERIFIED_ROLE || 'unverified';
const REQUIRE_EMAIL_VERIFICATION = process.env.AUTH_REQUIRE_EMAIL_VERIFICATION === 'true';
const MAX_CODE_ATTEMPTS = Number(process.env.AUTH_MAX_CODE_ATTEMPTS || 5);

const LOGIN_ERRORS = {
  PASSWORD_CHANGE_REQUIRED: { code: 130, status: 403, description: 'Set a permanent password first' },
  USER_NOT_FOUND: {
    code: 101,
    status: 404,
    description: 'User not found',
  },
  USER_ACCESS_DENIED: {
    code: 102,
    status: 403,
    description: 'User access denied',
  },
  EMAIL_EXISTS: {
    code: 103,
    status: 409,
    description: 'Email already exists',
  },
  PHONE_EXISTS: {
    code: 104,
    status: 409,
    description: 'Phone already exists',
  },
  LOGIN_EXISTS: {
    code: 105,
    status: 409,
    description: 'Login already exists',
  },
  EMAIL_NOT_CONFIRMED: {
    code: 106,
    status: 403,
    description: 'Email is not confirmed',
  },
  INVALID_OR_EXPIRED_CODE: {
    code: 107,
    status: 409,
    description: 'Code is invalid or expired',
  },
  WRONG_CODE: {
    code: 108,
    status: 409,
    description: 'Wrong code',
  },
  WRONG_PASSWORD: {
    code: 109,
    status: 409,
    description: 'Wrong password',
  },
  NO_TOKEN: {
    code: 110,
    status: 401,
    description: 'Token required',
  },
  INVALID_EMAIL: {
    code: 111,
    status: 400,
    description: 'Email is invalid',
  },
  INVALID_PHONE: {
    code: 112,
    status: 400,
    description: 'Phone is invalid',
  },
  PASSWORD_REQUIRED: {
    code: 113,
    status: 400,
    description: 'Password is required',
  },
  LOGIN_OR_EMAIL_REQUIRED: {
    code: 114,
    status: 400,
    description: 'Login or email is required',
  },
  NOTHING_TO_CONFIRM: {
    code: 115,
    status: 409,
    description: 'Nothing to confirm',
  },
  EMAIL_ALREADY_CONFIRMED: {
    code: 116,
    status: 409,
    description: 'Email is already confirmed',
  },
  SMS_SEND_FAILED: {
    code: 117,
    status: 502,
    description: 'SMS provider failed to deliver the message',
  },
  OAUTH_SERVICE_NOT_SUPPORTED: {
    code: 118,
    status: 404,
    description: 'OAuth service is not supported',
  },
  OAUTH_CONFIG_NOT_FOUND: {
    code: 119,
    status: 404,
    description: 'OAuth configuration not found',
  },
  OAUTH_TOKEN_REQUIRED: {
    code: 120,
    status: 400,
    description: 'OAuth code or token is required',
  },
  OAUTH_INVALID_TOKEN: {
    code: 121,
    status: 401,
    description: 'OAuth token is invalid or expired',
  },
  OAUTH_INVALID_STATE: {
    code: 122,
    status: 401,
    description: 'OAuth state is invalid',
  },
  OAUTH_CONFLICT: {
    code: 123,
    status: 409,
    description: 'OAuth identity belongs to another user',
  },
  OAUTH_IDENTITY_REQUIRED: {
    code: 124,
    status: 400,
    description: 'OAuth provider did not return an email or phone',
  },
  OAUTH_INVALID_REDIRECT_URI: {
    code: 125,
    status: 400,
    description: 'OAuth redirect URI is invalid',
  },
  OAUTH_LAST_LOGIN_METHOD: {
    code: 126,
    status: 409,
    description: 'Cannot unlink the last available login method',
  },
} as const;

const AUTH_EMAIL_TEMPLATES = {
  login_register_code: {
    subject: 'Confirm your email',
    text: 'Use this code to confirm your email: {{code}}',
  },
  login_recover_code: {
    subject: 'Password recovery code',
    text: 'Use this code to restore your password: {{code}}',
  },
  login_email_change_code: {
    subject: 'Confirm your new email',
    text: 'Use this code to confirm your new email: {{code}}',
  },
};

const getRoleAfterVerifiedIdentity = (role: string | null | undefined): string =>
  role === UNVERIFIED_ROLE || !role ? VERIFIED_ROLE : role;

const trimString = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const result = value.trim();
  return result || null;
};

const toPublicAuthUser = (user: Partial<UserRecord>) => ({
  id: user.id,
  email: user.email || null,
  phone: user.phone || null,
  fullName: user.fullName || null,
  role: user.role || (isUserIdentityVerified(user) ? VERIFIED_ROLE : UNVERIFIED_ROLE),
  roles: getUserRoles(user),
  avatar: user.avatar || null,
  locale: user.locale || null,
  timezone: user.timezone || null,
  isEmailVerified: !!user.isEmailVerified,
  isPhoneVerified: !!user.isPhoneVerified,
  oauthServices: getOAuthServices(user.oauthProviders),
});

const findUserByEmail = async (c: AppContext, email: string): Promise<UserRecord | undefined> => {
  const db = getDb(c);
  return db('users')
    .whereRaw('LOWER(email) = ?', [email])
    .first() as Promise<UserRecord | undefined>;
};

const findUserByLogin = async (c: AppContext, loginName: string): Promise<UserRecord | undefined> => {
  const db = getDb(c);
  return db('users')
    .whereRaw('LOWER(login) = ?', [loginName.toLowerCase()])
    .first() as Promise<UserRecord | undefined>;
};

const findUserByPhone = async (c: AppContext, phone: string): Promise<UserRecord | undefined> => {
  const db = getDb(c);
  return db('users').where({ phone }).first() as Promise<UserRecord | undefined>;
};

const findUserByRefresh = async (c: AppContext, refresh: string): Promise<UserRecord | undefined> => {
  const db = getDb(c);
  return db('users').where({ refresh }).first() as Promise<UserRecord | undefined>;
};

const findUserByRecoverCode = async (c: AppContext, code: string): Promise<UserRecord | undefined> => {
  const db = getDb(c);
  return db('users').where({ recoverCode: code }).first() as Promise<UserRecord | undefined>;
};

const assertUserActive = (user: UserRecord | undefined): UserRecord => {
  if (!user || user.isDeleted) throw new Error('USER_NOT_FOUND');
  if (user.isBanned) throw new Error('USER_ACCESS_DENIED');
  return user;
};

const ensureEmailUnique = async (
  c: AppContext,
  email: string,
  exceptUserId?: number,
): Promise<void> => {
  const db = getDb(c);
  const query = db('users').whereRaw('LOWER(email) = ?', [email]);
  if (exceptUserId) query.whereNot({ id: exceptUserId });
  const existing = await query.first();
  if (existing) throw new Error('EMAIL_EXISTS');
};

const ensurePhoneUnique = async (
  c: AppContext,
  phone: string,
  exceptUserId?: number,
): Promise<void> => {
  const db = getDb(c);
  const query = db('users').where({ phone });
  if (exceptUserId) query.whereNot({ id: exceptUserId });
  const existing = await query.first();
  if (existing) throw new Error('PHONE_EXISTS');
};

const ensureLoginUnique = async (
  c: AppContext,
  loginName: string,
  exceptUserId?: number,
): Promise<void> => {
  const db = getDb(c);
  const query = db('users').whereRaw('LOWER(login) = ?', [loginName.toLowerCase()]);
  if (exceptUserId) query.whereNot({ id: exceptUserId });
  const existing = await query.first();
  if (existing) throw new Error('LOGIN_EXISTS');
};

const getRandomOAuthLoginNumber = (): number => Math.floor(Math.random() * 9999) + 1;
const MAX_OAUTH_LOGIN_ATTEMPTS = 100;

const getOAuthLoginBase = (identityValue: string): string => identityValue.split('@')[0] || identityValue;

const formatOAuthLogin = (base: string, number: number): string => {
  const suffix = String(number);
  return `${base.slice(0, Math.max(0, 255 - suffix.length))}${suffix}`;
};

const createUniqueOAuthLogin = async (c: AppContext, identityValue: string): Promise<string> => {
  const base = getOAuthLoginBase(identityValue);
  let number = getRandomOAuthLoginNumber();
  let attempts = 0;

  while (attempts < MAX_OAUTH_LOGIN_ATTEMPTS) {
    attempts += 1;
    const loginName = formatOAuthLogin(base, number);
    const existing = await findUserByLogin(c, loginName);
    if (!existing) return loginName;

    number += getRandomOAuthLoginNumber();
  }

  throw new Error('LOGIN_EXISTS');
};

const saveAuthResult = async (
  c: AppContext,
  user: UserRecord,
  refreshOverride?: string,
): Promise<void> => {
  if (isTemporaryPassword(user.password)) throw new Error('PASSWORD_CHANGE_REQUIRED');
  const dbWrite = getDbWrite(c);
  const refresh = refreshOverride
    || (!isExpired(user.timeRefreshExpired) ? user.refresh : undefined)
    || randomToken();
  const timeRefreshExpired = getExpiresAt(REFRESH_EXPIRES_IN, 30 * 24 * 60 * 60);

  await dbWrite('users')
    .where({ id: user.id })
    .update({
      refresh,
      timeRefreshExpired,
      timeUpdated: dbWrite.fn.now(),
    });

  const token = signJwt({
    userId: user.id,
    role: user.role || (isUserIdentityVerified(user) ? VERIFIED_ROLE : UNVERIFIED_ROLE),
    roles: getUserRoles(user),
    email: user.email || undefined,
    phone: user.phone || undefined,
    fullName: user.fullName || undefined,
  });

  c.set('result', {
    ...toPublicAuthUser(user),
    token,
    refresh,
  });
};

const setCode = async (
  c: AppContext,
  userId: number,
  {
    codeField,
    attemptsField,
    expiresField,
    code,
    expiresAt,
    extra = {},
  }: {
    codeField: keyof UserRecord;
    attemptsField: keyof UserRecord;
    expiresField: keyof UserRecord;
    code: string;
    expiresAt: Date;
    extra?: Partial<UserRecord>;
  },
): Promise<void> => {
  const dbWrite = getDbWrite(c);
  await dbWrite('users')
    .where({ id: userId })
    .update({
      [codeField]: code,
      [attemptsField]: 0,
      [expiresField]: expiresAt,
      ...extra,
      timeUpdated: dbWrite.fn.now(),
    });
};

const clearCode = async (
  c: AppContext,
  userId: number,
  {
    codeField,
    attemptsField,
    expiresField,
    extra = {},
  }: {
    codeField: keyof UserRecord;
    attemptsField: keyof UserRecord;
    expiresField: keyof UserRecord;
    extra?: Partial<UserRecord>;
  },
): Promise<void> => {
  const dbWrite = getDbWrite(c);
  await dbWrite('users')
    .where({ id: userId })
    .update({
      [codeField]: null,
      [attemptsField]: 0,
      [expiresField]: null,
      ...extra,
      timeUpdated: dbWrite.fn.now(),
    });
};

const failCodeAttempt = async (
  c: AppContext,
  user: UserRecord | undefined,
  attemptsField: keyof UserRecord,
  errorName = 'INVALID_OR_EXPIRED_CODE',
): Promise<never> => {
  if (user?.id) {
    const dbWrite = getDbWrite(c);
    await dbWrite('users')
      .where({ id: user.id })
      .update({
        [attemptsField]: Math.min(MAX_CODE_ATTEMPTS, Number(user[attemptsField] || 0) + 1),
        timeUpdated: dbWrite.fn.now(),
      });
  }

  throw new Error(errorName);
};

const verifyStoredCode = async (
  c: AppContext,
  user: UserRecord | undefined,
  {
    code,
    codeField,
    attemptsField,
    expiresField,
    errorName = 'INVALID_OR_EXPIRED_CODE',
  }: {
    code: string;
    codeField: keyof UserRecord;
    attemptsField: keyof UserRecord;
    expiresField: keyof UserRecord;
    errorName?: string;
  },
): Promise<UserRecord> => {
  if (!user) {
    throw new Error(errorName);
  }

  const savedCode = trimString(user[codeField]);
  const attempts = Number(user[attemptsField] || 0);
  const expiresAt = user[expiresField];

  if (!savedCode || attempts >= MAX_CODE_ATTEMPTS || isExpired(expiresAt as Date | string | null | undefined) || savedCode !== code) {
    await failCodeAttempt(c, user, attemptsField, errorName);
  }

  return user;
};

const sendRegisterCode = async (c: AppContext, user: UserRecord, code: string): Promise<void> => {
  if (!user.email) return;
  await sendEmail(c, {
    to: user.email,
    template: 'login_register_code',
    data: { code, email: user.email, fullName: user.fullName || '' },
  });
};

const sendRecoverCode = async (c: AppContext, user: UserRecord, code: string): Promise<void> => {
  if (!user.email) return;
  await sendEmail(c, {
    to: user.email,
    template: 'login_recover_code',
    data: { code, email: user.email, fullName: user.fullName || '' },
  });
};

const sendEmailChangeCode = async (c: AppContext, email: string, user: UserRecord, code: string): Promise<void> => {
  await sendEmail(c, {
    to: email,
    template: 'login_email_change_code',
    data: { code, email, fullName: user.fullName || '' },
  });
};

const sendPhoneConfirmationCode = async (c: AppContext, phone: string, code: string): Promise<void> => {
  await sendSms(c, {
    to: phone,
    body: `Your confirmation code is ${code}`,
  });
};

const getCurrentUserRecord = async (c: AppContext): Promise<UserRecord> => {
  const authUser = requireAuth(c);
  const db = getDb(c);
  const user = await db('users').where({ id: authUser.userId }).first() as UserRecord | undefined;
  return assertUserActive(user);
};

const getBodyObject = (c: AppContext): Record<string, unknown> => (
  c.var.body && typeof c.var.body === 'object' && !Array.isArray(c.var.body)
    ? (c.var.body as Record<string, unknown>)
    : {}
);

const getConfirmationPayload = async (c: AppContext, target: 'email' | 'phone') => {
  const user = await getCurrentUserRecord(c);
  const code = trimString(getBodyObject(c).code);
  if (!code) throw new Error('INVALID_OR_EXPIRED_CODE');

  return { user, code };
};

const getOptionalCurrentUserRecord = async (c: AppContext): Promise<UserRecord | undefined> => {
  const authUser = getRequestUser(c);
  const authUserId = getAuthUserId(authUser);

  if (authUserId === undefined || !Array.isArray(authUser.roles) || authUser.roles.includes('guest')) {
    return undefined;
  }

  const db = getDb(c);
  const user = await db('users').where({ id: authUserId }).first() as UserRecord | undefined;
  return assertUserActive(user);
};

const shouldRequireVerifiedIdentity = (user: UserRecord): boolean =>
  REQUIRE_EMAIL_VERIFICATION && !isUserIdentityVerified(user);

const chooseOAuthTargetUser = ({
  currentUser,
  userByService,
  userByEmail,
  userByPhone,
}: {
  currentUser?: UserRecord;
  userByService?: UserRecord;
  userByEmail?: UserRecord;
  userByPhone?: UserRecord;
}): UserRecord | undefined => {
  const candidates = [userByService, userByEmail, userByPhone].filter(Boolean) as UserRecord[];

  if (currentUser) {
    for (const candidate of candidates) {
      if (candidate.id !== currentUser.id) throw new Error('OAUTH_CONFLICT');
    }

    return currentUser;
  }

  const uniqueCandidates = new Map<number, UserRecord>();
  for (const candidate of candidates) uniqueCandidates.set(candidate.id, candidate);

  if (uniqueCandidates.size > 1) throw new Error('OAUTH_CONFLICT');
  return Array.from(uniqueCandidates.values())[0];
};

const createOAuthUser = async (c: AppContext, identity: OAuthIdentity): Promise<UserRecord> => {
  const dbWrite = getDbWrite(c);
  const email = identity.email || null;
  const phone = identity.phone ? normalizePhone(identity.phone) : null;
  const identityValue = email || phone;

  if (!identityValue) throw new Error('OAUTH_IDENTITY_REQUIRED');

  if (email) await ensureEmailUnique(c, email);
  if (phone) await ensurePhoneUnique(c, phone);
  const loginName = await createUniqueOAuthLogin(c, identityValue);
  const fullName = identity.fullName || null;
  const avatar = identity.avatar || null;
  const locale = identity.locale || null;
  const payload: Record<string, unknown> = {
    timeCreated: dbWrite.fn.now(),
    isBanned: false,
    isDeleted: false,
    login: loginName,
    isEmailVerified: !!email && !!identity.emailVerified,
    isEmailInvalid: false,
    isPhoneVerified: !!phone && !!identity.phoneVerified,
    isPhoneInvalid: false,
    password: '',
    salt: randomSalt(),
    role: identity.emailVerified || identity.phoneVerified
      ? getRoleAfterVerifiedIdentity(null)
      : UNVERIFIED_ROLE,
    refresh: randomToken(),
    timeRefreshExpired: getExpiresAt(REFRESH_EXPIRES_IN, 30 * 24 * 60 * 60),
    oauthProviders: withOAuthProvider(null, identity),
    registerCodeAttempts: 0,
    recoverCodeAttempts: 0,
    phoneCodeAttempts: 0,
    phoneChangeCodeAttempts: 0,
    emailChangeCodeAttempts: 0,
  };

  if (email) payload.email = email;
  if (phone) payload.phone = phone;
  if (fullName) payload.fullName = fullName;
  if (avatar) payload.avatar = avatar;
  if (locale) payload.locale = locale;

  const [user] = await dbWrite('users')
    .insert(payload)
    .returning('*') as UserRecord[];

  return user;
};

const syncUserWithOAuthIdentity = async (
  c: AppContext,
  user: UserRecord,
  identity: OAuthIdentity,
): Promise<UserRecord> => {
  const dbWrite = getDbWrite(c);
  const email = identity.email || null;
  const phone = identity.phone ? normalizePhone(identity.phone) : null;
  const updates: Partial<UserRecord> = {
    oauthProviders: withOAuthProvider(user.oauthProviders, identity),
  };

  if (identity.fullName && !user.fullName) updates.fullName = identity.fullName;
  if (identity.avatar && !user.avatar) updates.avatar = identity.avatar;
  if (identity.locale && !user.locale) updates.locale = identity.locale;

  if (email && !user.email) {
    await ensureEmailUnique(c, email, user.id);
    updates.email = email;
    updates.isEmailVerified = true;
  } else if (email && user.email && user.email === email && !user.isEmailVerified) {
    updates.isEmailVerified = true;
  }

  // A verified provider email completes an account created with a temporary password.
  if (email && user.email === email && isTemporaryPassword(user.password)) {
    updates.password = '';
    updates.registerCode = null;
    updates.registerCodeAttempts = 0;
    updates.timeRegisterCodeExpired = null;
  }

  if (phone && !user.phone) {
    await ensurePhoneUnique(c, phone, user.id);
    updates.phone = phone;
    updates.isPhoneVerified = true;
  } else if (phone && user.phone && user.phone === phone && !user.isPhoneVerified) {
    updates.isPhoneVerified = true;
  }

  if (email || phone) {
    updates.role = getRoleAfterVerifiedIdentity(user.role);
  }

  if (!Object.keys(updates).length) return user;

  await dbWrite('users')
    .where({ id: user.id })
    .update({
      ...updates,
      timeUpdated: dbWrite.fn.now(),
    });

  return {
    ...user,
    ...updates,
  };
};

const getOAuthBody = (c: AppContext): Record<string, unknown> => getBodyObject(c);

const registerOAuthRoutes = (service: OAuthServiceName): void => {
  login.get(`/login/${service}`, async (c) => {
    if (!isOAuthServiceConfigured(service)) {
      throw new Error('OAUTH_SERVICE_NOT_SUPPORTED');
    }

    const { state, url, codeVerifier } = getOAuthAuthorizationUrl(service);
    rememberOAuthState(c, service, state);
    if (codeVerifier) rememberOAuthCodeVerifier(c, service, codeVerifier);
    return c.redirect(url);
  });

  login.post(`/login/${service}`, async (c) => {
    if (!isOAuthServiceConfigured(service)) {
      throw new Error('OAUTH_SERVICE_NOT_SUPPORTED');
    }

    const body = getOAuthBody(c);
    const state = trimString(body.state);

    if (!validateOAuthState(c, service, state)) {
      throw new Error('OAUTH_INVALID_STATE');
    }

    const identity = await resolveOAuthIdentity(service, {
      code: trimString(body.code),
      accessToken: trimString(body.accessToken ?? body.access_token ?? body.token),
      idToken: trimString(body.idToken ?? body.id_token),
      redirectUri: trimString(body.redirectUri ?? body.redirect_uri),
      codeVerifier: trimString(body.codeVerifier ?? body.code_verifier) || getOAuthCodeVerifier(c, service),
      user: body.user,
    });
    clearOAuthCodeVerifier(c, service);

    const normalizedIdentity = verifiedOAuthIdentity(identity);
    const currentUser = await getOptionalCurrentUserRecord(c);
    const userByService = await findUserByOAuthService(c, service, identity.externalId);
    const userByEmail = normalizedIdentity.email ? await findUserByEmail(c, normalizedIdentity.email) : undefined;
    const providerPhone = normalizedIdentity.phone;
    const userByPhone = providerPhone ? await findUserByPhone(c, providerPhone) : undefined;
    if (!currentUser && !userByService && identity.email && !identity.emailVerified
      && await findUserByEmail(c, identity.email)) {
      throw new Error('OAUTH_CONFLICT');
    }

    let user = chooseOAuthTargetUser({
      currentUser,
      userByService: userByService ? assertUserActive(userByService) : undefined,
      userByEmail: userByEmail ? assertUserActive(userByEmail) : undefined,
      userByPhone: userByPhone ? assertUserActive(userByPhone) : undefined,
    });

    if (!user) {
      user = await createOAuthUser(c, identity);
    } else {
      user = await syncUserWithOAuthIdentity(c, user, normalizedIdentity);
    }

    await saveAuthResult(c, user, !isExpired(user.timeRefreshExpired) ? user.refresh || undefined : undefined);
  });

  login.delete(`/login/${service}`, async (c) => {
    const user = await getCurrentUserRecord(c);
    const providers = normalizeOAuthProviders(user.oauthProviders);
    const linkedServices = getOAuthServices(providers);

    if (!providers[service]) {
      c.set('result', {
        ok: true,
        oauthServices: linkedServices,
      });
      return;
    }

    if (!(user.password && user.salt) && linkedServices.length <= 1) {
      throw new Error('OAUTH_LAST_LOGIN_METHOD');
    }

    const nextProviders = withoutOAuthProvider(providers, service);
    const dbWrite = getDbWrite(c);

    await dbWrite('users')
      .where({ id: user.id })
      .update({
        oauthProviders: nextProviders,
        timeUpdated: dbWrite.fn.now(),
      });

    c.set('result', {
      ok: true,
      oauthServices: getOAuthServices(nextProviders),
    });
  });
};

login.errors(LOGIN_ERRORS);
login.emailTemplates(AUTH_EMAIL_TEMPLATES);

login.post('/login/register', async (c) => {
  const body = getBodyObject(c);
  const email = normalizeEmail(body.email);
  const password = trimString(body.password);
  const phone = body.phone === undefined || body.phone === null ? null : normalizePhone(body.phone);
  const loginName = trimString(body.login);
  const fullName = trimString(body.fullName);
  const locale = trimString(body.locale);
  const timezone = trimString(body.timezone);

  if (!email) throw new Error('INVALID_EMAIL');
  if (!password) throw new Error('PASSWORD_REQUIRED');
  if (body.phone !== undefined && body.phone !== null && !phone) throw new Error('INVALID_PHONE');

  await ensureEmailUnique(c, email);
  if (phone) await ensurePhoneUnique(c, phone);
  if (loginName) await ensureLoginUnique(c, loginName);

  const dbWrite = getDbWrite(c);
  const salt = randomSalt();
  const passwordHash = hashPassword(password, salt);
  const registerCode = REQUIRE_EMAIL_VERIFICATION ? randomCode() : null;
  const timeRegisterCodeExpired = REQUIRE_EMAIL_VERIFICATION
    ? getExpiresAt(CODE_EXPIRES_IN, 30 * 60)
    : null;
  const phoneCode = phone ? randomCode() : null;
  const timePhoneCodeExpired = phone ? getExpiresAt(CODE_EXPIRES_IN, 30 * 60) : null;
  const refresh = randomToken();
  const timeRefreshExpired = getExpiresAt(REFRESH_EXPIRES_IN, 30 * 24 * 60 * 60);

  const [user] = await dbWrite('users')
    .insert({
      login: loginName,
      password: passwordHash,
      salt,
      timePasswordChanged: dbWrite.fn.now(),
      email,
      isEmailVerified: !REQUIRE_EMAIL_VERIFICATION,
      phone,
      isPhoneVerified: !phone,
      fullName,
      role: REQUIRE_EMAIL_VERIFICATION ? UNVERIFIED_ROLE : VERIFIED_ROLE,
      locale,
      timezone,
      refresh,
      timeRefreshExpired,
      registerCode,
      registerCodeAttempts: 0,
      timeRegisterCodeExpired,
      phoneCode,
      phoneCodeAttempts: 0,
      timePhoneCodeExpired,
    })
    .returning('*') as UserRecord[];

  if (registerCode) await sendRegisterCode(c, user, registerCode);
  if (phone && phoneCode) await sendPhoneConfirmationCode(c, phone, phoneCode);

  if (!REQUIRE_EMAIL_VERIFICATION) {
    await saveAuthResult(c, user);
    return;
  }

  c.set('result', {
    ...toPublicAuthUser(user),
    ok: true,
    refresh,
    emailConfirmationRequired: true,
    phoneConfirmationRequired: !!phone,
  });
});

const confirmRegistration = async (c: AppContext) => {
  const body = getBodyObject(c);
  const email = normalizeEmail(body.email);
  const code = trimString(body.code);

  if (!email || !code) throw new Error('INVALID_OR_EXPIRED_CODE');

  const user = assertUserActive(await findUserByEmail(c, email));
  await verifyStoredCode(c, user, {
    code,
    codeField: 'registerCode',
    attemptsField: 'registerCodeAttempts',
    expiresField: 'timeRegisterCodeExpired',
  });

  const dbWrite = getDbWrite(c);
  await dbWrite('users')
    .where({ id: user.id })
    .update({
      isEmailVerified: true,
      role: getRoleAfterVerifiedIdentity(user.role),
      registerCode: null,
      registerCodeAttempts: 0,
      timeRegisterCodeExpired: null,
      timeUpdated: dbWrite.fn.now(),
    });

  const refreshedUser = {
    ...user,
    role: getRoleAfterVerifiedIdentity(user.role),
    isEmailVerified: true,
    registerCode: null,
    registerCodeAttempts: 0,
    timeRegisterCodeExpired: null,
  };

  await saveAuthResult(c, refreshedUser);
};

login.post('/login/register/confirm', confirmRegistration);
login.post('/login/register/check', confirmRegistration);

login.post('/login/register/resend', async (c) => {
  const body = getBodyObject(c);
  const email = normalizeEmail(body.email);
  if (!email) throw new Error('INVALID_EMAIL');

  const user = assertUserActive(await findUserByEmail(c, email));
  if (user.isEmailVerified) throw new Error('EMAIL_ALREADY_CONFIRMED');

  const code = randomCode();
  await setCode(c, user.id, {
    codeField: 'registerCode',
    attemptsField: 'registerCodeAttempts',
    expiresField: 'timeRegisterCodeExpired',
    code,
    expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
  });

  await sendRegisterCode(c, user, code);
  c.set('result', { ok: true });
});

login.post('/login', async (c) => {
  const body = getBodyObject(c);
  const password = trimString(body.password);
  const email = normalizeEmail(body.email ?? body.login);
  const loginName = body.email ? null : trimString(body.login);

  if (!password) throw new Error('PASSWORD_REQUIRED');
  if (!email && !loginName) throw new Error('LOGIN_OR_EMAIL_REQUIRED');

  const user = assertUserActive(email
    ? await findUserByEmail(c, email)
    : await findUserByLogin(c, loginName as string));

  if (isTemporaryPassword(user.password)) {
    if (!user.salt || !verifyPassword(password, user.salt, user.password.slice(TEMPORARY_PASSWORD_PREFIX.length))) {
      throw new Error('USER_NOT_FOUND');
    }
    const code = randomToken();
    const changed = await getDbWrite(c)('users').where({ id: user.id, password: user.password }).update({
      recoverCode: code, recoverCodeAttempts: 0,
      timeRecoverCodeExpired: getExpiresAt(RECOVER_CODE_EXPIRES_IN, 30 * 60),
    });
    if (!changed) throw new Error('USER_NOT_FOUND');
    c.set('result', { passwordChangeRequired: true, passwordSetupToken: code });
    return;
  }

  if (!user.password || !user.salt || !verifyPassword(password, user.salt, user.password)) {
    throw new Error('USER_NOT_FOUND');
  }

  if (shouldRequireVerifiedIdentity(user)) {
    throw new Error('EMAIL_NOT_CONFIRMED');
  }

  await saveAuthResult(c, user, !isExpired(user.timeRefreshExpired) ? user.refresh || undefined : undefined);
});

const refreshHandler = async (c: AppContext) => {
  const body = c.req.method === 'GET'
    ? {}
    : getBodyObject(c);
  const refreshQuery = c.var.query?.refresh;
  const refresh = trimString(body.refresh)
    || trimString(Array.isArray(refreshQuery) ? refreshQuery[0] : refreshQuery);
  if (!refresh) throw new Error('USER_NOT_FOUND');

  const user = assertUserActive(await findUserByRefresh(c, refresh));
  if (!user.refresh || user.refresh !== refresh || isExpired(user.timeRefreshExpired)) {
    throw new Error('USER_NOT_FOUND');
  }

  if (shouldRequireVerifiedIdentity(user)) {
    throw new Error('EMAIL_NOT_CONFIRMED');
  }

  await saveAuthResult(c, user, refresh);
};

login.post('/login/refresh', refreshHandler);
login.get('/login/refresh', refreshHandler);

login.post('/login/forgot', async (c) => {
  const body = getBodyObject(c);
  const email = normalizeEmail(body.email ?? body.login);
  const loginName = body.email ? null : trimString(body.login);

  const user = email
    ? await findUserByEmail(c, email)
    : loginName
      ? await findUserByLogin(c, loginName)
      : undefined;

  if (!user || user.isDeleted || !user.email) {
    c.set('result', { ok: true });
    return;
  }

  const code = randomCode(RECOVER_CODE_LENGTH);
  await setCode(c, user.id, {
    codeField: 'recoverCode',
    attemptsField: 'recoverCodeAttempts',
    expiresField: 'timeRecoverCodeExpired',
    code,
    expiresAt: getExpiresAt(RECOVER_CODE_EXPIRES_IN, 30 * 60),
  });

  await sendRecoverCode(c, user, code);
  c.set('result', { ok: true });
});

login.post('/login/restore', async (c) => {
  const body = getBodyObject(c);
  const code = trimString(body.code);
  const password = trimString(body.password);

  if (!code || !password) throw new Error('WRONG_CODE');

  const user = await verifyStoredCode(c, await findUserByRecoverCode(c, code), {
    code,
    codeField: 'recoverCode',
    attemptsField: 'recoverCodeAttempts',
    expiresField: 'timeRecoverCodeExpired',
    errorName: 'WRONG_CODE',
  });

  assertUserActive(user);
  const dbWrite = getDbWrite(c);
  const salt = randomSalt();
  const passwordHash = hashPassword(password, salt);

  const temporary = isTemporaryPassword(user.password);
  if (temporary && user.salt && verifyPassword(password, user.salt, user.password!.slice(TEMPORARY_PASSWORD_PREFIX.length))) throw new Error('PASSWORD_CHANGE_REQUIRED');
  const changed = await dbWrite('users')
    .where({ id: user.id, recoverCode: code, password: user.password, email: user.email })
    .update({
      ...(temporary ? { isEmailVerified: true, isEmailInvalid: false, registerCode: null, registerCodeAttempts: 0, timeRegisterCodeExpired: null, role: user.role === UNVERIFIED_ROLE ? VERIFIED_ROLE : user.role } : {}),
      password: passwordHash,
      salt,
      refresh: randomToken(),
      timeRefreshExpired: new Date(0),
      timePasswordChanged: dbWrite.fn.now(),
      recoverCode: null,
      recoverCodeAttempts: 0,
      timeRecoverCodeExpired: null,
      timeUpdated: dbWrite.fn.now(),
    });

  if (!changed) throw new Error('WRONG_CODE');
  if (temporary) {
    const updated = await dbWrite('users').where({ id: user.id }).first() as UserRecord;
    await saveAuthResult(c, updated);
  } else c.set('result', { ok: true });
});

login.patch('/login', async (c) => {
  const authUser = requireAuth(c);
  const body = getBodyObject(c);
  const user = await getCurrentUserRecord(c);
  const dbWrite = getDbWrite(c);

  const updates: Partial<UserRecord> = {};
  let passwordChanged = false;
  let emailChangeRequested = false;
  let phoneChangeRequested = false;

  for (const field of USER_SELF_EDITABLE_FIELDS) {
    if (body[field] !== undefined) {
      updates[field as keyof UserRecord] = trimString(body[field]);
    }
  }

  const currentPassword = trimString(body.password);
  const newPassword = trimString(body.newPassword);

  if (currentPassword || newPassword) {
    if (!currentPassword || !newPassword || !user.password || !user.salt) {
      throw new Error('WRONG_PASSWORD');
    }

    if (!verifyPassword(currentPassword, user.salt, user.password)) {
      throw new Error('WRONG_PASSWORD');
    }

    const salt = randomSalt();
    updates.password = hashPassword(newPassword, salt);
    updates.salt = salt;
    updates.timePasswordChanged = dbWrite.fn.now() as unknown as Date;
    passwordChanged = true;
  }

  const nextEmail = body.email === undefined ? null : normalizeEmail(body.email);
  if (body.email !== undefined) {
    if (!nextEmail) throw new Error('INVALID_EMAIL');
    if (nextEmail !== user.email) {
      await ensureEmailUnique(c, nextEmail, user.id);

      const code = randomCode();
      await setCode(c, user.id, {
        codeField: 'emailChangeCode',
        attemptsField: 'emailChangeCodeAttempts',
        expiresField: 'timeEmailChangeCodeExpired',
        code,
        expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
        extra: {
          emailToChange: nextEmail,
        },
      });

      await sendEmailChangeCode(c, nextEmail, user, code);
      emailChangeRequested = true;
    }
  }

  const nextPhone = body.phone === undefined ? null : normalizePhone(body.phone);
  if (body.phone !== undefined) {
    if (!nextPhone) throw new Error('INVALID_PHONE');

    if (nextPhone !== user.phone) {
      await ensurePhoneUnique(c, nextPhone, user.id);

      const code = randomCode();
      await setCode(c, user.id, {
        codeField: 'phoneChangeCode',
        attemptsField: 'phoneChangeCodeAttempts',
        expiresField: 'timePhoneChangeCodeExpired',
        code,
        expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
        extra: {
          phoneToChange: nextPhone,
        },
      });

      await sendPhoneConfirmationCode(c, nextPhone, code);
      phoneChangeRequested = true;
    } else if (user.phone && !user.isPhoneVerified) {
      const code = randomCode();
      await setCode(c, user.id, {
        codeField: 'phoneCode',
        attemptsField: 'phoneCodeAttempts',
        expiresField: 'timePhoneCodeExpired',
        code,
        expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
      });
      await sendPhoneConfirmationCode(c, user.phone, code);
      phoneChangeRequested = true;
    }
  }

  if (Object.keys(updates).length) {
    await dbWrite('users')
      .where({ id: authUser.userId })
      .update({
        ...updates,
        timeUpdated: dbWrite.fn.now(),
      });
  }

  c.set('result', {
    ok: true,
    passwordChanged,
    emailChangeRequested,
    phoneChangeRequested,
  });
});

const confirmEmailChange = async (c: AppContext) => {
  const { user, code } = await getConfirmationPayload(c, 'email');

  if (!user.emailToChange) throw new Error('NOTHING_TO_CONFIRM');

  await verifyStoredCode(c, user, {
    code,
    codeField: 'emailChangeCode',
    attemptsField: 'emailChangeCodeAttempts',
    expiresField: 'timeEmailChangeCodeExpired',
  });

  await ensureEmailUnique(c, user.emailToChange, user.id);

  const dbWrite = getDbWrite(c);
  await dbWrite('users')
    .where({ id: user.id })
    .update({
      email: user.emailToChange,
      emailToChange: null,
      emailChangeCode: null,
      emailChangeCodeAttempts: 0,
      timeEmailChangeCodeExpired: null,
      isEmailVerified: true,
      isEmailInvalid: false,
      role: getRoleAfterVerifiedIdentity(user.role),
      timeUpdated: dbWrite.fn.now(),
    });

  await saveAuthResult(c, {
    ...user,
    role: getRoleAfterVerifiedIdentity(user.role),
    email: user.emailToChange,
    emailToChange: null,
    isEmailVerified: true,
    isEmailInvalid: false,
  });
};

login.post('/login/email', confirmEmailChange);
login.post('/login/email/confirm', confirmEmailChange);

login.post('/login/email/resend', async (c) => {
  const user = await getCurrentUserRecord(c);

  if (user.emailToChange) {
    const code = randomCode();
    await setCode(c, user.id, {
      codeField: 'emailChangeCode',
      attemptsField: 'emailChangeCodeAttempts',
      expiresField: 'timeEmailChangeCodeExpired',
      code,
      expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
      extra: {
        emailToChange: user.emailToChange,
      },
    });

    await sendEmailChangeCode(c, user.emailToChange, user, code);
    c.set('result', { ok: true });
    return;
  }

  if (!user.email || user.isEmailVerified) {
    throw new Error('NOTHING_TO_CONFIRM');
  }

  const code = randomCode();
  await setCode(c, user.id, {
    codeField: 'registerCode',
    attemptsField: 'registerCodeAttempts',
    expiresField: 'timeRegisterCodeExpired',
    code,
    expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
  });

  await sendRegisterCode(c, user, code);
  c.set('result', { ok: true });
});

const confirmPhone = async (c: AppContext) => {
  const { user, code } = await getConfirmationPayload(c, 'phone');
  const dbWrite = getDbWrite(c);

  if (user.phoneToChange && user.phoneChangeCode) {
    await verifyStoredCode(c, user, {
      code,
      codeField: 'phoneChangeCode',
      attemptsField: 'phoneChangeCodeAttempts',
      expiresField: 'timePhoneChangeCodeExpired',
    });

    await ensurePhoneUnique(c, user.phoneToChange, user.id);

    await dbWrite('users')
      .where({ id: user.id })
      .update({
        phone: user.phoneToChange,
        phoneToChange: null,
        phoneChangeCode: null,
        phoneChangeCodeAttempts: 0,
        timePhoneChangeCodeExpired: null,
        isPhoneVerified: true,
        timeUpdated: dbWrite.fn.now(),
      });

    await saveAuthResult(c, {
      ...user,
      phone: user.phoneToChange,
      phoneToChange: null,
      isPhoneVerified: true,
    });
    return;
  }

  if (!user.phone || !user.phoneCode) {
    throw new Error('NOTHING_TO_CONFIRM');
  }

  await verifyStoredCode(c, user, {
    code,
    codeField: 'phoneCode',
    attemptsField: 'phoneCodeAttempts',
    expiresField: 'timePhoneCodeExpired',
  });

  await clearCode(c, user.id, {
    codeField: 'phoneCode',
    attemptsField: 'phoneCodeAttempts',
    expiresField: 'timePhoneCodeExpired',
    extra: {
      isPhoneVerified: true,
    },
  });

  await saveAuthResult(c, {
    ...user,
    isPhoneVerified: true,
    phoneCode: null,
  });
};

login.post('/login/phone', confirmPhone);
login.post('/login/phone/confirm', confirmPhone);

login.post('/login/phone/resend', async (c) => {
  const user = await getCurrentUserRecord(c);

  if (user.phoneToChange) {
    const code = randomCode();
    await setCode(c, user.id, {
      codeField: 'phoneChangeCode',
      attemptsField: 'phoneChangeCodeAttempts',
      expiresField: 'timePhoneChangeCodeExpired',
      code,
      expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
      extra: {
        phoneToChange: user.phoneToChange,
      },
    });

    await sendPhoneConfirmationCode(c, user.phoneToChange, code);
    c.set('result', { ok: true });
    return;
  }

  if (!user.phone) throw new Error('NOTHING_TO_CONFIRM');

  const code = randomCode();
  await setCode(c, user.id, {
    codeField: 'phoneCode',
    attemptsField: 'phoneCodeAttempts',
    expiresField: 'timePhoneCodeExpired',
    code,
    expiresAt: getExpiresAt(CODE_EXPIRES_IN, 30 * 60),
  });

  await sendPhoneConfirmationCode(c, user.phone, code);
  c.set('result', { ok: true });
});

login.get('/login/externals', async (c) => {
  const user = await getCurrentUserRecord(c);
  c.set('result', getOAuthServiceSummaries(user.oauthProviders));
});

login.get('/login/me', async (c) => {
  const user = await getCurrentUserRecord(c);
  const result = { ...toPublicAuthUser(user) };
  for (const field of USER_HIDDEN_FIELDS) delete result[field as keyof typeof result];

  c.set('result', {
    ...result,
    email: user.email || null,
    phone: user.phone || null,
    role: user.role || (isUserIdentityVerified(user) ? VERIFIED_ROLE : UNVERIFIED_ROLE),
    roles: getUserRoles(user),
    permissionsHint: Object.keys(USER_VISIBLE_FOR),
    ownerPermissionsHint: USER_OWNER_PERMISSIONS,
  });
});

for (const service of OAUTH_SERVICES) registerOAuthRoutes(service);

export { login };
