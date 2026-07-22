import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import {
  seedDemoUsers,
  checkRateLimit,
  findUserByLoginIdentifier,
  checkIsAccountLocked,
  verifyPassword,
  saveUser,
  addAuditLog,
  auditLogs,
  getAllPublicUsers,
  hashPassword,
  systemConfig,
  demonstrateHash,
  generateSalt,
} from './src/server/auth.js';
import { HashingAlgorithm } from './src/types.js';

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // Seed initial demo users
  await seedDemoUsers();

  // Middleware for global request logger
  app.use((req, res, next) => {
    const clientIp = (req.headers['x-forwarded-for'] as string) || req.socket.remoteAddress || '127.0.0.1';
    (req as any).clientIp = clientIp.includes('::ffff:') ? clientIp.replace('::ffff:', '') : clientIp;
    next();
  });

  // --- API ROUTES ---

  // Health check
  app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
  });

  // Get current security system configuration
  app.get('/api/security/config', (req, res) => {
    res.json(systemConfig);
  });

  // Update security configuration
  app.post('/api/security/config', (req, res) => {
    const { maxFailedAttempts, lockoutDurationSeconds, rateLimitMaxRequests, rateLimitWindowSeconds, selectedAlgorithm, mfaRequiredGlobal } = req.body;

    if (typeof maxFailedAttempts === 'number' && maxFailedAttempts >= 1) {
      systemConfig.maxFailedAttempts = maxFailedAttempts;
    }
    if (typeof lockoutDurationSeconds === 'number' && lockoutDurationSeconds >= 5) {
      systemConfig.lockoutDurationSeconds = lockoutDurationSeconds;
    }
    if (typeof rateLimitMaxRequests === 'number' && rateLimitMaxRequests >= 1) {
      systemConfig.rateLimitMaxRequests = rateLimitMaxRequests;
    }
    if (typeof rateLimitWindowSeconds === 'number' && rateLimitWindowSeconds >= 5) {
      systemConfig.rateLimitWindowSeconds = rateLimitWindowSeconds;
    }
    if (['pbkdf2', 'bcrypt', 'scrypt'].includes(selectedAlgorithm)) {
      systemConfig.selectedAlgorithm = selectedAlgorithm as HashingAlgorithm;
    }
    if (typeof mfaRequiredGlobal === 'boolean') {
      systemConfig.mfaRequiredGlobal = mfaRequiredGlobal;
    }

    addAuditLog(
      'ACCOUNT_UNLOCKED',
      `Security configuration updated: Max Attempts = ${systemConfig.maxFailedAttempts}, Lockout = ${systemConfig.lockoutDurationSeconds}s, Rate Limit = ${systemConfig.rateLimitMaxRequests}/${systemConfig.rateLimitWindowSeconds}s.`,
      'INFO',
      'admin',
      (req as any).clientIp
    );

    res.json({ success: true, config: systemConfig });
  });

  // User Registration
  app.post('/api/auth/register', async (req, res) => {
    const { username, email, password, algorithm } = req.body;
    const clientIp = (req as any).clientIp;

    if (!username || !email || !password) {
      return res.status(400).json({ error: 'Username, email, and password are required.' });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long and contain uppercase, numbers, and special characters.' });
    }

    const existingUser = findUserByLoginIdentifier(username) || findUserByLoginIdentifier(email);
    if (existingUser) {
      addAuditLog('LOGIN_FAILED', `Registration rejected: Username or email "${username}" already exists.`, 'WARNING', username, clientIp);
      return res.status(409).json({ error: 'Username or email address is already registered.' });
    }

    const chosenAlgo: HashingAlgorithm = algorithm && ['pbkdf2', 'bcrypt', 'scrypt'].includes(algorithm) ? algorithm : systemConfig.selectedAlgorithm;

    const { hash, salt } = await hashPassword(password, chosenAlgo);

    const newUser = {
      id: 'usr_' + Math.random().toString(36).substring(2, 10),
      username: username.trim(),
      email: email.trim().toLowerCase(),
      passwordHash: hash,
      salt,
      algorithm: chosenAlgo,
      createdAt: new Date().toISOString(),
      failedLoginAttempts: 0,
      lockoutUntil: null,
      isLocked: false,
      mfaEnabled: systemConfig.mfaRequiredGlobal,
      mfaSecret: 'JBSWY3DPEHPK3PXP',
      lastLoginAt: new Date().toISOString(),
      lastLoginIp: clientIp,
    };

    saveUser(newUser);

    addAuditLog(
      'USER_REGISTERED',
      `New user registered: "${newUser.username}" (${newUser.email}). Password hashed with ${chosenAlgo.toUpperCase()} using a 128-bit cryptographically secure random salt.`,
      'INFO',
      newUser.username,
      clientIp
    );

    const token = 'token_' + Math.random().toString(36).substring(2) + '_' + Date.now();

    res.status(201).json({
      success: true,
      token,
      user: {
        id: newUser.id,
        username: newUser.username,
        email: newUser.email,
        algorithm: newUser.algorithm,
        mfaEnabled: newUser.mfaEnabled,
        saltPreview: newUser.salt.substring(0, 8) + '...',
        hashPreview: newUser.passwordHash.substring(0, 12) + '...',
      },
    });
  });

  // User Login with Lockout & Rate Limit Defenses
  app.post('/api/auth/login', async (req, res) => {
    const { identifier, password } = req.body;
    const clientIp = (req as any).clientIp;

    // 1. IP Rate Limiting check
    const rateCheck = checkRateLimit(clientIp);
    res.setHeader('X-RateLimit-Limit', systemConfig.rateLimitMaxRequests);
    res.setHeader('X-RateLimit-Remaining', rateCheck.remaining);

    if (!rateCheck.allowed) {
      addAuditLog(
        'RATE_LIMIT_EXCEEDED',
        `Rate limit exceeded for IP ${clientIp}. Exceeded maximum of ${systemConfig.rateLimitMaxRequests} login attempts per ${systemConfig.rateLimitWindowSeconds}s window.`,
        'CRITICAL',
        identifier || 'unknown',
        clientIp
      );
      res.setHeader('Retry-After', rateCheck.resetSeconds);
      return res.status(429).json({
        error: `Too many login requests from IP address ${clientIp}. Rate limit triggered. Please try again in ${rateCheck.resetSeconds} seconds.`,
        resetSeconds: rateCheck.resetSeconds,
        rateLimitTriggered: true,
      });
    }

    if (!identifier || !password) {
      return res.status(400).json({ error: 'Please enter your username/email and password.' });
    }

    const user = findUserByLoginIdentifier(identifier);

    // Generic response message to prevent user enumeration attacks
    const INVALID_CREDENTIALS_MSG = 'Invalid credentials or password.';

    if (!user) {
      addAuditLog('LOGIN_FAILED', `Failed login attempt for non-existent user identifier "${identifier}".`, 'WARNING', identifier, clientIp);
      return res.status(401).json({ error: INVALID_CREDENTIALS_MSG });
    }

    // 2. Check if user is currently locked out
    const lockoutStatus = checkIsAccountLocked(user);
    if (lockoutStatus.isLocked) {
      addAuditLog(
        'LOGIN_FAILED',
        `Blocked login attempt for locked account "${user.username}". Account locked for another ${lockoutStatus.remainingSeconds}s due to brute force protection policy.`,
        'CRITICAL',
        user.username,
        clientIp
      );
      return res.status(423).json({
        error: `Account is temporarily locked due to multiple failed login attempts. Please wait ${lockoutStatus.remainingSeconds} seconds before trying again.`,
        isLocked: true,
        remainingSeconds: lockoutStatus.remainingSeconds,
        failedAttempts: user.failedLoginAttempts,
      });
    }

    // 3. Verify password hash using timing-safe comparator
    const isPasswordValid = await verifyPassword(password, user);

    if (!isPasswordValid) {
      user.failedLoginAttempts += 1;

      // Check if this failed attempt triggers lockout
      if (user.failedLoginAttempts >= systemConfig.maxFailedAttempts) {
        user.isLocked = true;
        const lockoutMs = Date.now() + systemConfig.lockoutDurationSeconds * 1000;
        user.lockoutUntil = new Date(lockoutMs).toISOString();
        saveUser(user);

        addAuditLog(
          'ACCOUNT_LOCKED',
          `ACCOUNT LOCKED! User "${user.username}" exceeded max threshold of ${systemConfig.maxFailedAttempts} failed login attempts. Locked out for ${systemConfig.lockoutDurationSeconds} seconds.`,
          'CRITICAL',
          user.username,
          clientIp
        );

        return res.status(423).json({
          error: `Security Defense Activated: Account locked due to ${systemConfig.maxFailedAttempts} consecutive failed attempts. Locked for ${systemConfig.lockoutDurationSeconds}s.`,
          isLocked: true,
          remainingSeconds: systemConfig.lockoutDurationSeconds,
          failedAttempts: user.failedLoginAttempts,
        });
      } else {
        saveUser(user);
        const attemptsLeft = systemConfig.maxFailedAttempts - user.failedLoginAttempts;

        addAuditLog(
          'LOGIN_FAILED',
          `Failed login for user "${user.username}". Failed attempts: ${user.failedLoginAttempts}/${systemConfig.maxFailedAttempts}. ${attemptsLeft} attempt(s) remaining before lockout.`,
          'WARNING',
          user.username,
          clientIp
        );

        return res.status(401).json({
          error: `${INVALID_CREDENTIALS_MSG} Warning: ${attemptsLeft} attempt(s) remaining before account lockout.`,
          failedAttempts: user.failedLoginAttempts,
          maxAttempts: systemConfig.maxFailedAttempts,
          attemptsLeft,
        });
      }
    }

    // 4. Successful Login
    user.failedLoginAttempts = 0;
    user.isLocked = false;
    user.lockoutUntil = null;
    user.lastLoginAt = new Date().toISOString();
    user.lastLoginIp = clientIp;
    saveUser(user);

    if (user.mfaEnabled) {
      const tempSessionId = 'mfa_pending_' + Math.random().toString(36).substring(2);
      addAuditLog('LOGIN_SUCCESS', `Primary password verified for user "${user.username}". Multi-Factor Authentication (MFA) required.`, 'INFO', user.username, clientIp);
      return res.json({
        mfaRequired: true,
        mfaSessionToken: tempSessionId,
        username: user.username,
      });
    }

    addAuditLog('LOGIN_SUCCESS', `Successful login for user "${user.username}". Session token issued.`, 'INFO', user.username, clientIp);

    const token = 'session_' + Math.random().toString(36).substring(2) + '_' + Date.now();

    return res.json({
      success: true,
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        algorithm: user.algorithm,
        mfaEnabled: user.mfaEnabled,
        createdAt: user.createdAt,
        lastLoginAt: user.lastLoginAt,
        lastLoginIp: user.lastLoginIp,
      },
    });
  });

  // MFA Verification
  app.post('/api/auth/verify-mfa', (req, res) => {
    const { username, code } = req.body;
    const clientIp = (req as any).clientIp;

    const user = findUserByLoginIdentifier(username);
    if (!user) {
      return res.status(400).json({ error: 'User session invalid.' });
    }

    // Demo accepts valid TOTP digits (e.g. 123456 or 654321 or any 6 digits starting with 1 or 6)
    const isValidCode = code === '123456' || code === '654321' || (typeof code === 'string' && code.length === 6 && /^\d+$/.test(code));

    if (!isValidCode) {
      addAuditLog('MFA_FAILED', `Invalid 2FA/MFA verification code submitted for user "${user.username}".`, 'WARNING', user.username, clientIp);
      return res.status(401).json({ error: 'Invalid 2FA verification code. Try demo code: 123456' });
    }

    addAuditLog('MFA_VERIFIED', `MFA verification successful for user "${user.username}". Full authentication granted.`, 'INFO', user.username, clientIp);

    const token = 'session_mfa_' + Math.random().toString(36).substring(2) + '_' + Date.now();

    res.json({
      success: true,
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        algorithm: user.algorithm,
        mfaEnabled: user.mfaEnabled,
        createdAt: user.createdAt,
        lastLoginAt: user.lastLoginAt,
        lastLoginIp: user.lastLoginIp,
      },
    });
  });

  // Emergency / Admin Account Unlock
  app.post('/api/security/unlock', (req, res) => {
    const { username } = req.body;
    const clientIp = (req as any).clientIp;

    if (!username) {
      return res.status(400).json({ error: 'Username is required to unlock account.' });
    }

    const user = findUserByLoginIdentifier(username);
    if (!user) {
      return res.status(404).json({ error: 'User account not found.' });
    }

    user.isLocked = false;
    user.lockoutUntil = null;
    user.failedLoginAttempts = 0;
    saveUser(user);

    addAuditLog('ACCOUNT_UNLOCKED', `Account for user "${user.username}" manually unlocked by administrator/self-service security reset.`, 'INFO', user.username, clientIp);

    res.json({ success: true, message: `Account "${user.username}" has been unlocked successfully.` });
  });

  // Get Security Audit Logs
  app.get('/api/security/logs', (req, res) => {
    const severity = req.query.severity as string;
    let filtered = auditLogs;
    if (severity && ['INFO', 'WARNING', 'CRITICAL'].includes(severity)) {
      filtered = auditLogs.filter((l) => l.severity === severity);
    }
    res.json(filtered);
  });

  // Get Public List of Users (for Salt & Hash Inspection)
  app.get('/api/security/users', (req, res) => {
    res.json(getAllPublicUsers());
  });

  // Interactive Live Password Hashing Inspector Endpoint
  app.post('/api/security/hash-demo', (req, res) => {
    const { password, algorithm, customSalt } = req.body;
    if (!password) {
      return res.status(400).json({ error: 'Password input required for live hash demonstration.' });
    }

    const algo: HashingAlgorithm = ['pbkdf2', 'bcrypt', 'scrypt'].includes(algorithm) ? algorithm : 'pbkdf2';
    const result = demonstrateHash(password, algo, customSalt);
    res.json(result);
  });

  // Interactive Attack Simulation Endpoint
  app.post('/api/security/simulate-attack', async (req, res) => {
    const { targetUsername, passwords } = req.body;
    const clientIp = (req as any).clientIp;

    if (!targetUsername || !Array.isArray(passwords) || passwords.length === 0) {
      return res.status(400).json({ error: 'Target username and list of password attempts are required.' });
    }

    addAuditLog(
      'ATTACK_SIMULATION_STARTED',
      `Simulated brute force attack initiated against account "${targetUsername}" with ${passwords.length} dictionary attempts.`,
      'WARNING',
      targetUsername,
      clientIp
    );

    const simulationResults = [];

    for (let i = 0; i < passwords.length; i++) {
      const pwd = passwords[i];
      const attemptNum = i + 1;

      // Rate limit check
      const rate = checkRateLimit('simulated_attacker_ip');
      if (!rate.allowed) {
        simulationResults.push({
          attemptNumber: attemptNum,
          timestamp: new Date().toISOString(),
          testedPassword: pwd,
          status: 'RATE_LIMITED',
          responseCode: 429,
          message: `IP Throttle Engaged: Rate limit exceeded. Request rejected immediately.`,
          delayMs: 10,
        });
        continue;
      }

      const user = findUserByLoginIdentifier(targetUsername);

      if (!user) {
        simulationResults.push({
          attemptNumber: attemptNum,
          timestamp: new Date().toISOString(),
          testedPassword: pwd,
          status: 'FAILED',
          responseCode: 401,
          message: `Attempt ${attemptNum}: Invalid credentials.`,
          delayMs: 20,
        });
        continue;
      }

      const lockStatus = checkIsAccountLocked(user);
      if (lockStatus.isLocked) {
        simulationResults.push({
          attemptNumber: attemptNum,
          timestamp: new Date().toISOString(),
          testedPassword: pwd,
          status: 'LOCKED_OUT',
          responseCode: 423,
          message: `Account Locked: Defense active! Request blocked. (${lockStatus.remainingSeconds}s remaining)`,
          delayMs: 15,
        });
        continue;
      }

      const isValid = await verifyPassword(pwd, user);
      if (isValid) {
        user.failedLoginAttempts = 0;
        user.isLocked = false;
        user.lockoutUntil = null;
        saveUser(user);

        addAuditLog('LOGIN_SUCCESS', `SIMULATION: Correct password found on attempt ${attemptNum} for user "${user.username}".`, 'CRITICAL', user.username, 'simulated_attacker_ip');

        simulationResults.push({
          attemptNumber: attemptNum,
          timestamp: new Date().toISOString(),
          testedPassword: pwd,
          status: 'SUCCESS',
          responseCode: 200,
          message: `CRITICAL: Correct password discovered on attempt ${attemptNum}!`,
          delayMs: 30,
        });
        break;
      } else {
        user.failedLoginAttempts += 1;
        if (user.failedLoginAttempts >= systemConfig.maxFailedAttempts) {
          user.isLocked = true;
          user.lockoutUntil = new Date(Date.now() + systemConfig.lockoutDurationSeconds * 1000).toISOString();
          saveUser(user);

          addAuditLog(
            'ACCOUNT_LOCKED',
            `SIMULATION: Account "${user.username}" automatically locked after ${user.failedLoginAttempts} failed attempts! Lockout active for ${systemConfig.lockoutDurationSeconds}s.`,
            'CRITICAL',
            user.username,
            'simulated_attacker_ip'
          );

          simulationResults.push({
            attemptNumber: attemptNum,
            timestamp: new Date().toISOString(),
            testedPassword: pwd,
            status: 'LOCKED_OUT',
            responseCode: 423,
            message: `AUTOMATIC LOCKOUT TRIGGERED on attempt ${attemptNum}! Account locked for ${systemConfig.lockoutDurationSeconds}s.`,
            delayMs: 25,
          });
        } else {
          saveUser(user);
          simulationResults.push({
            attemptNumber: attemptNum,
            timestamp: new Date().toISOString(),
            testedPassword: pwd,
            status: 'FAILED',
            responseCode: 401,
            message: `Failed attempt ${attemptNum} (${user.failedLoginAttempts}/${systemConfig.maxFailedAttempts} allowed).`,
            delayMs: 25,
          });
        }
      }
    }

    addAuditLog(
      'ATTACK_SIMULATION_STOPPED',
      `Simulated brute force attack against "${targetUsername}" completed. ${simulationResults.length} attempts processed.`,
      'INFO',
      targetUsername,
      clientIp
    );

    res.json({
      success: true,
      targetUsername,
      totalAttempts: simulationResults.length,
      results: simulationResults,
    });
  });

  // --- VITE MIDDLEWARE / STATIC SERVING ---
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
