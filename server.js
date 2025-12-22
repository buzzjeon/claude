const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
const REFRESH_TOKEN_EXPIRY_DAYS = 7;

// Middleware
app.use(express.json());

// General rate limiter - 100 requests per 15 minutes
const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: { error: 'Too many requests, please try again later' },
  standardHeaders: true,
  legacyHeaders: false
});

// Strict rate limiter for auth endpoints - 5 requests per 15 minutes
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: { error: 'Too many authentication attempts, please try again later' },
  standardHeaders: true,
  legacyHeaders: false
});

// Apply general rate limiter to all routes
app.use(generalLimiter);

// Initialize SQLite database
const db = new Database('auth.db');

// Create users table if it doesn't exist
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

// Create password reset tokens table
db.exec(`
  CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    expires_at DATETIME NOT NULL,
    used INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);

// Create refresh tokens table
db.exec(`
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    expires_at DATETIME NOT NULL,
    revoked INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);

// Create OAuth clients table
db.exec(`
  CREATE TABLE IF NOT EXISTS oauth_clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id TEXT UNIQUE NOT NULL,
    client_secret TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    redirect_uris TEXT NOT NULL,
    allowed_scopes TEXT DEFAULT '["read"]',
    owner_id INTEGER NOT NULL,
    is_confidential INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_id) REFERENCES users(id)
  )
`);

// Create authorization codes table
db.exec(`
  CREATE TABLE IF NOT EXISTS authorization_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT UNIQUE NOT NULL,
    client_id TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    code_challenge TEXT,
    code_challenge_method TEXT,
    expires_at DATETIME NOT NULL,
    used INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  )
`);

// Prepared statements for better performance
const findUserByUsername = db.prepare('SELECT * FROM users WHERE username = ?');
const findUserById = db.prepare('SELECT * FROM users WHERE id = ?');
const insertUser = db.prepare('INSERT INTO users (username, password) VALUES (?, ?)');
const updateUserPassword = db.prepare('UPDATE users SET password = ? WHERE id = ?');
const getAllUsers = db.prepare('SELECT id, username, created_at FROM users');

// Password reset token statements
const insertResetToken = db.prepare('INSERT INTO password_reset_tokens (user_id, token, expires_at) VALUES (?, ?, ?)');
const findValidResetToken = db.prepare(`
  SELECT * FROM password_reset_tokens
  WHERE token = ? AND used = 0 AND expires_at > datetime('now')
`);
const markTokenUsed = db.prepare('UPDATE password_reset_tokens SET used = 1 WHERE id = ?');

// Refresh token statements
const insertRefreshToken = db.prepare('INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (?, ?, ?)');
const findValidRefreshToken = db.prepare(`
  SELECT * FROM refresh_tokens
  WHERE token = ? AND revoked = 0 AND expires_at > datetime('now')
`);
const revokeRefreshToken = db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE token = ?');
const revokeAllUserRefreshTokens = db.prepare('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?');

// OAuth client statements
const insertClient = db.prepare(`
  INSERT INTO oauth_clients (client_id, client_secret, name, description, redirect_uris, allowed_scopes, owner_id, is_confidential)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?)
`);
const findClientById = db.prepare('SELECT * FROM oauth_clients WHERE client_id = ?');
const findClientsByOwner = db.prepare('SELECT client_id, name, description, redirect_uris, allowed_scopes, is_confidential, created_at FROM oauth_clients WHERE owner_id = ?');
const deleteClient = db.prepare('DELETE FROM oauth_clients WHERE client_id = ? AND owner_id = ?');
const updateClient = db.prepare(`
  UPDATE oauth_clients SET name = ?, description = ?, redirect_uris = ?, allowed_scopes = ?
  WHERE client_id = ? AND owner_id = ?
`);

// Authorization code statements
const insertAuthCode = db.prepare(`
  INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?)
`);
const findValidAuthCode = db.prepare(`
  SELECT * FROM authorization_codes
  WHERE code = ? AND used = 0 AND expires_at > datetime('now')
`);
const markAuthCodeUsed = db.prepare('UPDATE authorization_codes SET used = 1 WHERE id = ?');

// Available scopes
const AVAILABLE_SCOPES = ['read', 'write', 'profile', 'email', 'admin'];

// Helper function to generate tokens
function generateTokens(user) {
  // Access token (short-lived: 15 minutes)
  const accessToken = jwt.sign(
    { id: user.id, username: user.username, type: 'access' },
    JWT_SECRET,
    { expiresIn: '15m' }
  );

  // Refresh token (long-lived: 7 days)
  const refreshToken = crypto.randomBytes(64).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_EXPIRY_DAYS * 24 * 60 * 60 * 1000).toISOString();

  // Store refresh token in database
  insertRefreshToken.run(user.id, refreshToken, expiresAt);

  return {
    accessToken,
    refreshToken,
    expiresIn: 900, // 15 minutes in seconds
    refreshExpiresIn: REFRESH_TOKEN_EXPIRY_DAYS * 24 * 60 * 60 // 7 days in seconds
  };
}

// Authentication middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Routes

// Health check
app.get('/', (req, res) => {
  res.json({ message: 'Express Auth Server is running' });
});

// Register a new user
app.post('/register', authLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    // Check if user already exists
    const existingUser = findUserByUsername.get(username);
    if (existingUser) {
      return res.status(409).json({ error: 'Username already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user in database
    const result = insertUser.run(username, hashedPassword);

    res.status(201).json({
      message: 'User registered successfully',
      user: { id: result.lastInsertRowid, username }
    });
  } catch (error) {
    res.status(500).json({ error: 'Registration failed' });
  }
});

// Login
app.post('/login', authLimiter, async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    // Find user in database
    const user = findUserByUsername.get(username);
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Verify password
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate access and refresh tokens
    const tokens = generateTokens(user);

    res.json({
      message: 'Login successful',
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresIn: tokens.expiresIn,
      tokenType: 'Bearer'
    });
  } catch (error) {
    res.status(500).json({ error: 'Login failed' });
  }
});

// Refresh access token
app.post('/refresh-token', (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token is required' });
    }

    // Find valid refresh token
    const tokenRecord = findValidRefreshToken.get(refreshToken);
    if (!tokenRecord) {
      return res.status(401).json({ error: 'Invalid or expired refresh token' });
    }

    // Get user
    const user = findUserById.get(tokenRecord.user_id);
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    // Revoke old refresh token (rotation)
    revokeRefreshToken.run(refreshToken);

    // Generate new tokens
    const tokens = generateTokens(user);

    res.json({
      message: 'Token refreshed successfully',
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresIn: tokens.expiresIn,
      tokenType: 'Bearer'
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to refresh token' });
  }
});

// Logout (revoke refresh token)
app.post('/logout', (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token is required' });
    }

    // Revoke the refresh token
    const result = revokeRefreshToken.run(refreshToken);

    if (result.changes === 0) {
      return res.status(400).json({ error: 'Invalid refresh token' });
    }

    res.json({ message: 'Logged out successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Logout failed' });
  }
});

// Logout from all devices (revoke all refresh tokens)
app.post('/logout-all', authenticateToken, (req, res) => {
  try {
    revokeAllUserRefreshTokens.run(req.user.id);
    res.json({ message: 'Logged out from all devices successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Logout failed' });
  }
});

// ==================== OAuth Client Management ====================

// Register a new OAuth client
app.post('/clients', authenticateToken, (req, res) => {
  try {
    const { name, description, redirectUris, scopes, isConfidential } = req.body;

    // Validate required fields
    if (!name || !redirectUris) {
      return res.status(400).json({ error: 'Name and redirectUris are required' });
    }

    // Validate redirectUris is an array
    if (!Array.isArray(redirectUris) || redirectUris.length === 0) {
      return res.status(400).json({ error: 'redirectUris must be a non-empty array' });
    }

    // Validate redirect URIs format
    for (const uri of redirectUris) {
      try {
        new URL(uri);
      } catch {
        return res.status(400).json({ error: `Invalid redirect URI: ${uri}` });
      }
    }

    // Validate scopes
    const requestedScopes = scopes || ['read'];
    if (!Array.isArray(requestedScopes)) {
      return res.status(400).json({ error: 'scopes must be an array' });
    }
    for (const scope of requestedScopes) {
      if (!AVAILABLE_SCOPES.includes(scope)) {
        return res.status(400).json({ error: `Invalid scope: ${scope}. Available: ${AVAILABLE_SCOPES.join(', ')}` });
      }
    }

    // Generate client credentials
    const clientId = crypto.randomBytes(16).toString('hex');
    const clientSecret = crypto.randomBytes(32).toString('hex');

    // Store client
    insertClient.run(
      clientId,
      clientSecret,
      name,
      description || null,
      JSON.stringify(redirectUris),
      JSON.stringify(requestedScopes),
      req.user.id,
      isConfidential !== false ? 1 : 0
    );

    res.status(201).json({
      message: 'Client registered successfully',
      client: {
        clientId,
        clientSecret,
        name,
        description: description || null,
        redirectUris,
        scopes: requestedScopes,
        isConfidential: isConfidential !== false
      },
      warning: 'Store the client_secret securely. It cannot be retrieved again.'
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to register client' });
  }
});

// List user's OAuth clients
app.get('/clients', authenticateToken, (req, res) => {
  try {
    const clients = findClientsByOwner.all(req.user.id);

    // Parse JSON fields
    const parsedClients = clients.map(client => ({
      clientId: client.client_id,
      name: client.name,
      description: client.description,
      redirectUris: JSON.parse(client.redirect_uris),
      scopes: JSON.parse(client.allowed_scopes),
      isConfidential: client.is_confidential === 1,
      createdAt: client.created_at
    }));

    res.json({ clients: parsedClients });
  } catch (error) {
    res.status(500).json({ error: 'Failed to retrieve clients' });
  }
});

// Get a specific client
app.get('/clients/:clientId', authenticateToken, (req, res) => {
  try {
    const client = findClientById.get(req.params.clientId);

    if (!client) {
      return res.status(404).json({ error: 'Client not found' });
    }

    // Check ownership
    if (client.owner_id !== req.user.id) {
      return res.status(403).json({ error: 'Access denied' });
    }

    res.json({
      client: {
        clientId: client.client_id,
        name: client.name,
        description: client.description,
        redirectUris: JSON.parse(client.redirect_uris),
        scopes: JSON.parse(client.allowed_scopes),
        isConfidential: client.is_confidential === 1,
        createdAt: client.created_at
      }
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to retrieve client' });
  }
});

// Update a client
app.put('/clients/:clientId', authenticateToken, (req, res) => {
  try {
    const { name, description, redirectUris, scopes } = req.body;

    // Check client exists
    const client = findClientById.get(req.params.clientId);
    if (!client) {
      return res.status(404).json({ error: 'Client not found' });
    }

    // Check ownership
    if (client.owner_id !== req.user.id) {
      return res.status(403).json({ error: 'Access denied' });
    }

    // Validate redirectUris if provided
    if (redirectUris) {
      if (!Array.isArray(redirectUris) || redirectUris.length === 0) {
        return res.status(400).json({ error: 'redirectUris must be a non-empty array' });
      }
      for (const uri of redirectUris) {
        try {
          new URL(uri);
        } catch {
          return res.status(400).json({ error: `Invalid redirect URI: ${uri}` });
        }
      }
    }

    // Validate scopes if provided
    if (scopes) {
      if (!Array.isArray(scopes)) {
        return res.status(400).json({ error: 'scopes must be an array' });
      }
      for (const scope of scopes) {
        if (!AVAILABLE_SCOPES.includes(scope)) {
          return res.status(400).json({ error: `Invalid scope: ${scope}` });
        }
      }
    }

    // Update client
    const result = updateClient.run(
      name || client.name,
      description !== undefined ? description : client.description,
      redirectUris ? JSON.stringify(redirectUris) : client.redirect_uris,
      scopes ? JSON.stringify(scopes) : client.allowed_scopes,
      req.params.clientId,
      req.user.id
    );

    if (result.changes === 0) {
      return res.status(404).json({ error: 'Client not found or access denied' });
    }

    res.json({ message: 'Client updated successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to update client' });
  }
});

// Delete a client
app.delete('/clients/:clientId', authenticateToken, (req, res) => {
  try {
    const result = deleteClient.run(req.params.clientId, req.user.id);

    if (result.changes === 0) {
      return res.status(404).json({ error: 'Client not found or access denied' });
    }

    res.json({ message: 'Client deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to delete client' });
  }
});

// Regenerate client secret
app.post('/clients/:clientId/secret', authenticateToken, (req, res) => {
  try {
    const client = findClientById.get(req.params.clientId);

    if (!client) {
      return res.status(404).json({ error: 'Client not found' });
    }

    if (client.owner_id !== req.user.id) {
      return res.status(403).json({ error: 'Access denied' });
    }

    // Generate new secret
    const newSecret = crypto.randomBytes(32).toString('hex');

    // Update in database
    db.prepare('UPDATE oauth_clients SET client_secret = ? WHERE client_id = ?').run(newSecret, req.params.clientId);

    res.json({
      message: 'Client secret regenerated successfully',
      clientSecret: newSecret,
      warning: 'Store the new client_secret securely. It cannot be retrieved again.'
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to regenerate client secret' });
  }
});

// Get available scopes
app.get('/scopes', (req, res) => {
  res.json({
    scopes: AVAILABLE_SCOPES.map(scope => ({
      name: scope,
      description: getScopeDescription(scope)
    }))
  });
});

// Helper function for scope descriptions
function getScopeDescription(scope) {
  const descriptions = {
    read: 'Read access to user resources',
    write: 'Write access to user resources',
    profile: 'Access to user profile information',
    email: 'Access to user email address',
    admin: 'Administrative access'
  };
  return descriptions[scope] || scope;
}

// ==================== OAuth 2.0 Authorization Code Flow ====================

// Authorization endpoint - GET /oauth/authorize
// User must be authenticated to authorize a client
app.get('/oauth/authorize', authenticateToken, (req, res) => {
  try {
    const { response_type, client_id, redirect_uri, scope, state, code_challenge, code_challenge_method } = req.query;

    // Validate response_type
    if (response_type !== 'code') {
      return res.status(400).json({ error: 'invalid_request', error_description: 'response_type must be "code"' });
    }

    // Validate client_id
    if (!client_id) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'client_id is required' });
    }

    // Find client
    const client = findClientById.get(client_id);
    if (!client) {
      return res.status(400).json({ error: 'invalid_client', error_description: 'Client not found' });
    }

    // Validate redirect_uri
    if (!redirect_uri) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri is required' });
    }

    const allowedUris = JSON.parse(client.redirect_uris);
    if (!allowedUris.includes(redirect_uri)) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri not registered for this client' });
    }

    // Validate and parse scope
    const requestedScopes = scope ? scope.split(' ') : ['read'];
    const clientScopes = JSON.parse(client.allowed_scopes);
    for (const s of requestedScopes) {
      if (!clientScopes.includes(s)) {
        const redirectUrl = new URL(redirect_uri);
        redirectUrl.searchParams.set('error', 'invalid_scope');
        redirectUrl.searchParams.set('error_description', `Scope "${s}" not allowed for this client`);
        if (state) redirectUrl.searchParams.set('state', state);
        return res.redirect(redirectUrl.toString());
      }
    }

    // Validate PKCE if provided (required for public clients)
    if (client.is_confidential === 0 && !code_challenge) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'code_challenge is required for public clients' });
    }

    if (code_challenge && code_challenge_method && code_challenge_method !== 'S256' && code_challenge_method !== 'plain') {
      return res.status(400).json({ error: 'invalid_request', error_description: 'code_challenge_method must be "S256" or "plain"' });
    }

    // Generate authorization code
    const code = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString(); // 10 minutes

    // Store authorization code
    insertAuthCode.run(
      code,
      client_id,
      req.user.id,
      redirect_uri,
      requestedScopes.join(' '),
      code_challenge || null,
      code_challenge_method || null,
      expiresAt
    );

    // Redirect back to client with authorization code
    const redirectUrl = new URL(redirect_uri);
    redirectUrl.searchParams.set('code', code);
    if (state) redirectUrl.searchParams.set('state', state);

    res.redirect(redirectUrl.toString());
  } catch (error) {
    res.status(500).json({ error: 'server_error', error_description: 'Authorization failed' });
  }
});

// Token endpoint - POST /oauth/token
// Exchange authorization code for tokens
app.post('/oauth/token', (req, res) => {
  try {
    const { grant_type, code, redirect_uri, client_id, client_secret, code_verifier } = req.body;

    // Validate grant_type
    if (grant_type !== 'authorization_code') {
      return res.status(400).json({ error: 'unsupported_grant_type', error_description: 'Only authorization_code grant type is supported' });
    }

    // Validate required parameters
    if (!code) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'code is required' });
    }

    if (!redirect_uri) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri is required' });
    }

    if (!client_id) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'client_id is required' });
    }

    // Find the authorization code
    const authCode = findValidAuthCode.get(code);
    if (!authCode) {
      return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid or expired authorization code' });
    }

    // Verify client_id matches
    if (authCode.client_id !== client_id) {
      return res.status(400).json({ error: 'invalid_grant', error_description: 'client_id mismatch' });
    }

    // Verify redirect_uri matches
    if (authCode.redirect_uri !== redirect_uri) {
      return res.status(400).json({ error: 'invalid_grant', error_description: 'redirect_uri mismatch' });
    }

    // Find and validate client
    const client = findClientById.get(client_id);
    if (!client) {
      return res.status(400).json({ error: 'invalid_client', error_description: 'Client not found' });
    }

    // Verify client credentials for confidential clients
    if (client.is_confidential === 1) {
      if (!client_secret) {
        return res.status(401).json({ error: 'invalid_client', error_description: 'client_secret is required for confidential clients' });
      }
      if (client.client_secret !== client_secret) {
        return res.status(401).json({ error: 'invalid_client', error_description: 'Invalid client credentials' });
      }
    }

    // Verify PKCE code_verifier if code_challenge was provided
    if (authCode.code_challenge) {
      if (!code_verifier) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'code_verifier is required' });
      }

      let expectedChallenge;
      if (authCode.code_challenge_method === 'S256') {
        expectedChallenge = crypto
          .createHash('sha256')
          .update(code_verifier)
          .digest('base64url');
      } else {
        // plain method
        expectedChallenge = code_verifier;
      }

      if (expectedChallenge !== authCode.code_challenge) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'code_verifier validation failed' });
      }
    }

    // Mark authorization code as used
    markAuthCodeUsed.run(authCode.id);

    // Get user
    const user = findUserById.get(authCode.user_id);
    if (!user) {
      return res.status(400).json({ error: 'invalid_grant', error_description: 'User not found' });
    }

    // Generate tokens with scope information
    const accessToken = jwt.sign(
      {
        id: user.id,
        username: user.username,
        type: 'access',
        client_id: client_id,
        scope: authCode.scope
      },
      JWT_SECRET,
      { expiresIn: '15m' }
    );

    // Generate refresh token
    const refreshToken = crypto.randomBytes(64).toString('hex');
    const refreshExpiresAt = new Date(Date.now() + REFRESH_TOKEN_EXPIRY_DAYS * 24 * 60 * 60 * 1000).toISOString();
    insertRefreshToken.run(user.id, refreshToken, refreshExpiresAt);

    res.json({
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 900, // 15 minutes
      refresh_token: refreshToken,
      scope: authCode.scope
    });
  } catch (error) {
    res.status(500).json({ error: 'server_error', error_description: 'Token generation failed' });
  }
});

// Request password reset
app.post('/forgot-password', authLimiter, (req, res) => {
  try {
    const { username } = req.body;

    if (!username) {
      return res.status(400).json({ error: 'Username is required' });
    }

    // Find user
    const user = findUserByUsername.get(username);
    if (!user) {
      // Return success even if user doesn't exist (security best practice)
      return res.json({ message: 'If the username exists, a reset token has been generated' });
    }

    // Generate secure reset token
    const resetToken = crypto.randomBytes(32).toString('hex');

    // Token expires in 1 hour
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();

    // Store token in database
    insertResetToken.run(user.id, resetToken, expiresAt);

    // In production, send this token via email instead of returning it
    res.json({
      message: 'Password reset token generated',
      resetToken,
      expiresIn: '1 hour',
      note: 'In production, this token would be sent via email'
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to generate reset token' });
  }
});

// Reset password with token
app.post('/reset-password', authLimiter, async (req, res) => {
  try {
    const { token, newPassword } = req.body;

    if (!token || !newPassword) {
      return res.status(400).json({ error: 'Token and new password are required' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters' });
    }

    // Find valid token
    const resetToken = findValidResetToken.get(token);
    if (!resetToken) {
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }

    // Hash new password
    const hashedPassword = await bcrypt.hash(newPassword, 10);

    // Update user password
    updateUserPassword.run(hashedPassword, resetToken.user_id);

    // Mark token as used
    markTokenUsed.run(resetToken.id);

    res.json({ message: 'Password reset successful' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to reset password' });
  }
});

// Change password (authenticated users)
app.post('/change-password', authenticateToken, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required' });
    }

    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }

    // Get user from database
    const user = findUserById.get(req.user.id);
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Verify current password
    const validPassword = await bcrypt.compare(currentPassword, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    // Hash and update new password
    const hashedPassword = await bcrypt.hash(newPassword, 10);
    updateUserPassword.run(hashedPassword, user.id);

    res.json({ message: 'Password changed successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to change password' });
  }
});

// Protected route - Get current user profile
app.get('/profile', authenticateToken, (req, res) => {
  res.json({
    message: 'Profile accessed successfully',
    user: req.user
  });
});

// Protected route - Get all users (admin example)
app.get('/users', authenticateToken, (req, res) => {
  const users = getAllUsers.all();
  res.json({ users });
});

// Start server
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log('\nAvailable endpoints:');
  console.log('  GET  /                      - Health check');
  console.log('  POST /register              - Register new user');
  console.log('  POST /login                 - Login and get tokens');
  console.log('  POST /refresh-token         - Refresh access token');
  console.log('  POST /logout                - Logout (revoke refresh token)');
  console.log('  POST /logout-all            - Logout from all devices (protected)');
  console.log('  POST /forgot-password       - Request password reset token');
  console.log('  POST /reset-password        - Reset password with token');
  console.log('  POST /change-password       - Change password (protected)');
  console.log('  GET  /profile               - Get user profile (protected)');
  console.log('  GET  /users                 - List all users (protected)');
  console.log('\n  OAuth Client Management (protected):');
  console.log('  POST   /clients             - Register new client');
  console.log('  GET    /clients             - List your clients');
  console.log('  GET    /clients/:id         - Get client details');
  console.log('  PUT    /clients/:id         - Update client');
  console.log('  DELETE /clients/:id         - Delete client');
  console.log('  POST   /clients/:id/secret  - Regenerate client secret');
  console.log('  GET    /scopes              - List available scopes');
  console.log('\n  OAuth 2.0 Authorization Code Flow:');
  console.log('  GET    /oauth/authorize     - Authorization endpoint (protected)');
  console.log('  POST   /oauth/token         - Token endpoint');
});

module.exports = app;
