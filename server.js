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
  console.log('  GET  /                - Health check');
  console.log('  POST /register        - Register new user');
  console.log('  POST /login           - Login and get tokens');
  console.log('  POST /refresh-token   - Refresh access token');
  console.log('  POST /logout          - Logout (revoke refresh token)');
  console.log('  POST /logout-all      - Logout from all devices (protected)');
  console.log('  POST /forgot-password - Request password reset token');
  console.log('  POST /reset-password  - Reset password with token');
  console.log('  POST /change-password - Change password (protected)');
  console.log('  GET  /profile         - Get user profile (protected)');
  console.log('  GET  /users           - List all users (protected)');
});

module.exports = app;
