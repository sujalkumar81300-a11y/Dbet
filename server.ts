import express from 'express';
import path from 'path';
import crypto from 'crypto';
import { createServer as createViteServer } from 'vite';
import { db } from './database';

// Helper function to generate Limbo result multiplier using Provably Fair logic
// It hashes serverSeed + clientSeed + nonce using SHA-512, takes 13 hex chars (52 bits),
// and converts it to a winning multiplier value.
function generateLimboResult(serverSeed: string, clientSeed: string, nonce: number): number {
  const combinedStr = `${serverSeed}-${clientSeed}-${nonce}`;
  const hash = crypto.createHash('sha512').update(combinedStr).digest('hex');
  
  // Take 13 characters (52 bits) of the hash
  const subHash = hash.substring(0, 13);
  const value = parseInt(subHash, 16);
  
  // Total combinations = 2^52
  const maxCombination = Math.pow(2, 52);
  
  // House Edge = 1% (99% RTP)
  // Check if it's an instant crash (99 / X formula)
  if (value % 100 === 0) {
    return 1.00;
  }
  
  // Math: 99 / (1 - (value / maxCombination))
  const multiplier = 99 / (1 - (value / maxCombination)) / 100;
  
  // Floor to 2 decimal places, minimum is 1.00, maximum we can cap at 1000000x
  const roundedMultiplier = Math.max(1.00, Math.floor(multiplier * 100) / 100);
  return Math.min(1000000, roundedMultiplier);
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // --- API Authentication Middleware ---
  const authenticateToken = (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const userId = db.getUserIdBySession(token);
    if (!userId) {
      res.status(403).json({ error: 'Session expired or invalid' });
      return;
    }

    req.body.userId = userId;
    next();
  };

  // --- Authentication Routes ---

  app.post('/api/auth/signup', (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
      res.status(400).json({ error: 'Username and password are required' });
      return;
    }

    if (username.length < 3 || username.length > 20) {
      res.status(400).json({ error: 'Username must be between 3 and 20 characters' });
      return;
    }

    const existingUser = db.getUserByUsername(username);
    if (existingUser) {
      res.status(400).json({ error: 'Username already exists' });
      return;
    }

    // A fast, secure sha256 hash for our mock/embedded system password storage
    const passwordHash = crypto.createHash('sha256').update(password).digest('hex');
    const { user, token } = db.createUser(username, passwordHash);

    res.json({ user, token });
  });

  app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
      res.status(400).json({ error: 'Username and password are required' });
      return;
    }

    const existingUser = db.getUserByUsername(username);
    if (!existingUser) {
      res.status(400).json({ error: 'Invalid username or password' });
      return;
    }

    const passwordHash = crypto.createHash('sha256').update(password).digest('hex');
    if (existingUser.passwordHash !== passwordHash) {
      res.status(400).json({ error: 'Invalid username or password' });
      return;
    }

    const token = db.createSession(existingUser.id);
    const { passwordHash: _, ...userWithoutPassword } = existingUser;

    res.json({ user: userWithoutPassword, token });
  });

  app.get('/api/auth/me', authenticateToken, (req, res) => {
    const user = db.getUserById(req.body.userId);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }
    res.json({ user });
  });

  app.post('/api/auth/logout', (req, res) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token) {
      db.deleteSession(token);
    }
    res.json({ success: true });
  });

  // --- Game Routes (Provably Fair Limbo) ---

  // Post dynamic play/bet configuration
  app.post('/api/game/bet', authenticateToken, (req, res) => {
    const { userId, betAmount, targetMultiplier } = req.body;

    // Validation
    const amount = parseFloat(betAmount);
    const target = parseFloat(targetMultiplier);

    if (isNaN(amount) || amount <= 0) {
      res.status(400).json({ error: 'Invalid bet amount' });
      return;
    }

    if (isNaN(target) || target < 1.01 || target > 1000000) {
      res.status(400).json({ error: 'Target multiplier must be between 1.01x and 1,000,000x' });
      return;
    }

    const user = db.getUserById(userId);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    if (user.balance < amount) {
      res.status(400).json({ error: 'Insufficient balance' });
      return;
    }

    // Get active seeds
    const serverSeed = db.getActiveServerSeed(userId);
    const clientSeed = user.clientSeed;
    const nonce = user.nonce;

    // Generate Limbo result using provably fair logic
    const resultMultiplier = generateLimboResult(serverSeed, clientSeed, nonce);
    const win = resultMultiplier >= target;
    const payout = win ? parseFloat((amount * target).toFixed(2)) : 0;

    // Place bet in database (updates balance and nonce)
    const result = db.placeBet(userId, amount, target, resultMultiplier, win, payout);

    res.json({
      bet: result.bet,
      userBalance: result.user.balance,
      nextNonce: result.user.nonce
    });
  });

  // Update client seed
  app.post('/api/game/client-seed', authenticateToken, (req, res) => {
    const { userId, clientSeed } = req.body;

    if (!clientSeed || clientSeed.trim().length === 0) {
      res.status(400).json({ error: 'Client seed cannot be empty' });
      return;
    }

    if (clientSeed.length > 64) {
      res.status(400).json({ error: 'Client seed must be 64 characters or less' });
      return;
    }

    const updatedUser = db.updateClientSeed(userId, clientSeed.trim());
    res.json({ user: updatedUser });
  });

  // Rotate Server Seed (Provably Fair rotation)
  app.post('/api/game/rotate-seed', authenticateToken, (req, res) => {
    const { userId } = req.body;

    const rotationResult = db.rotateServerSeed(userId);
    const updatedUser = db.getUserById(userId);

    res.json({
      oldServerSeed: rotationResult.oldServerSeed,
      oldServerSeedHash: rotationResult.oldServerSeedHash,
      newServerSeedHash: rotationResult.newServerSeedHash,
      newNonce: updatedUser?.nonce || 0
    });
  });

  // Get active server seed info
  app.get('/api/game/seed-info', authenticateToken, (req, res) => {
    const user = db.getUserById(req.body.userId);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    // Return the SHA-256 hash of active server seed (to prove we don't alter results)
    res.json({
      serverSeedHash: user.activeServerSeedHash,
      clientSeed: user.clientSeed,
      nonce: user.nonce
    });
  });

  // Get bet history for the logged-in user
  app.get('/api/game/history', authenticateToken, (req, res) => {
    const bets = db.getUserBets(req.body.userId);
    res.json({ bets });
  });

  // Get ALL bet history (for our master backend display panel)
  app.get('/api/game/all-history', (req, res) => {
    const bets = db.getAllBets();
    res.json({ bets });
  });

  // --- Wallet & Transactions ---

  app.post('/api/wallet/deposit', authenticateToken, (req, res) => {
    const { userId, amount, upiOrTxnId } = req.body;
    const value = parseFloat(amount);

    if (isNaN(value) || value <= 0) {
      res.status(400).json({ error: 'Invalid deposit amount' });
      return;
    }

    if (!upiOrTxnId || upiOrTxnId.trim().length < 4) {
      res.status(400).json({ error: 'Invalid Transaction ID / UPI detail' });
      return;
    }

    // Instantly credit deposit (or put as completed for frictionless demo of crypto betting)
    const transaction = db.addTransaction(userId, 'deposit', value, upiOrTxnId.trim(), 'completed');
    const updatedUser = db.adjustBalance(userId, value);

    res.json({ transaction, user: updatedUser });
  });

  app.post('/api/wallet/withdraw', authenticateToken, (req, res) => {
    const { userId, amount, payoutAddress } = req.body;
    const value = parseFloat(amount);

    if (isNaN(value) || value <= 0) {
      res.status(400).json({ error: 'Invalid withdrawal amount' });
      return;
    }

    if (!payoutAddress || payoutAddress.trim().length < 8) {
      res.status(400).json({ error: 'Invalid crypto address or UPI handle' });
      return;
    }

    const user = db.getUserById(userId);
    if (!user) {
      res.status(404).json({ error: 'User not found' });
      return;
    }

    if (user.balance < value) {
      res.status(400).json({ error: 'Insufficient balance' });
      return;
    }

    // Record pending transaction, deduct balance
    const transaction = db.addTransaction(userId, 'withdraw', value, payoutAddress.trim(), 'completed');
    const updatedUser = db.adjustBalance(userId, -value);

    res.json({ transaction, user: updatedUser });
  });

  app.get('/api/wallet/transactions', authenticateToken, (req, res) => {
    const transactions = db.getUserTransactions(req.body.userId);
    res.json({ transactions });
  });

  // --- Verification verification logic endpoint ---
  // To verify any previous bet on the client side directly
  app.post('/api/game/verify', (req, res) => {
    const { serverSeed, clientSeed, nonce } = req.body;
    
    if (!serverSeed || !clientSeed || nonce === undefined) {
      res.status(400).json({ error: 'Server seed, client seed, and nonce are required' });
      return;
    }

    const serverSeedHash = crypto.createHash('sha256').update(serverSeed).digest('hex');
    const multiplier = generateLimboResult(serverSeed, clientSeed, parseInt(nonce));

    res.json({
      serverSeedHash,
      multiplier
    });
  });

  // Serve static files in production / Vite middleware in development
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
    console.log(`Server running on port ${PORT}`);
  });
}

startServer();
