import express, { Request, Response } from 'express';
import morgan from 'morgan';
import path from 'path';
import multer from 'multer';
import { buildRequestEntry, logAccess, logSecurity } from './logger';

const app = express();
const port = Number(process.env.PORT || 3001);
const upload = multer({ dest: path.join(process.cwd(), 'uploads') });

app.use(express.static(path.join(process.cwd(), 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(morgan('combined', {
  stream: {
    write: (message) => logAccess(message.trim())
  }
}));

const users = new Map<string, string>([['admin', 'password']]);
let failedLoginCount = 0;
let activeSession = false;
let currentUser = '';

function detectSuspiciousInput(value: string): boolean {
  const lower = value.toLowerCase();
  const suspicious = ['select ', 'union ', 'drop ', 'insert ', 'update ', 'delete ', 'or 1=1', '<script>', 'admin', 'passwd', 'password'];
  return suspicious.some((term) => lower.includes(term));
}

function noteSuspicious(req: Request, label: string) {
  logSecurity({
    event: "SUSPICIOUS",
    type: label,
    ip: req.ip,
    method: req.method,
    url: req.originalUrl,
    body: req.body,
    query: req.query
  });
}

app.get('/', (_req: Request, res: Response) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SOC Target Website</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Vertex Secure</h1>
      <p class="lead">A secure web portal used as a SOC target. Explore login, register, and data actions to generate meaningful security events.</p>
      <div class="form-group">
        <a class="quick-button" href="/login">Login</a>
      </div>
      <div class="form-group">
        <a class="quick-button" href="/register">Create Account</a>
      </div>
      <div class="form-group">
        <a class="quick-button" href="/search?q=example">Search</a>
      </div>
      <div class="form-footer">
        <p>Demo account: <strong>socuser</strong> / <strong>P@ssw0rd!</strong></p>
      </div>
    </div>
  </div>
</body>
</html>`);
});

app.get('/register', (_req: Request, res: Response) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Register - Vertex Secure</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Create Account</h1>
      <p class="lead">Register to access the Vertex Secure portal and trigger SOC event flows.</p>
      <form method="post" action="/register">
        <div class="form-group">
          <label>Username</label>
          <input name="username" placeholder="Enter your username" />
        </div>
        <div class="form-group">
          <label>Password</label>
          <input name="password" type="password" placeholder="Enter your password" />
        </div>
        <button class="primary" type="submit">Register</button>
      </form>
      <div class="form-footer">
        <p>Already registered? <a href="/login">Login here</a>.</p>
      </div>
    </div>
  </div>
</body>
</html>`);
});

app.post('/register', (req: Request, res: Response) => {
  const { username = '', password = '' } = req.body;

  if (!username || !password) {
    res.status(400).send('<p>Username dan password wajib diisi. <a href="/register">Kembali</a></p>');
    return;
  }

  if (detectSuspiciousInput(username) || detectSuspiciousInput(password)) {
    noteSuspicious(req, 'suspicious-register-input');
  }

  if (users.has(username)) {
    res.status(409).send('<p>Username sudah terdaftar. <a href="/register">Coba username lain</a></p>');
    return;
  }

  users.set(username, password);

  logSecurity({
    event: 'REGISTER',
    username,
    ip: req.ip
  });

  res.send('<p>Registrasi berhasil. <a href="/login">Silakan login</a></p>');
});

app.get('/login', (_req: Request, res: Response) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Login - Vertex Secure</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Vertex Secure</h1>
      <p class="lead">Sign in to your secure portal and launch the SOC testing dashboard.</p>
      <form method="post" action="/login">
        <div class="form-group">
          <label>Username</label>
          <input name="username" placeholder="Enter your username" />
        </div>
        <div class="form-group">
          <label>Password</label>
          <input name="password" type="password" placeholder="Enter your password" />
        </div>
        <button class="primary" type="submit">Login</button>
      </form>
      <div class="form-footer">
        <p>Not registered? <a href="/register">Create an account</a>.</p>
      </div>
    </div>
  </div>
</body>
</html>`);
});

app.post('/login', (req: Request, res: Response) => {
  const { username = '', password = '' } = req.body;

  if (detectSuspiciousInput(username) || detectSuspiciousInput(password)) {
    noteSuspicious(req, 'suspicious-login-input');
  }

  const expectedPassword = users.get(username);
  if (expectedPassword && password === expectedPassword) {
    logSecurity({
      event: 'LOGIN_SUCCESS',
      username,
      ip: req.ip
    });
    activeSession = true;
    currentUser = username;
    failedLoginCount = 0;
    res.redirect('/home');
  } else {
    failedLoginCount += 1;
    logSecurity({
      event: 'LOGIN_FAILED',
      username,
      ip: req.ip,
      attempts: failedLoginCount
    });

    if (failedLoginCount >= 3) {
      logSecurity({
        event: 'BRUTE_FORCE',
        ip: req.ip,
        attempts: failedLoginCount,
        message: 'Login gagal berulang'
      });
    }

    res.status(401).send('<p>Username atau password salah. <a href="/login">Coba lagi</a></p>');
  }
});

app.get('/home', (_req: Request, res: Response) => {
  if (!activeSession) {
    res.redirect('/login');
    return;
  }

  const safeUsername = currentUser || 'SOC Analyst';
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Dashboard - Vertex Secure</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-header">
    <h1>Vertex Secure Dashboard</h1>
    <nav>
      <a href="/search?q=login">Search</a>
      <a href="/upload">Upload</a>
      <a href="/admin">Admin</a>
      <a href="/logout">Logout</a>
    </nav>
  </div>
  <div class="dashboard">
    <section class="welcome-card">
      <h2>Welcome, ${safeUsername}</h2>
      <p>This console is the hub for testing SOC events on the Vertex Secure web portal.</p>
    </section>

    <section class="stats-grid">
      <div class="stat-card">
        <h3>Recent Alerts</h3>
        <div class="value">12</div>
      </div>
      <div class="stat-card">
        <h3>Failed Logins</h3>
        <div class="value">3</div>
      </div>
      <div class="stat-card">
        <h3>File Uploads</h3>
        <div class="value">5</div>
      </div>
      <div class="stat-card">
        <h3>Test Events</h3>
        <div class="value">4</div>
      </div>
    </section>

    <section class="panel">
      <h3>Target Summary</h3>
      <p>Use the links above to perform login, search, upload, and admin actions. Each action generates web events that can be observed by your SOC stack.</p>
    </section>

    <section class="quick-links">
      <a class="quick-button" href="/search?q=admin">Run Search</a>
      <a class="quick-button" href="/upload">Upload File</a>
      <a class="quick-button" href="/admin">Open Admin</a>
      <a class="quick-button" href="/">Homepage</a>
    </section>
  </div>
</body>
</html>`);
});

app.get('/logout', (req: Request, res: Response) => {
  logSecurity({
    event: 'LOGOUT',
    username: currentUser,
    ip: req.ip
  });
  activeSession = false;
  currentUser = '';
  res.redirect('/');
});

app.get('/search', (req: Request, res: Response) => {
  const query = String(req.query.q || '');
  if (!query) {
    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Search - PT SportZone</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Search</h1>
      <p class="lead">Cari data dan uji input untuk men-trigger log deteksi.</p>
      <form>
        <div class="form-group">
          <input name="q" placeholder="Cari..." />
        </div>
        <button class="primary" type="submit">Cari</button>
      </form>
      <div class="form-footer"><a href="/home">Kembali ke dashboard</a></div>
    </div>
  </div>
</body>
</html>`);
    return;
  }

  if (detectSuspiciousInput(query)) {
    noteSuspicious(req, 'suspicious-search-query');
  }

  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Search Result - PT SportZone</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Hasil Search</h1>
      <p class="notice success">Menemukan hasil untuk: <strong>${query}</strong></p>
      <p>Query pencarian Anda telah dikirim dan dapat memicu log SIEM.</p>
      <div class="form-footer"><a href="/home">Kembali ke dashboard</a></div>
    </div>
  </div>
</body>
</html>`);
});

app.get('/upload', (_req: Request, res: Response) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Upload - PT SportZone</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Upload File</h1>
      <p class="lead">Unggah file untuk memicu event upload dan periksa log.</p>
      <form method="post" action="/upload" enctype="multipart/form-data">
        <div class="form-group">
          <input type="file" name="document" />
        </div>
        <button class="primary" type="submit">Upload</button>
      </form>
      <div class="form-footer"><a href="/home">Kembali ke dashboard</a></div>
    </div>
  </div>
</body>
</html>`);
});

app.post('/upload', upload.single('document'), (req: Request, res: Response) => {
  const file = req.file;
  if (!file) {
    res.status(400).send('<p>File tidak ditemukan.</p>');
    return;
  }

  logSecurity({
    event: 'FILE_UPLOAD',
    filename: file.originalname,
    size: file.size,
    ip: req.ip
  });
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Upload Success - PT SportZone</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Upload Berhasil</h1>
      <p class="notice success">File <strong>${file.originalname}</strong> berhasil diunggah.</p>
      <div class="form-footer"><a href="/home">Kembali ke dashboard</a></div>
    </div>
  </div>
</body>
</html>`);
});

app.get('/admin', (req: Request, res: Response) => {
  if (!activeSession) {
    res.status(403).send('<p>Login required to access admin. <a href="/login">Login</a></p>');
    return;
  }

  logSecurity({
    event: 'ADMIN_ACCESS',
    username: currentUser,
    ip: req.ip
  });

  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Admin Panel - Vertex Secure</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body>
  <div class="page-shell">
    <div class="card">
      <h1>Admin Console</h1>
      <p class="lead">Protected admin area for registered users only.</p>
      <div class="panel">
        <h3>Security Notice</h3>
        <p>This admin console is intentionally included to generate access control events for SOC analysis.</p>
      </div>
      <div class="form-footer"><a href="/home">Back to dashboard</a></div>
    </div>
  </div>
</body>
</html>`);
});

app.get('/health', (_req: Request, res: Response) => {
  res.json({ status: 'ok', app: 'soc-target-website' });
});

app.use((req: Request, res: Response) => {
  logSecurity({
    event: 'NOT_FOUND',
    ip: req.ip,
    method: req.method,
    url: req.originalUrl
  });
  res.status(404).send('<p>Halaman tidak ditemukan.</p>');
});

app.listen(port, '0.0.0.0', () => {
  console.log(`SOC target website berjalan di http://0.0.0.0:${port}`);
});