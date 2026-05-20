import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const logsDir = path.join(__dirname, '..', 'logs');
const accessLogPath = path.join(logsDir, 'access.log');
const securityLogPath = path.join(logsDir, 'security.log');

if (!fs.existsSync(logsDir)) {
  fs.mkdirSync(logsDir, { recursive: true });
}

// Plain log (untuk access log)
function appendText(filePath: string, message: string) {
  fs.appendFileSync(filePath, `${new Date().toISOString()} ${message}\n`);
}

// JSON log (untuk security log)
function appendJson(filePath: string, data: any) {
  const payload = {
    timestamp: new Date().toISOString(),
    ...data
  };

  fs.appendFileSync(filePath, JSON.stringify(payload) + '\n');
}

// Access log tetap text
export function logAccess(message: string) {
  appendText(accessLogPath, message);
}

// Security log jadi JSON
export function logSecurity(data: any) {
  appendJson(securityLogPath, data);
}

// Request helper
export function buildRequestEntry(method: string, url: string, ip?: string) {
  return `${ip ?? 'unknown'} ${method} ${url}`;
}