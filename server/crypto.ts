import crypto from 'node:crypto';

const EPHEMERAL_FALLBACK_KEY = crypto.randomBytes(32);

function getEncryptionKey(): Buffer {
  const envKey = process.env.SECGUARD_TOKEN_ENCRYPTION_KEY?.trim();
  if (!envKey) {
    return EPHEMERAL_FALLBACK_KEY;
  }
  return crypto.createHash('sha256').update(envKey).digest();
}

export function encryptSecret(plaintext: string): string {
  if (!plaintext) return '';
  const iv = crypto.randomBytes(12);
  const key = getEncryptionKey();
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

export function decryptSecret(payload: string): string {
  if (!payload || !payload.includes(':')) return '';
  const parts = payload.split(':');
  if (parts.length !== 3) return '';
  try {
    const [ivHex, tagHex, dataHex] = parts;
    const iv = Buffer.from(ivHex, 'hex');
    const tag = Buffer.from(tagHex, 'hex');
    const encrypted = Buffer.from(dataHex, 'hex');
    const key = getEncryptionKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
  } catch {
    return '';
  }
}

export function maskSecret(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.length <= 8) {
    return `${trimmed.slice(0, 2)}••••${trimmed.slice(-2)}`;
  }
  const prefix = trimmed.slice(0, Math.min(6, trimmed.indexOf('-') > 0 ? trimmed.indexOf('-') + 1 : 4));
  const suffix = trimmed.slice(-4);
  return `${prefix}••••••••${suffix}`;
}

export function validateSafeRepoUrl(rawUrl: string): { valid: boolean; reason?: string } {
  try {
    const parsed = new URL(rawUrl);
    if (!['https:', 'http:', 'ssh:'].includes(parsed.protocol)) {
      return { valid: false, reason: 'Only https, http, or ssh Git URLs are allowed.' };
    }
    const host = parsed.hostname.toLowerCase();
    if (host === '169.254.169.254' || host === 'metadata.google.internal') {
      return { valid: false, reason: 'Blocked cloud metadata host.' };
    }
    return { valid: true };
  } catch {
    if (/^git@[a-zA-Z0-9._-]+:[a-zA-Z0-9._/-]+(\.git)?$/.test(rawUrl.trim())) {
      return { valid: true };
    }
    return { valid: false, reason: 'Invalid Git repository URL format.' };
  }
}

export function validateExternalWebhookUrl(rawUrl: string): { valid: boolean; reason?: string } {
  if (!rawUrl.trim()) return { valid: true };
  try {
    const parsed = new URL(rawUrl);
    if (!['https:', 'http:'].includes(parsed.protocol)) {
      return { valid: false, reason: 'DTS endpoint must use http or https.' };
    }
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host)
    ) {
      return { valid: false, reason: 'Private, loopback, or metadata IP addresses are blocked.' };
    }
    return { valid: true };
  } catch {
    return { valid: false, reason: 'Invalid DTS API URL.' };
  }
}
