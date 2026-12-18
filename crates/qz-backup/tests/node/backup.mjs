// Reads and writes Qingzhou backup files with Node's built-in modules only, following the
// format in crates/qz-backup/README.md. The tests of qz-backup run it (when Node is installed)
// to check that a tool written in JavaScript, such as the migration tool, can read and write
// the same files as Qingzhou.
//
//   node backup.mjs plain <content.json>   writes an unencrypted backup of the content object
//   node backup.mjs seal  <content.json>   writes an encrypted backup (passphrase below)
//   node backup.mjs open  <backup.json>    writes the content object of a backup
//
// The passphrase is read from the environment variable QZ_BACKUP_PASSPHRASE. QZ_BACKUP_CREATED_AT
// (an ISO time) and QZ_BACKUP_APP_VERSION set the outer fields; without them the current time and
// no version are written. Output goes to standard output; errors to standard error with exit
// code 1.

import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

export const FORMAT = 'qingzhou-backup';
export const VERSION = 1;
export const KDF = 'pbkdf2-hmac-sha256';
export const CIPHER = 'aes-256-gcm';
export const ITERATIONS = 600000;
const MIN_ITERATIONS = 600000;
const MAX_ITERATIONS = 2000000;

/** The authenticated data: the outer fields as a compact JSON array. */
export function aad(doc) {
  const e = doc.encryption;
  const fields = [FORMAT, VERSION, doc.created_at, doc.app_version ?? null, e.kdf, e.iterations, e.salt, e.cipher, e.nonce];
  return Buffer.from(JSON.stringify(fields), 'utf8');
}

function outer(createdAt, appVersion) {
  return {
    format: FORMAT,
    version: VERSION,
    created_at: createdAt ?? new Date().toISOString(),
    app_version: appVersion ?? null,
  };
}

/** An unencrypted backup of `content` (the content object), as text. */
export function plain(content, createdAt, appVersion) {
  const doc = { ...outer(createdAt, appVersion), encryption: null, payload: content };
  return JSON.stringify(doc, null, 2) + '\n';
}

/** An encrypted backup of `content`, as text. */
export function seal(content, passphrase, createdAt, appVersion) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new Error('empty passphrase');
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const doc = {
    ...outer(createdAt, appVersion),
    encryption: { kdf: KDF, iterations: ITERATIONS, salt: salt.toString('base64'), cipher: CIPHER, nonce: nonce.toString('base64') },
  };
  const key = pbkdf2Sync(Buffer.from(passphrase, 'utf8'), salt, ITERATIONS, 32, 'sha256');
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad(doc));
  const body = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(content), 'utf8')), cipher.final(), cipher.getAuthTag()]);
  key.fill(0);
  doc.payload = body.toString('base64');
  return JSON.stringify(doc, null, 2) + '\n';
}

/** The content object of a backup (text). */
export function open(text, passphrase) {
  const doc = JSON.parse(text.replace(/^﻿/, ''));
  if (doc === null || typeof doc !== 'object' || doc.format !== FORMAT) throw new Error('not a Qingzhou backup');
  if (doc.version !== VERSION) throw new Error(`unsupported version ${doc.version}`);
  const e = doc.encryption;
  if (e === null || e === undefined) {
    if (doc.payload === null || typeof doc.payload !== 'object' || Array.isArray(doc.payload)) throw new Error('damaged payload');
    return doc.payload;
  }
  if (e.kdf !== KDF || e.cipher !== CIPHER) throw new Error('unsupported encryption');
  if (!Number.isInteger(e.iterations) || e.iterations < MIN_ITERATIONS || e.iterations > MAX_ITERATIONS) {
    throw new Error('unsupported iterations');
  }
  const salt = Buffer.from(e.salt, 'base64');
  const nonce = Buffer.from(e.nonce, 'base64');
  const body = Buffer.from(doc.payload, 'base64');
  if (salt.length !== 16 || nonce.length !== 12 || body.length < 16) throw new Error('damaged');
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new Error('passphrase required');
  const key = pbkdf2Sync(Buffer.from(passphrase, 'utf8'), salt, e.iterations, 32, 'sha256');
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad(doc));
  decipher.setAuthTag(body.subarray(body.length - 16));
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(body.subarray(0, body.length - 16)), decipher.final()]);
  } catch {
    throw new Error('wrong passphrase or damaged file');
  } finally {
    key.fill(0);
  }
  return JSON.parse(plaintext.toString('utf8'));
}

function main(argv) {
  const [mode, file] = argv;
  if (!mode || !file) throw new Error('usage: node backup.mjs plain|seal|open <file>');
  const text = readFileSync(file, 'utf8');
  const createdAt = process.env.QZ_BACKUP_CREATED_AT || undefined;
  const appVersion = process.env.QZ_BACKUP_APP_VERSION || undefined;
  const passphrase = process.env.QZ_BACKUP_PASSPHRASE;
  switch (mode) {
    case 'plain':
      return plain(JSON.parse(text), createdAt, appVersion);
    case 'seal':
      return seal(JSON.parse(text), passphrase, createdAt, appVersion);
    case 'open':
      return JSON.stringify(open(text, passphrase), null, 2) + '\n';
    default:
      throw new Error(`unknown mode ${mode}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.stdout.write(main(process.argv.slice(2)));
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exitCode = 1;
  }
}
