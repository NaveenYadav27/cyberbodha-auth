#!/usr/bin/env node
/**
 * Runs the committed 4-application CyberBodha cross-app ecosystem integration test.
 * Resolves sibling repository checkouts automatically or via environment variables:
 *   CYBERBODHA_WEBSITE_DIR, SOCACADEMY_DIR, ETHICAL_ACADEMY_DIR
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const authDir = path.resolve(import.meta.dirname, '..');
const websiteDir = path.resolve(
  process.env.CYBERBODHA_WEBSITE_DIR ||
    (fs.existsSync(path.resolve(authDir, '../cyberbodha-website/src/lib/auth-edge.ts'))
      ? path.resolve(authDir, '../cyberbodha-website')
      : path.resolve(authDir, '../../cyberbodha-bm/cyberbodha-website'))
);
const socDir = path.resolve(process.env.SOCACADEMY_DIR || path.resolve(authDir, '../socacademy'));
const ethicalDir = path.resolve(
  process.env.ETHICAL_ACADEMY_DIR || path.resolve(authDir, '../cyberbodha-cehv13-AI')
);
const testFile = path.resolve(authDir, 'tests/ecosystem/cross-app-ecosystem.test.ts');

for (const [label, dir] of [
  ['cyberbodha-auth', authDir],
  ['cyberbodha-website', websiteDir],
  ['socacademy', socDir],
  ['cyberbodha-cehv13-AI', ethicalDir],
]) {
  if (!fs.existsSync(dir)) {
    console.error(`Missing ${label} directory at: ${dir}`);
    process.exit(1);
  }
}

const socServerDir = path.join(socDir, 'server');
const res = spawnSync('npx', ['tsx', '--test', testFile], {
  cwd: socServerDir,
  stdio: 'inherit',
  env: {
    ...process.env,
    CYBERBODHA_AUTH_DIR: authDir,
    CYBERBODHA_WEBSITE_DIR: websiteDir,
    SOCACADEMY_DIR: socDir,
    ETHICAL_ACADEMY_DIR: ethicalDir,
  },
});

process.exit(res.status ?? 1);
