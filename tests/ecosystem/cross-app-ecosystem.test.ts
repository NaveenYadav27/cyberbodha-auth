/**
 * Reproducible 4-Application CyberBodha Ecosystem Integration & Security Verification Suite
 *
 * Wires ALL FOUR independent CyberBodha applications together without mocking auth:
 *  1. cyberbodha-auth       (auth.cyberbodha.com)            -> real handleAuthRequest + SQLite D1
 *  2. cyberbodha-website    (cyberbodha.com)                 -> real handleEcosystemAuthRequest + verifyOidcJwt
 *  3. socacademy            (socacademy.cyberbodha.com)      -> real Express createApp() + SQLite DB
 *  4. cyberbodha-cehv13-AI  (ethicalacademy.cyberbodha.com)  -> real Cloudflare Pages middleware + ES256 offline lease verifier + student storage
 *
 * Configure sibling paths via env vars (defaults resolve standard workspace or CI checkout):
 *  - CYBERBODHA_AUTH_DIR
 *  - CYBERBODHA_WEBSITE_DIR
 *  - SOCACADEMY_DIR
 *  - ETHICAL_ACADEMY_DIR
 */

import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { Server } from 'node:http';
import { DatabaseSync } from 'node:sqlite';

const AUTH_DIR = path.resolve(
  process.env.CYBERBODHA_AUTH_DIR || path.resolve(import.meta.dirname, '../..')
);
const WEBSITE_DIR = path.resolve(
  process.env.CYBERBODHA_WEBSITE_DIR ||
    (fs.existsSync(path.resolve(AUTH_DIR, '../cyberbodha-website/src/lib/auth-edge.ts'))
      ? path.resolve(AUTH_DIR, '../cyberbodha-website')
      : path.resolve(AUTH_DIR, '../../cyberbodha-bm/cyberbodha-website'))
);
const SOC_DIR = path.resolve(
  process.env.SOCACADEMY_DIR || path.resolve(AUTH_DIR, '../socacademy')
);
const ETHICAL_DIR = path.resolve(
  process.env.ETHICAL_ACADEMY_DIR || path.resolve(AUTH_DIR, '../cyberbodha-cehv13-AI')
);

async function importFrom(baseDir: string, relPath: string): Promise<any> {
  const fullPath = path.resolve(baseDir, relPath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Required cross-app module not found: ${fullPath}`);
  }
  return import(pathToFileURL(fullPath).href);
}

function createRealAuthD1(authRoot: string) {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(fs.readFileSync(path.join(authRoot, 'migrations/0001_initial_auth_schema.sql'), 'utf8'));
  db.exec(fs.readFileSync(path.join(authRoot, 'migrations/0002_seed_courses_and_clients.sql'), 'utf8'));
  db.exec(fs.readFileSync(path.join(authRoot, 'migrations/0003_soc_tier_courses.sql'), 'utf8'));

  return {
    prepare(query: string) {
      const bound: unknown[] = [];
      const stmt = {
        bind(...values: unknown[]) {
          bound.push(...values);
          return stmt;
        },
        async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
          const row = db.prepare(query).get(...(bound as never[])) as Record<string, unknown> | undefined;
          if (!row) return null;
          if (colName) return (row[colName] as T) ?? null;
          return row as T;
        },
        async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
          return { results: db.prepare(query).all(...(bound as never[])) as T[] };
        },
        async run() {
          const res = db.prepare(query).run(...(bound as never[]));
          return { success: true, meta: { changes: res.changes } };
        },
      };
      return stmt;
    },
  };
}

function getCookiePair(res: Response, name: string): string {
  const list = res.headers.getSetCookie?.() ?? [];
  for (const h of list) {
    if (h.startsWith(`${name}=`)) {
      const semi = h.indexOf(';');
      return semi >= 0 ? h.slice(0, semi) : h;
    }
  }
  throw new Error(`Missing Set-Cookie: ${name}`);
}

function getCookieValue(res: Response, name: string): string {
  const pair = getCookiePair(res, name);
  return decodeURIComponent(pair.slice(name.length + 1));
}

function assertHostOnlyCookies(res: Response): void {
  for (const c of res.headers.getSetCookie?.() ?? []) {
    assert.equal(c.toLowerCase().includes('domain='), false, `Cookie must be host-only: ${c}`);
    assert.equal(c.toLowerCase().includes('httponly'), true, `Cookie must be HttpOnly: ${c}`);
  }
}

describe('CyberBodha Full 4-App Cross-Application Ecosystem Security & Integration Suite', () => {
  let handleAuthRequest: any;
  let handleEcosystemAuthRequest: any;
  let verifyWebsiteOidcJwt: any;
  let DatabaseAdapter: any;
  let setDbForTesting: any;
  let seedDatabase: any;
  let createSocApp: any;
  let setRuntimeOidcConfig: any;
  let setOidcFetcherForTesting: any;
  let handleEthicalEdgeMiddleware: any;
  let handleEthicalLogin: any;
  let handleEthicalCallback: any;
  let handleEthicalSessionStatus: any;
  let handleEthicalProgressRequest: any;
  let ethicalAuthLib: any;
  let ethicalClientLib: any;
  let ethicalDbLib: any;

  let authEnv: any;
  let webEnv: any;
  let ethicalEnv: any;
  let authFetchBridge: typeof fetch;
  let trustedLeasePubJwk: any;

  let socServer: Server;
  let socBaseUrl: string;
  let socDbFile: string;
  let socDb: any;

  before(async () => {
    const authMod = await importFrom(AUTH_DIR, 'src/app.ts');
    handleAuthRequest = authMod.handleAuthRequest;

    const webMod = await importFrom(WEBSITE_DIR, 'src/lib/auth-edge.ts');
    handleEcosystemAuthRequest = webMod.handleEcosystemAuthRequest;
    verifyWebsiteOidcJwt = webMod.verifyOidcJwt;

    const socAdapterMod = await importFrom(SOC_DIR, 'server/src/db/adapter.ts');
    DatabaseAdapter = socAdapterMod.DatabaseAdapter;
    setDbForTesting = socAdapterMod.setDbForTesting;
    seedDatabase = (await importFrom(SOC_DIR, 'server/src/db/seed.ts')).seedDatabase;
    createSocApp = (await importFrom(SOC_DIR, 'server/src/app.ts')).createApp;
    setRuntimeOidcConfig = (await importFrom(SOC_DIR, 'server/src/config.ts')).setRuntimeOidcConfig;
    setOidcFetcherForTesting = (await importFrom(SOC_DIR, 'server/src/services/oidcService.ts'))
      .setOidcFetcherForTesting;

    handleEthicalEdgeMiddleware = (await importFrom(ETHICAL_DIR, 'functions/_middleware.ts'))
      .handleEthicalEdgeMiddleware;
    handleEthicalLogin = (await importFrom(ETHICAL_DIR, 'functions/auth/login.ts')).handleEthicalLogin;
    handleEthicalCallback = (await importFrom(ETHICAL_DIR, 'functions/auth/callback.ts'))
      .handleEthicalCallback;
    handleEthicalSessionStatus = (await importFrom(ETHICAL_DIR, 'functions/api/auth/session.ts'))
      .handleEthicalSessionStatus;
    handleEthicalProgressRequest = (await importFrom(ETHICAL_DIR, 'functions/api/progress.ts'))
      .handleEthicalProgressRequest;
    ethicalAuthLib = await importFrom(ETHICAL_DIR, 'functions/_lib/auth.ts');
    ethicalClientLib = await importFrom(ETHICAL_DIR, 'src/lib/ecosystemAuth.ts');
    ethicalDbLib = await importFrom(ETHICAL_DIR, 'src/storage/db.ts');

    ethicalAuthLib.clearEthicalJwksCache();

    // Generate real ES256 JWK signing key for cyberbodha-auth
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const privJwk = {
      ...(await crypto.subtle.exportKey('jwk', keyPair.privateKey)),
      kid: 'e2e-es256-1',
      alg: 'ES256',
      use: 'sig',
    };

    // Generate separate ES256 signing keypair for Ethical Academy offline leases
    const leaseKeyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const leasePrivJwk = {
      ...(await crypto.subtle.exportKey('jwk', leaseKeyPair.privateKey)),
      kid: 'e2e-eth-lease-1',
      alg: 'ES256',
      use: 'sig',
    };
    trustedLeasePubJwk = {
      ...(await crypto.subtle.exportKey('jwk', leaseKeyPair.publicKey)),
      kid: 'e2e-eth-lease-1',
      alg: 'ES256',
      use: 'sig',
    };

    // Start real SOC Academy Express server with seeded DB
    socDbFile = path.join(os.tmpdir(), `cb-crossapp-soc-${Date.now()}.db`);
    socDb = new DatabaseAdapter({ sqlitePath: socDbFile, databaseUrl: '' });
    setDbForTesting(socDb);
    await seedDatabase(socDb, true);

    const socApp = createSocApp();
    await new Promise<void>((resolve) => {
      socServer = socApp.listen(0, () => {
        const addr = socServer.address() as any;
        socBaseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });

    authEnv = {
      AUTH_DB: createRealAuthD1(AUTH_DIR),
      ISSUER_URL: 'https://auth.cyberbodha.com',
      OIDC_SIGNING_PRIVATE_JWK: JSON.stringify(privJwk),
      OIDC_CLIENT_SECRETS_JSON: JSON.stringify({
        'cyberbodha-website': 'e2e-web-secret',
        socacademy: 'e2e-soc-secret',
        ethicalacademy: 'e2e-eth-secret',
      }),
      SERVICE_API_KEYS:
        'cyberbodha-website:e2e-web-svc,socacademy:e2e-soc-svc,ethicalacademy:e2e-eth-svc',
      BOOTSTRAP_ADMIN_SECRET: 'e2e-bootstrap-secret',
      ALLOWED_PREVIEW_REDIRECT_ORIGINS: socBaseUrl,
      RATE_LIMIT_MAX_PER_MIN: '500',
    };

    webEnv = {
      AUTH_ISSUER_URL: 'https://auth.cyberbodha.com',
      AUTH_CLIENT_ID: 'cyberbodha-website',
      AUTH_CLIENT_SECRET: 'e2e-web-secret',
      AUTH_SESSION_SECRET: 'e2e-web-session-encryption-secret-32-bytes',
    };

    const ethKv = new Map<string, string>();
    ethicalEnv = {
      AUTH_ISSUER_URL: 'https://auth.cyberbodha.com',
      AUTH_CLIENT_ID: 'ethicalacademy',
      AUTH_CLIENT_SECRET: 'e2e-eth-secret',
      AUTH_SESSION_SECRET: 'e2e-eth-session-encryption-secret-32-bytes',
      AUTH_SERVICE_KEY: 'e2e-eth-svc',
      OFFLINE_LEASE_SIGNING_PRIVATE_JWK: JSON.stringify(leasePrivJwk),
      OFFLINE_LEASE_MAX_HOURS: '24',
      ETHICAL_PROGRESS_KV: {
        async get(k: string) {
          return ethKv.get(k) ?? null;
        },
        async put(k: string, v: string) {
          ethKv.set(k, v);
        },
      },
    };

    authFetchBridge = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.origin === 'https://auth.cyberbodha.com') {
        return handleAuthRequest(req, authEnv);
      }
      return fetch(input, init);
    }) as typeof fetch;

    setRuntimeOidcConfig({
      issuerUrl: 'https://auth.cyberbodha.com',
      clientId: 'socacademy',
      clientSecret: 'e2e-soc-secret',
      sessionSecret: 'e2e-soc-session-encryption-secret-32-bytes',
      serviceKey: 'e2e-soc-svc',
      legacyDemoAuthEnabled: false,
    });
    setOidcFetcherForTesting(authFetchBridge);

    // Bootstrap initial admin
    const bootRes = await handleAuthRequest(
      new Request('https://auth.cyberbodha.com/api/v1/bootstrap', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-bootstrap-secret': 'e2e-bootstrap-secret',
        },
        body: JSON.stringify({
          email: 'admin@cyberbodha.com',
          password: 'AdminE2EPassword!2026',
          full_name: 'CyberBodha Ecosystem Admin',
        }),
      }),
      authEnv
    );
    assert.equal(bootRes.status, 201);
  });

  after(async () => {
    setOidcFetcherForTesting?.(null);
    if (socServer) await new Promise<void>((resolve) => socServer.close(() => resolve()));
    if (socDb) await socDb.close();
    if (socDbFile && fs.existsSync(socDbFile)) fs.rmSync(socDbFile, { force: true });
  });

  async function completeAuthorizeAtAuth(
    authorizeUrl: string,
    email: string,
    password: string,
    existingSsoCookie?: string
  ) {
    const getRes = await handleAuthRequest(
      new Request(authorizeUrl, {
        method: 'GET',
        headers: existingSsoCookie ? { cookie: existingSsoCookie } : {},
      }),
      authEnv
    );

    if (getRes.status === 302) {
      return {
        callbackUrl: getRes.headers.get('location')!,
        ssoCookie: existingSsoCookie!,
      };
    }

    assert.equal(getRes.status, 200);
    const csrfCookie = getCookiePair(getRes, '__Host-cb_auth_csrf');
    const csrfVal = getCookieValue(getRes, '__Host-cb_auth_csrf');
    const u = new URL(authorizeUrl);
    const form = new FormData();
    form.set('csrf_token', csrfVal);
    form.set('client_id', u.searchParams.get('client_id')!);
    form.set('redirect_uri', u.searchParams.get('redirect_uri')!);
    form.set('response_type', 'code');
    form.set('scope', u.searchParams.get('scope')!);
    form.set('state', u.searchParams.get('state')!);
    form.set('nonce', u.searchParams.get('nonce')!);
    form.set('code_challenge', u.searchParams.get('code_challenge')!);
    form.set('code_challenge_method', 'S256');
    form.set('email', email);
    form.set('password', password);

    const postRes = await handleAuthRequest(
      new Request('https://auth.cyberbodha.com/oauth/authorize', {
        method: 'POST',
        headers: { cookie: csrfCookie },
        body: form,
      }),
      authEnv
    );
    assert.equal(postRes.status, 302);
    assertHostOnlyCookies(postRes);
    return {
      callbackUrl: postRes.headers.get('location')!,
      ssoCookie: getCookiePair(postRes, '__Host-cb_auth_sso'),
    };
  }

  async function loginToWebsite(email: string, password: string, ssoCookie?: string) {
    const loginRes = (await handleEcosystemAuthRequest(
      new Request('https://cyberbodha.com/auth/login?returnTo=%2Fstudent'),
      webEnv,
      authFetchBridge
    ))!;
    assert.equal(loginRes.status, 302);
    assertHostOnlyCookies(loginRes);
    const txCookie = getCookiePair(loginRes, '__Host-cb_web_oidc_tx');
    const authStep = await completeAuthorizeAtAuth(
      loginRes.headers.get('location')!,
      email,
      password,
      ssoCookie
    );

    const cbRes = (await handleEcosystemAuthRequest(
      new Request(authStep.callbackUrl, { headers: { cookie: txCookie } }),
      webEnv,
      authFetchBridge
    ))!;
    assert.equal(cbRes.status, 302);
    assertHostOnlyCookies(cbRes);
    return {
      webCookie: getCookiePair(cbRes, '__Host-cb_web_session'),
      ssoCookie: authStep.ssoCookie,
    };
  }

  async function loginToSocAcademy(email: string, password: string, ssoCookie?: string) {
    const loginRes = await fetch(`${socBaseUrl}/api/auth/oidc/login?returnTo=%2Facademy`, {
      redirect: 'manual',
    });
    assert.equal(loginRes.status, 302);
    assertHostOnlyCookies(loginRes);
    const txCookie = getCookiePair(loginRes, 'cb_soc_oidc_tx');
    const authStep = await completeAuthorizeAtAuth(
      loginRes.headers.get('location')!,
      email,
      password,
      ssoCookie
    );

    const cbRes = await fetch(authStep.callbackUrl, {
      redirect: 'manual',
      headers: { cookie: txCookie },
    });
    assert.equal(cbRes.status, 302);
    assertHostOnlyCookies(cbRes);
    return {
      socCookie: getCookiePair(cbRes, 'cb_soc_session'),
      ssoCookie: authStep.ssoCookie,
    };
  }

  async function loginToEthicalAcademy(email: string, password: string, ssoCookie?: string) {
    const loginRes = await handleEthicalLogin(
      new Request('https://ethicalacademy.cyberbodha.com/auth/login?returnTo=%2F'),
      ethicalEnv
    );
    assert.equal(loginRes.status, 302);
    assertHostOnlyCookies(loginRes);
    const txCookie = getCookiePair(loginRes, '__Host-cb_eth_oidc_tx');
    const authStep = await completeAuthorizeAtAuth(
      loginRes.headers.get('location')!,
      email,
      password,
      ssoCookie
    );

    const cbRes = await handleEthicalCallback(
      new Request(authStep.callbackUrl, { headers: { cookie: txCookie } }),
      ethicalEnv,
      authFetchBridge
    );
    assert.equal(cbRes.status, 302);
    assertHostOnlyCookies(cbRes);
    return {
      ethicalCookie: getCookiePair(cbRes, '__Host-cb_eth_session'),
      ethicalCookieValue: getCookieValue(cbRes, '__Host-cb_eth_session'),
      ssoCookie: authStep.ssoCookie,
    };
  }

  it('verifies SSO, audience/token-type enforcement, exact course & GRC/SOC isolation, offline lease key-substitution defense, expiry/revocation, and progress preservation', async () => {
    // 1. Admin provisions students via cyberbodha.com/api/admin/*
    const { webCookie: adminWebCookie, ssoCookie: adminSsoCookie } = await loginToWebsite(
      'admin@cyberbodha.com',
      'AdminE2EPassword!2026'
    );

    const createUser = async (email: string, full_name: string, password: string) => {
      const r = (await handleEcosystemAuthRequest(
        new Request('https://cyberbodha.com/api/admin/users', {
          method: 'POST',
          headers: { cookie: adminWebCookie, 'content-type': 'application/json' },
          body: JSON.stringify({ email, full_name, password, roles: ['student'] }),
        }),
        webEnv,
        authFetchBridge
      ))!;
      assert.equal(r.status, 201);
    };

    await createUser('soc.only@cyberbodha.com', 'SOC Only Learner', 'SocStudent!2026');
    await createUser('grc.only@cyberbodha.com', 'GRC Only Learner', 'GrcStudent!2026');
    await createUser('ceh.only@cyberbodha.com', 'CEH Only Learner', 'CehStudent!2026');
    await createUser('vapt.only@cyberbodha.com', 'VAPT Only Learner', 'VaptStudent!2026');
    await createUser('expired.ceh@cyberbodha.com', 'Expired CEH Learner', 'ExpStudent!2026');

    const grantCourse = async (email: string, course_slug: string, expires_at = '2028-01-01T00:00:00.000Z') => {
      const r = (await handleEcosystemAuthRequest(
        new Request('https://cyberbodha.com/api/admin/enrollments', {
          method: 'POST',
          headers: { cookie: adminWebCookie, 'content-type': 'application/json' },
          body: JSON.stringify({ email, course_slug, expires_at }),
        }),
        webEnv,
        authFetchBridge
      ))!;
      assert.equal(r.status, 201);
      return ((await r.json()) as { enrollment: { id: string } }).enrollment;
    };

    const socEnrollment = await grantCourse('soc.only@cyberbodha.com', 'soc-analyst-professional');
    await grantCourse('grc.only@cyberbodha.com', 'soc-grc-governance');
    const cehEnrollment = await grantCourse('ceh.only@cyberbodha.com', 'ceh-v13-ai-ethical-hacking');
    await grantCourse('vapt.only@cyberbodha.com', 'vapt-professional');
    await grantCourse('expired.ceh@cyberbodha.com', 'ceh-v13-ai-ethical-hacking', '2020-01-01T00:00:00.000Z');

    // 2. Cross-application SSO + SOC-only isolation + fail-closed unmatched tooling route
    const socStuWeb = await loginToWebsite('soc.only@cyberbodha.com', 'SocStudent!2026');
    const socStuSoc = await loginToSocAcademy('soc.only@cyberbodha.com', 'SocStudent!2026', socStuWeb.ssoCookie);
    const socStuEth = await loginToEthicalAcademy('soc.only@cyberbodha.com', 'SocStudent!2026', socStuWeb.ssoCookie);

    const socDashboardRes = (await handleEcosystemAuthRequest(
      new Request('https://cyberbodha.com/api/student/entitlements', { headers: { cookie: socStuWeb.webCookie } }),
      webEnv,
      authFetchBridge
    ))!;
    const socDashboard = (await socDashboardRes.json()) as {
      entitlements: Array<{ course_slug: string; authorized: boolean }>;
    };
    assert.equal(socDashboard.entitlements.length, 1);
    assert.equal(socDashboard.entitlements[0]?.course_slug, 'soc-analyst-professional');

    // Existing seeded SOC operational data preserved and accessible to SOC student
    const socAlertsRes = await fetch(`${socBaseUrl}/api/alerts`, { headers: { cookie: socStuSoc.socCookie } });
    assert.equal(socAlertsRes.status, 200);
    assert.equal((await fetch(`${socBaseUrl}/api/academy/overview`, { headers: { cookie: socStuSoc.socCookie } })).status, 200);
    // SOC-only student denied GRC (403), SOC Lead capstone (403), unmatched tool route (403), and Ethical Academy (403)
    assert.equal((await fetch(`${socBaseUrl}/api/grc/academy`, { headers: { cookie: socStuSoc.socCookie } })).status, 403);
    assert.equal((await fetch(`${socBaseUrl}/api/academy/modules/mod-13`, { headers: { cookie: socStuSoc.socCookie } })).status, 403);
    assert.equal((await fetch(`${socBaseUrl}/api/tools/unmapped-route`, { headers: { cookie: socStuSoc.socCookie } })).status, 403);

    const socBlockedOnCeh = await handleEthicalEdgeMiddleware(
      {
        request: new Request('https://ethicalacademy.cyberbodha.com/', { headers: { cookie: socStuEth.ethicalCookie } }),
        env: ethicalEnv,
        next: async () => new Response('PROTECTED_CEH_APP', { status: 200 }),
      },
      authFetchBridge
    );
    assert.equal(socBlockedOnCeh.status, 403);

    // 3. GRC-only separation: GRC allowed (200); SOC Academy, SOC Tooling, SOC Ops, and Ethical Academy DENIED (403)
    const grcStuWeb = await loginToWebsite('grc.only@cyberbodha.com', 'GrcStudent!2026');
    const grcStuSoc = await loginToSocAcademy('grc.only@cyberbodha.com', 'GrcStudent!2026', grcStuWeb.ssoCookie);
    assert.equal((await fetch(`${socBaseUrl}/api/grc/academy`, { headers: { cookie: grcStuSoc.socCookie } })).status, 200);
    assert.equal((await fetch(`${socBaseUrl}/api/academy/overview`, { headers: { cookie: grcStuSoc.socCookie } })).status, 403);
    assert.equal((await fetch(`${socBaseUrl}/api/tools/hub`, { headers: { cookie: grcStuSoc.socCookie } })).status, 403);
    assert.equal((await fetch(`${socBaseUrl}/api/alerts`, { headers: { cookie: grcStuSoc.socCookie } })).status, 403);

    // 4. VAPT-only student strictly DENIED Ethical Academy CEHv13 AI (403) and SOC Academy (403)
    const vaptStuWeb = await loginToWebsite('vapt.only@cyberbodha.com', 'VaptStudent!2026');
    const vaptStuSoc = await loginToSocAcademy('vapt.only@cyberbodha.com', 'VaptStudent!2026', vaptStuWeb.ssoCookie);
    const vaptStuEth = await loginToEthicalAcademy('vapt.only@cyberbodha.com', 'VaptStudent!2026', vaptStuWeb.ssoCookie);

    assert.equal(
      (await handleEthicalEdgeMiddleware(
        {
          request: new Request('https://ethicalacademy.cyberbodha.com/', { headers: { cookie: vaptStuEth.ethicalCookie } }),
          env: ethicalEnv,
          next: async () => new Response('SHOULD_NOT_SERVE', { status: 200 }),
        },
        authFetchBridge
      )).status,
      403
    );
    assert.equal(
      (await handleEthicalProgressRequest(
        new Request('https://ethicalacademy.cyberbodha.com/api/progress', { headers: { cookie: vaptStuEth.ethicalCookie } }),
        ethicalEnv,
        authFetchBridge
      )).status,
      403
    );
    const vaptSessionJson = (await (await handleEthicalSessionStatus(
      new Request('https://ethicalacademy.cyberbodha.com/api/auth/session', { headers: { cookie: vaptStuEth.ethicalCookie } }),
      ethicalEnv,
      authFetchBridge
    )).json()) as { authorized: boolean; offlineLeaseToken: string | null };
    assert.equal(vaptSessionJson.authorized, false);
    assert.equal(vaptSessionJson.offlineLeaseToken, null);
    assert.equal((await fetch(`${socBaseUrl}/api/academy/overview`, { headers: { cookie: vaptStuSoc.socCookie } })).status, 403);

    // 5. Expired enrollment strictly DENIED (403, reason='expired')
    const expStuEth = await loginToEthicalAcademy('expired.ceh@cyberbodha.com', 'ExpStudent!2026');
    const expRes = await handleEthicalEdgeMiddleware(
      {
        request: new Request('https://ethicalacademy.cyberbodha.com/api/progress', {
          headers: { cookie: expStuEth.ethicalCookie },
        }),
        env: ethicalEnv,
        next: async () => new Response('OK', { status: 200 }),
      },
      authFetchBridge
    );
    assert.equal(expRes.status, 403);
    assert.equal(((await expRes.json()) as { reason: string }).reason, 'expired');

    // 6. CEH-only student + ES256 offline lease + public-key substitution defense + progress preservation
    const cehStuWeb = await loginToWebsite('ceh.only@cyberbodha.com', 'CehStudent!2026');
    const cehStuSoc = await loginToSocAcademy('ceh.only@cyberbodha.com', 'CehStudent!2026', cehStuWeb.ssoCookie);
    const cehStuEth = await loginToEthicalAcademy('ceh.only@cyberbodha.com', 'CehStudent!2026', cehStuWeb.ssoCookie);

    assert.equal(
      (await handleEthicalEdgeMiddleware(
        {
          request: new Request('https://ethicalacademy.cyberbodha.com/', { headers: { cookie: cehStuEth.ethicalCookie } }),
          env: ethicalEnv,
          next: async () => new Response('PROTECTED_CEH_APP', { status: 200 }),
        },
        authFetchBridge
      )).status,
      200
    );
    assert.equal((await fetch(`${socBaseUrl}/api/academy/overview`, { headers: { cookie: cehStuSoc.socCookie } })).status, 403);

    // Mint ES256 offline lease and verify against build-pinned trusted public key
    const cehSess = (await (await handleEthicalSessionStatus(
      new Request('https://ethicalacademy.cyberbodha.com/api/auth/session', { headers: { cookie: cehStuEth.ethicalCookie } }),
      ethicalEnv,
      authFetchBridge
    )).json()) as { authorized: boolean; offlineLeaseToken: string; offlineLease: any };
    assert.equal(cehSess.authorized, true);
    assert.ok(cehSess.offlineLeaseToken);

    const verifiedLease = await ethicalClientLib.verifyOfflineLeaseToken(
      cehSess.offlineLeaseToken,
      [trustedLeasePubJwk]
    );
    assert.equal(verifiedLease.valid, true);

    // Tampered lease expiry rejected
    const [hdr, , sig] = cehSess.offlineLeaseToken.split('.');
    const tamperedPayload = ethicalAuthLib.base64UrlEncode(
      new TextEncoder().encode(JSON.stringify({ ...cehSess.offlineLease, exp: cehSess.offlineLease.exp + 999999 }))
    );
    const tamperedRes = await ethicalClientLib.verifyOfflineLeaseToken(
      `${hdr}.${tamperedPayload}.${sig}`,
      [trustedLeasePubJwk]
    );
    assert.equal(tamperedRes.valid, false);
    assert.equal(tamperedRes.reason, 'invalid_signature');

    // Public-key + lease substitution attack in localStorage MUST FAIL while preserving existing student progress
    const memStorage = new Map<string, string>();
    (globalThis as Record<string, unknown>).localStorage = {
      getItem: (k: string) => memStorage.get(k) ?? null,
      setItem: (k: string, v: string) => memStorage.set(k, v),
      removeItem: (k: string) => memStorage.delete(k),
    };

    await ethicalDbLib.saveStudentState({
      studentName: 'Preserved CEH Student',
      activeRoute: 'labs',
      completedLabs: ['lab-01'],
    });

    const attackerPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const attackerPubJwk = {
      ...(await crypto.subtle.exportKey('jwk', attackerPair.publicKey)),
      kid: trustedLeasePubJwk.kid,
      alg: 'ES256',
      use: 'sig',
    };
    const enc = new TextEncoder();
    const atkHdr = ethicalAuthLib.base64UrlEncode(
      enc.encode(JSON.stringify({ alg: 'ES256', typ: 'cb-offline-lease+jwt', kid: attackerPubJwk.kid }))
    );
    const atkPay = ethicalAuthLib.base64UrlEncode(enc.encode(JSON.stringify(cehSess.offlineLease)));
    const atkSig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      attackerPair.privateKey,
      enc.encode(`${atkHdr}.${atkPay}`)
    );
    const attackerLeaseToken = `${atkHdr}.${atkPay}.${ethicalAuthLib.base64UrlEncode(new Uint8Array(atkSig))}`;

    // Attacker replaces BOTH stored lease AND stored public JWK in localStorage
    memStorage.set('cb_ceh_offline_lease_token_v2', attackerLeaseToken);
    memStorage.set('cb_ceh_offline_lease_pubjwk_v2', JSON.stringify(attackerPubJwk));

    const attackOfflineProbe = await ethicalClientLib.probeEthicalSession(
      async () => {
        throw new TypeError('Offline');
      },
      { trustedPublicKeys: [trustedLeasePubJwk] }
    );
    assert.equal(attackOfflineProbe.authorized, false);
    assert.equal(attackOfflineProbe.mode, 'offline_lease_expired');
    assert.equal(attackOfflineProbe.reason, 'invalid_signature');

    // Confirm existing student progress in localStorage/IndexedDB fallback was NOT deleted
    const preserved = await ethicalDbLib.loadStudentState();
    assert.equal(preserved.state?.studentName, 'Preserved CEH Student');

    // 7. Cross-academy token substitution & wrong token type across all 4 apps
    const sealedCehSess = await ethicalAuthLib.unsealJson(
      cehStuEth.ethicalCookieValue,
      ethicalEnv.AUTH_SESSION_SECRET
    );
    assert.ok(sealedCehSess?.access_token);

    // Ethical Academy token rejected on SOC Academy (401)
    assert.equal(
      (await fetch(`${socBaseUrl}/api/academy/overview`, {
        headers: { authorization: `Bearer ${sealedCehSess.access_token}` },
      })).status,
      401
    );

    // Ethical Academy token rejected on cyberbodha-website (verifyOidcJwt expects aud='cyberbodha-website')
    const crossWebsiteCheck = await verifyWebsiteOidcJwt(
      sealedCehSess.access_token,
      'https://auth.cyberbodha.com',
      'cyberbodha-website',
      'access',
      authFetchBridge
    );
    assert.equal(crossWebsiteCheck, null);

    // Admin token issued for Ethical Academy rejected on cyberbodha-auth /api/v1/admin/users (401)
    const adminEthLogin = await loginToEthicalAcademy(
      'admin@cyberbodha.com',
      'AdminE2EPassword!2026',
      adminSsoCookie
    );
    const sealedAdminEth = await ethicalAuthLib.unsealJson(
      adminEthLogin.ethicalCookieValue,
      ethicalEnv.AUTH_SESSION_SECRET
    );
    assert.equal(
      (await handleAuthRequest(
        new Request('https://auth.cyberbodha.com/api/v1/admin/users', {
          headers: { authorization: `Bearer ${sealedAdminEth.access_token}` },
        }),
        authEnv
      )).status,
      401
    );

    // 8. Admin revokes BOTH active enrollments via cyberbodha.com -> immediate 403 online on BOTH academies
    assert.equal(
      (await handleEcosystemAuthRequest(
        new Request(`https://cyberbodha.com/api/admin/enrollments/${socEnrollment.id}/revoke`, {
          method: 'POST',
          headers: { cookie: adminWebCookie, 'content-type': 'application/json' },
          body: JSON.stringify({ reason: 'E2E revocation test' }),
        }),
        webEnv,
        authFetchBridge
      ))!.status,
      200
    );
    assert.equal(
      (await handleEcosystemAuthRequest(
        new Request(`https://cyberbodha.com/api/admin/enrollments/${cehEnrollment.id}/revoke`, {
          method: 'POST',
          headers: { cookie: adminWebCookie, 'content-type': 'application/json' },
          body: JSON.stringify({ reason: 'E2E revocation test' }),
        }),
        webEnv,
        authFetchBridge
      ))!.status,
      200
    );

    const socAfterRevoke = await fetch(`${socBaseUrl}/api/academy/overview`, {
      headers: { cookie: socStuSoc.socCookie },
    });
    assert.equal(socAfterRevoke.status, 403);
    assert.equal(((await socAfterRevoke.json()) as { reason: string }).reason, 'revoked');

    const cehAfterRevoke = await handleEthicalEdgeMiddleware(
      {
        request: new Request('https://ethicalacademy.cyberbodha.com/api/progress', {
          headers: { cookie: cehStuEth.ethicalCookie },
        }),
        env: ethicalEnv,
        next: async () => new Response('OK', { status: 200 }),
      },
      authFetchBridge
    );
    assert.equal(cehAfterRevoke.status, 403);
    assert.equal(((await cehAfterRevoke.json()) as { reason: string }).reason, 'revoked');

    // 9. Logout across all 3 applications clears host-only cookies and revokes auth.cyberbodha.com SSO session
    const webLogout = (await handleEcosystemAuthRequest(
      new Request('https://cyberbodha.com/auth/logout', { headers: { cookie: socStuWeb.webCookie } }),
      webEnv,
      authFetchBridge
    ))!;
    assert.equal(webLogout.status, 302);
    assert.ok(webLogout.headers.get('location')!.startsWith('https://auth.cyberbodha.com/oauth/logout'));
    assert.ok((webLogout.headers.getSetCookie?.() ?? []).some((c) => c.includes('__Host-cb_web_session=') && c.includes('Max-Age=0')));

    const socLogout = await fetch(`${socBaseUrl}/api/auth/oidc/logout`, {
      redirect: 'manual',
      headers: { cookie: socStuSoc.socCookie },
    });
    assert.equal(socLogout.status, 302);
    assert.ok((socLogout.headers.getSetCookie?.() ?? []).some((c) => c.includes('cb_soc_session=') && c.includes('Max-Age=0')));

    // Follow central /oauth/logout -> invalidates SSO session in D1 and clears __Host-cb_auth_sso
    const authLogout = await handleAuthRequest(
      new Request(webLogout.headers.get('location')!, { headers: { cookie: socStuWeb.ssoCookie } }),
      authEnv
    );
    assert.equal(authLogout.status, 302);
    assert.ok((authLogout.headers.getSetCookie?.() ?? []).some((c) => c.includes('__Host-cb_auth_sso=') && c.includes('Max-Age=0')));

    // Re-presenting logged-out SSO cookie to /oauth/authorize no longer auto-approves (renders 200 login form)
    const reAuthLogin = (await handleEcosystemAuthRequest(
      new Request('https://cyberbodha.com/auth/login?returnTo=%2Fstudent'),
      webEnv,
      authFetchBridge
    ))!;
    const reAuthGet = await handleAuthRequest(
      new Request(reAuthLogin.headers.get('location')!, { headers: { cookie: socStuWeb.ssoCookie } }),
      authEnv
    );
    assert.equal(reAuthGet.status, 200);

    // 10. Standalone classroom runtime policy: file:// classroom build enters standalone_offline cleanly without contacting Edge
    const prevWindow = (globalThis as Record<string, unknown>).window;
    try {
      (globalThis as Record<string, unknown>).window = {
        location: { protocol: 'file:' },
        __CYBERBODHA_STANDALONE__: true,
      };
      const standaloneProbe = await ethicalClientLib.probeEthicalSession(async () => {
        throw new Error('Standalone must not require network');
      });
      assert.equal(standaloneProbe.mode, 'standalone_offline');
      assert.equal(standaloneProbe.authorized, true);
      assert.equal(standaloneProbe.reason, 'standalone_classroom_build');
    } finally {
      if (prevWindow === undefined) {
        delete (globalThis as Record<string, unknown>).window;
      } else {
        (globalThis as Record<string, unknown>).window = prevWindow;
      }
    }

    // 11. Preview vs production explicit audience & issuer isolation:
    // Production token (aud=cyberbodha-website, iss=https://auth.cyberbodha.com) REJECTED by preview auth config!
    const previewIsolatedAuthEnv = {
      ...authEnv,
      ISSUER_URL: 'https://cyberbodha-auth-preview.workers.dev',
      ADMIN_CLIENT_ID: 'cyberbodha-website-preview',
      ALLOWED_CLIENT_AUDIENCES: 'cyberbodha-website-preview,socacademy-preview,ethicalacademy-preview',
    };
    const prodToPreviewAdmin = await handleAuthRequest(
      new Request('https://cyberbodha-auth-preview.workers.dev/api/v1/admin/users', {
        headers: { authorization: `Bearer ${sealedAdminEth.access_token}` },
      }),
      previewIsolatedAuthEnv
    );
    assert.equal(prodToPreviewAdmin.status, 401);

    const prodToPreviewEntitlements = await handleAuthRequest(
      new Request('https://cyberbodha-auth-preview.workers.dev/api/v1/me/entitlements', {
        headers: { authorization: `Bearer ${sealedCehSess.access_token}` },
      }),
      previewIsolatedAuthEnv
    );
    assert.equal(prodToPreviewEntitlements.status, 401);
  });
});
