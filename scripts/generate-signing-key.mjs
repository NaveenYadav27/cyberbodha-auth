#!/usr/bin/env node
/**
 * Generates an ES256 (ECDSA P-256) JWK keypair for CyberBodha OIDC token signing.
 * Store the private JWK as a Cloudflare Worker secret (`OIDC_SIGNING_PRIVATE_JWK`).
 * Never commit private keys to Git.
 */
import { webcrypto } from "node:crypto";

const subtle = webcrypto.subtle;
const keyPair = await subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["sign", "verify"],
);

const kid = `cb-es256-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}-${Math.random().toString(36).slice(2, 8)}`;
const privateJwk = {
  ...(await subtle.exportKey("jwk", keyPair.privateKey)),
  kid,
  alg: "ES256",
  use: "sig",
};
const publicJwk = {
  ...(await subtle.exportKey("jwk", keyPair.publicKey)),
  kid,
  alg: "ES256",
  use: "sig",
};

console.log("=== OIDC_SIGNING_PRIVATE_JWK (store in Cloudflare Worker Secret) ===");
console.log(JSON.stringify(privateJwk));
console.log("\n=== Public JWK Preview (served automatically at /.well-known/jwks.json) ===");
console.log(JSON.stringify(publicJwk, null, 2));
