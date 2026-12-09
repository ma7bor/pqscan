import { generateKeyPairSync, createECDH } from "node:crypto";

export const sessionKeys = generateKeyPairSync("rsa", { modulusLength: 2048 });

export function exchange(peer: Buffer): Buffer {
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.computeSecret(peer);
}
