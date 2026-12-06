import { generateKeyPairSync } from "node:crypto";

generateKeyPairSync("rsa", { modulusLength: 2048 });
generateKeyPairSync("ml-kem-768");
