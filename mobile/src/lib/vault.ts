/** The phone's secrets, in Android's Keystore behind a fingerprint, plus a little plain config. */
import * as Crypto from 'expo-crypto';
import * as SecureStore from 'expo-secure-store';
import type { Cipher } from './core';

export type Secrets = { deviceSecret: string; fileKey: string };
export type Config = {
  server: string;
  deviceName: string;
  username: string;
  /** Last successful contact with the server (epoch seconds) and how long offline files may outlive it. */
  lastContact: number;
  offlineDays: number;
};

const SECRETS = 'nuvora.secrets';
const CONFIG = 'nuvora.config';
const locked = (authenticationPrompt: string): SecureStore.SecureStoreOptions => ({
  requireAuthentication: true,
  authenticationPrompt,
  keychainService: 'nuvora.locked',
});

export const biometricsReady = () => SecureStore.canUseBiometricAuthentication();

// Android asks for the fingerprint on every write as well as every read, so both secrets
// live in one item: written once when pairing, read once per unlock.
export const saveSecrets = (s: Secrets) =>
  SecureStore.setItemAsync(SECRETS, JSON.stringify(s), locked('Protect Nuvora with your fingerprint'));

/** Null when Android destroyed the key, which it does when the enrolled fingerprints change. */
export async function readSecrets(): Promise<Secrets | null> {
  const raw = await SecureStore.getItemAsync(SECRETS, locked('Unlock Nuvora'));
  return raw ? (JSON.parse(raw) as Secrets) : null;
}

export async function readConfig(): Promise<Config | null> {
  const raw = await SecureStore.getItemAsync(CONFIG);
  return raw ? (JSON.parse(raw) as Config) : null;
}

export const saveConfig = (c: Config) => SecureStore.setItemAsync(CONFIG, JSON.stringify(c));

export async function clearVault(): Promise<void> {
  // Secrets first: without the key, any file left behind is unreadable.
  await SecureStore.deleteItemAsync(SECRETS, { keychainService: 'nuvora.locked' });
  await SecureStore.deleteItemAsync(CONFIG);
}

export async function newFileKey(): Promise<string> {
  // eslint-disable-next-line import/namespace -- it exists; the rule can't read the compiled enum
  const key = await Crypto.AESEncryptionKey.generate(Crypto.AESKeySize.AES256);
  return key.encoded('base64');
}

export async function openCipher(fileKey: string): Promise<Cipher> {
  const key = await Crypto.AESEncryptionKey.import(fileKey, 'base64');
  return {
    async seal(plain, additionalData) {
      const sealed = await Crypto.aesEncryptAsync(plain, key, { additionalData });
      return sealed.combined();
    },
    async open(record, additionalData) {
      const sealed = Crypto.AESSealedData.fromCombined(record, { ivLength: 12, tagLength: 16 });
      return Crypto.aesDecryptAsync(sealed, key, { additionalData, output: 'bytes' });
    },
  };
}
