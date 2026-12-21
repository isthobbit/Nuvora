/** App-wide state: paired? unlocked? online? Locking drops every key and token from memory. */
import { fetch } from 'expo/fetch';
import { Image } from 'expo-image';
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { AppState } from 'react-native';
import { Api, OfflineError, RevokedError, leaseState, pairDevice, parsePairingUrl, type Unlocked } from './lib/core';
import { OfflineStore, clearTemp, wipeFiles } from './lib/offline';
import * as vault from './lib/vault';

const LOCK_AFTER_MS = 2 * 60_000; // in the background

type Phase = 'loading' | 'unpaired' | 'locked' | 'unlocked';
type Session = {
  phase: Phase;
  config: vault.Config | null;
  online: boolean;
  notice: string | null;
  api: Api | null;
  store: OfflineStore | null;
  pair(qr: string): Promise<void>;
  unlock(): Promise<void>;
  lock(): void;
  reconnect(): Promise<void>;
  unpair(): Promise<void>;
  /** Pass request errors here: a removed phone is wiped, a lost connection goes offline. */
  failed(e: unknown): string;
};

const Ctx = createContext<Session | null>(null);

export function useSession(): Session {
  const s = useContext(Ctx);
  if (!s) throw new Error('No session');
  return s;
}

const nowSeconds = () => Math.floor(Date.now() / 1000);
const text = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function SessionProvider({ children }: { children: ReactNode }) {
  const [phase, setPhase] = useState<Phase>('loading');
  const [config, setConfigState] = useState<vault.Config | null>(null);
  const [online, setOnline] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [api, setApi] = useState<Api | null>(null);
  const [store, setStore] = useState<OfflineStore | null>(null);
  const configRef = useRef<vault.Config | null>(null);
  const apiRef = useRef<Api | null>(null);
  const busy = useRef(false);

  const setConfig = useCallback((c: vault.Config | null) => {
    configRef.current = c;
    setConfigState(c);
  }, []);

  const lock = useCallback(() => {
    apiRef.current?.close();
    apiRef.current = null;
    setApi(null);
    setStore(null);
    setOnline(false);
    Image.clearMemoryCache();
    clearTemp();
    setPhase((p) => (p === 'unlocked' ? 'locked' : p));
  }, []);

  const wipe = useCallback(
    async (why: string | null) => {
      lock();
      try {
        await vault.clearVault();
      } finally {
        wipeFiles();
        await Image.clearDiskCache();
        setConfig(null);
        setNotice(why);
        setPhase('unpaired');
      }
    },
    [lock, setConfig],
  );

  const contacted = useCallback(
    (u: Unlocked) => {
      if (!configRef.current) return;
      const next = {
        ...configRef.current,
        username: u.username,
        deviceName: u.device_name,
        offlineDays: u.offline_days,
        lastContact: nowSeconds(),
      };
      setConfig(next);
      setOnline(true);
      vault.saveConfig(next).catch(() => {});
    },
    [setConfig],
  );

  useEffect(() => {
    (async () => {
      clearTemp(); // anything left if Android killed the app while a file was open
      const c = await vault.readConfig();
      setConfig(c);
      setPhase(c ? 'locked' : 'unpaired');
    })().catch((e) => {
      setNotice(text(e));
      setPhase('unpaired');
    });
  }, [setConfig]);

  useEffect(() => {
    let since: number | null = null;
    const sub = AppState.addEventListener('change', (s) => {
      if (s === 'background') since = Date.now();
      else if (s === 'active') {
        if (since !== null && Date.now() - since > LOCK_AFTER_MS) lock();
        since = null;
      }
    });
    return () => sub.remove();
  }, [lock]);

  const start = useCallback(
    async (secrets: vault.Secrets, cfg: vault.Config) => {
      const client = new Api(cfg.server, secrets.deviceSecret, fetch as never, contacted);
      let reachable = true;
      try {
        await client.unlock();
      } catch (e) {
        if (e instanceof RevokedError) {
          await wipe('This phone was removed from Nuvora, so its offline files were deleted.');
          return;
        }
        reachable = false;
        if (!(e instanceof OfflineError)) setNotice(text(e));
        const lease = leaseState(cfg.lastContact, cfg.offlineDays, nowSeconds());
        if (lease === 'expired') {
          await wipe(`Offline files were deleted after ${cfg.offlineDays} days without contact with your laptop.`);
          return;
        }
        if (lease === 'clock') throw new Error("The phone's date looks wrong. Fix it, or connect to your laptop.");
      }
      const opened = await OfflineStore.open(await vault.openCipher(secrets.fileKey));
      apiRef.current = client;
      setApi(client);
      setStore(opened);
      setOnline(reachable);
      setPhase('unlocked');
    },
    [contacted, wipe],
  );

  const unlock = useCallback(async () => {
    const cfg = configRef.current;
    if (!cfg || busy.current) return;
    busy.current = true;
    setNotice(null);
    try {
      const secrets = await vault.readSecrets();
      if (!secrets) {
        await wipe("Android reset Nuvora's key, which happens when the phone's fingerprints change. Pair again.");
        return;
      }
      await start(secrets, cfg);
    } finally {
      busy.current = false;
    }
  }, [start, wipe]);

  const pair = useCallback(
    async (qr: string) => {
      const link = parsePairingUrl(qr);
      if (!link) throw new Error("That isn't a Nuvora pairing code.");
      // Check before using up the one-time code.
      if (!vault.biometricsReady()) {
        throw new Error("Set up a fingerprint in Android's settings first. Nuvora locks your files with it.");
      }
      wipeFiles();
      const fileKey = await vault.newFileKey();
      const paired = await pairDevice(fetch as never, link.server, link.token);
      const secrets = { deviceSecret: paired.device_secret, fileKey };
      const cfg: vault.Config = {
        server: link.server,
        deviceName: paired.device_name,
        username: '',
        lastContact: nowSeconds(),
        offlineDays: 30,
      };
      try {
        await vault.saveSecrets(secrets);
        await vault.saveConfig(cfg);
      } catch (e) {
        // Don't leave a device on the laptop's list that this phone can't use.
        await vault.clearVault().catch(() => {});
        await new Api(link.server, paired.device_secret, fetch as never).unpair().catch(() => {});
        throw new Error(`Pairing was not finished (${text(e)}). Show a new code and try again.`);
      }
      setNotice(null);
      setConfig(cfg);
      setPhase('locked');
      await start(secrets, cfg);
    },
    [setConfig, start],
  );

  const failed = useCallback(
    (e: unknown) => {
      if (e instanceof RevokedError) {
        wipe('This phone was removed from Nuvora, so its offline files were deleted.');
      } else if (e instanceof OfflineError) setOnline(false);
      return text(e);
    },
    [wipe],
  );

  const reconnect = useCallback(async () => {
    try {
      await apiRef.current?.unlock();
    } catch (e) {
      throw new Error(failed(e));
    }
  }, [failed]);

  const unpair = useCallback(async () => {
    await apiRef.current?.unpair().catch(() => {}); // offline: remove it on the laptop later
    await wipe(null);
  }, [wipe]);

  const value = useMemo(
    () => ({ phase, config, online, notice, api, store, pair, unlock, lock, reconnect, unpair, failed }),
    [phase, config, online, notice, api, store, pair, unlock, lock, reconnect, unpair, failed],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
