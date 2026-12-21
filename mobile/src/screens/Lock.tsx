import { useCallback, useEffect, useState } from 'react';
import { AppState } from 'react-native';
import { useSession } from '../session';
import { Button, Center, Spinner, T } from '../ui';

export function Lock() {
  const { unlock, config, notice } = useSession();
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const go = useCallback(async () => {
    setWorking(true);
    setError(null);
    try {
      await unlock();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setWorking(false);
    }
  }, [unlock]);

  useEffect(() => {
    if (AppState.currentState === 'active') go(); // ask straight away when the app opens
  }, [go]);

  return (
    <Center>
      <T size={30} style={{ fontWeight: '700' }}>Nuvora</T>
      <T muted>{config?.deviceName ?? ''}</T>
      {notice ? <T style={{ textAlign: 'center' }}>{notice}</T> : null}
      {error ? <T style={{ textAlign: 'center' }}>{error}</T> : null}
      {working ? <Spinner /> : <Button title="Unlock" onPress={go} />}
    </Center>
  );
}
