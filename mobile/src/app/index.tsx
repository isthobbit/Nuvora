import { router } from 'expo-router';
import { useCallback, useEffect, useState } from 'react';
import { RefreshControl, ScrollView } from 'react-native';
import type { Root } from '../lib/core';
import { useSession } from '../session';
import { Banner, Row, T } from '../ui';

export default function Home() {
  const { api, online, store, reconnect, failed } = useSession();
  const [roots, setRoots] = useState<Root[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!api) return;
    setLoading(true);
    setError(null);
    try {
      setRoots(await api.roots());
    } catch (e) {
      setError(failed(e));
    } finally {
      setLoading(false);
    }
  }, [api, failed]);

  useEffect(() => {
    if (online) load();
  }, [online, load]);

  const retry = async () => {
    setLoading(true);
    try {
      await reconnect();
    } catch {
      // still offline: the banner already says so
    } finally {
      setLoading(false);
    }
  };

  const openRoot = (r: Root) =>
    router.push({ pathname: '/folder', params: { rootId: r.id, rootName: r.name, path: '' } });

  return (
    <ScrollView refreshControl={<RefreshControl refreshing={loading} onRefresh={online ? load : retry} />}>
      {!online ? (
        <Banner action="Retry" onAction={retry}>
          Can&apos;t reach your laptop. Check that it&apos;s awake and Tailscale is on. Offline files still work.
        </Banner>
      ) : null}
      {error && online ? <Banner action="Retry" onAction={load}>{error}</Banner> : null}
      {online
        ? roots.map((r) => (
            <Row
              key={r.id}
              left={<T size={24}>{r.access === 'inbox' ? '📥' : '📁'}</T>}
              title={r.name}
              onPress={() => openRoot(r)}
            />
          ))
        : null}
      <Row
        left={<T size={24}>📌</T>}
        title="Offline files"
        detail={`${store?.items.length ?? 0} saved on this phone`}
        onPress={() => router.push('/offline')}
      />
      <Row left={<T size={24}>⚙️</T>} title="Settings" onPress={() => router.push('/settings')} />
    </ScrollView>
  );
}
