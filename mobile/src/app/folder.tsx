import { Image } from 'expo-image';
import { Stack, router, useLocalSearchParams } from 'expo-router';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { FlatList, Pressable, RefreshControl, View, useWindowDimensions } from 'react-native';
import { type Entry, type Listing, formatSize, joinPath } from '../lib/core';
import { useSession } from '../session';
import { Banner, Row, T, useColors } from '../ui';
import { openViewer } from '../viewer';

const MEDIA_ICONS = { image: '🖼️', video: '🎬', audio: '🎵' };
const icon = (e: Entry) => (e.kind === 'dir' ? '📁' : e.media ? MEDIA_ICONS[e.media] : '📄');

export default function Folder() {
  const p = useLocalSearchParams<{ rootId: string; rootName: string; path: string }>();
  const rootId = Number(p.rootId);
  const dir = p.path ?? '';
  const { api, store, failed } = useSession();
  const c = useColors();
  const { width } = useWindowDimensions();
  const [listing, setListing] = useState<Listing | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    if (!api) return;
    setLoading(true);
    setError(null);
    try {
      setListing(await api.entries(rootId, dir));
    } catch (e) {
      setError(failed(e));
    } finally {
      setLoading(false);
    }
  }, [api, failed, rootId, dir]);

  useEffect(() => {
    load();
  }, [load]);

  const entries = useMemo(() => listing?.entries ?? [], [listing]);
  const files = useMemo(
    () =>
      entries
        .filter((e) => e.kind === 'file')
        .map((entry) => ({ rootId, rootName: p.rootName, path: joinPath(dir, entry.name), entry })),
    [entries, rootId, p.rootName, dir],
  );
  // Mostly photos and videos: show a grid of pictures instead of a list.
  const grid = files.length > 0 && files.filter((f) => f.entry.thumb).length > entries.length / 2;
  const columns = grid ? Math.max(3, Math.floor(width / 130)) : 1;
  const cell = width / columns;

  const open = (e: Entry) => {
    const path = joinPath(dir, e.name);
    if (e.kind === 'dir') router.push({ pathname: '/folder', params: { rootId, rootName: p.rootName, path } });
    else openViewer(files, files.findIndex((f) => f.path === path));
  };

  const thumb = (e: Entry, size: number) =>
    e.thumb && api ? (
      <Image
        source={{ uri: api.thumbUrl(rootId, joinPath(dir, e.name), e.modified, 'thumb'), headers: api.headers() }}
        cachePolicy="memory" // never unencrypted on disk
        recyclingKey={e.name}
        contentFit="cover"
        style={{ width: size, height: size, borderRadius: grid ? 0 : 6, backgroundColor: c.line }}
      />
    ) : (
      <View style={{ width: size, height: size, alignItems: 'center', justifyContent: 'center' }}>
        <T size={grid ? 36 : 24}>{icon(e)}</T>
      </View>
    );

  const isSaved = (e: Entry) => !!store?.find(rootId, joinPath(dir, e.name));

  const gridCell = (e: Entry) => {
    const badge = `${e.media === 'video' ? '▶️' : ''}${isSaved(e) ? '📌' : ''}`;
    return (
      <Pressable accessibilityLabel={e.name} onPress={() => open(e)} style={{ width: cell, height: cell, padding: 1 }}>
        {thumb(e, cell - 2)}
        {!e.thumb ? (
          <T size={11} style={{ position: 'absolute', bottom: 4, left: 4, right: 4, textAlign: 'center' }}>{e.name}</T>
        ) : null}
        {badge ? <T size={14} style={{ position: 'absolute', top: 4, right: 6 }}>{badge}</T> : null}
      </Pressable>
    );
  };

  const listRow = (e: Entry) => (
    <Row
      left={thumb(e, 40)}
      title={e.name}
      detail={
        e.kind === 'dir' ? undefined : `${formatSize(e.size)} · ${new Date(e.modified * 1000).toLocaleDateString()}`
      }
      right={isSaved(e) ? <T>📌</T> : undefined}
      onPress={() => open(e)}
    />
  );

  return (
    <>
      <Stack.Screen options={{ title: dir ? dir.split('/').pop() : p.rootName }} />
      {error ? <Banner action="Retry" onAction={load}>{error}</Banner> : null}
      {listing?.truncated ? <Banner>This folder is very large. Only the first 5,000 items are shown.</Banner> : null}
      <FlatList
        key={columns}
        data={entries}
        numColumns={columns}
        keyExtractor={(e) => e.name}
        refreshControl={<RefreshControl refreshing={loading} onRefresh={load} />}
        ListEmptyComponent={
          loading || error ? undefined : <T muted style={{ padding: 24, textAlign: 'center' }}>This folder is empty.</T>
        }
        renderItem={({ item }) => (grid ? gridCell(item) : listRow(item))}
      />
    </>
  );
}
