import { Directory, File } from 'expo-file-system';
import { Image } from 'expo-image';
import { Stack, useLocalSearchParams } from 'expo-router';
import * as Sharing from 'expo-sharing';
import { VideoView, useVideoPlayer } from 'expo-video';
import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, FlatList, StyleSheet, View, type ViewStyle, useWindowDimensions } from 'react-native';
import { formatSize } from '../lib/core';
import { tempFile } from '../lib/offline';
import { useSession } from '../session';
import { Button, Spinner, T } from '../ui';
import { type ViewItem, viewerItems } from '../viewer';

type Source = { uri: string; headers?: Record<string, string> };

const itemKey = (i: ViewItem) => `${i.rootId}:${i.path}`;
/** Every temporary file has a folder of its own, so its name can be kept. */
const drop = (f: File) => {
  if (f.parentDirectory.exists) f.parentDirectory.delete();
};

export default function Viewer() {
  const params = useLocalSearchParams<{ index: string }>();
  const items = useMemo(() => viewerItems(), []);
  const [index, setIndex] = useState(Number(params.index) || 0);
  const { width } = useWindowDimensions();
  const [height, setHeight] = useState(0);
  const item = items[index];
  if (!item) return null;
  return (
    <View style={{ flex: 1 }}>
      <Stack.Screen options={{ title: item.entry.name }} />
      <View style={{ flex: 1 }} onLayout={(e) => setHeight(e.nativeEvent.layout.height)}>
        {height > 0 ? (
          <FlatList
            key={width} // after rotating, start again at the current item with the new width
            data={items}
            horizontal
            pagingEnabled
            initialScrollIndex={index}
            initialNumToRender={1}
            windowSize={3}
            showsHorizontalScrollIndicator={false}
            getItemLayout={(_, i) => ({ length: width, offset: width * i, index: i })}
            keyExtractor={itemKey}
            onMomentumScrollEnd={(e) => setIndex(Math.round(e.nativeEvent.contentOffset.x / width))}
            renderItem={({ item: it, index: i }) => (
              <View style={{ width, height }}>
                <Page item={it} active={i === index} />
              </View>
            )}
          />
        ) : null}
      </View>
      <Actions key={itemKey(item)} item={item} />
    </View>
  );
}

function Page({ item, active }: { item: ViewItem; active: boolean }) {
  const { api, store, failed } = useSession();
  const { entry, saved } = item;
  const picture = entry.media === 'image';
  const playable = (entry.media === 'video' || entry.media === 'audio') && entry.inline;
  const [source, setSource] = useState<Source | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Neighbouring photos load early so swiping is instant; everything else waits its turn.
  const wanted = active || (picture && !saved);

  useEffect(() => {
    if (!wanted || !(picture || playable)) return;
    let live = true;
    let temp: File | null = null;
    (async () => {
      try {
        if (saved) {
          if (!store) return;
          const f = await store.decrypt(saved);
          if (!live) {
            drop(f);
            return;
          }
          temp = f;
          setSource({ uri: f.uri });
        } else if (api) {
          await api.ensure();
          if (!live) return;
          const gif = entry.name.toLowerCase().endsWith('.gif');
          const uri =
            picture && entry.thumb && !gif
              ? api.thumbUrl(item.rootId, item.path, entry.modified, 'preview')
              : api.fileUrl(item.rootId, item.path);
          setSource({ uri, headers: api.headers() });
        }
      } catch (e) {
        if (live) setError(failed(e));
      }
    })();
    return () => {
      live = false;
      setSource(null);
      if (temp) drop(temp); // the decrypted copy only exists while it is on screen
    };
  }, [wanted, picture, playable, saved, store, api, item, entry, failed]);

  if (error) return <Middle><T style={white}>{error}</T></Middle>;
  if (!picture && !playable) {
    return (
      <Middle>
        <T size={48}>📄</T>
        <T style={white}>{entry.name}</T>
        <T style={{ color: '#aaa' }}>{`${formatSize(entry.size)} · tap Open with to read it`}</T>
      </Middle>
    );
  }
  if (!source) return <Middle>{active ? <Spinner /> : null}</Middle>;
  if (playable) return active ? <Player source={source} /> : null;
  const small =
    !saved && api && entry.thumb
      ? { uri: api.thumbUrl(item.rootId, item.path, entry.modified, 'thumb'), headers: api.headers() }
      : undefined;
  return (
    <Image
      source={source}
      placeholder={small}
      placeholderContentFit="contain"
      cachePolicy={saved ? 'none' : 'memory'}
      contentFit="contain"
      style={StyleSheet.absoluteFill}
      onError={() => setError("This picture can't be shown. Try Open with.")}
    />
  );
}

const white = { color: '#fff', textAlign: 'center' } as const;

function Middle({ children }: { children: ReactNode }) {
  return (
    <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', gap: 12, padding: 24 }}>{children}</View>
  );
}

function Player({ source }: { source: Source }) {
  const player = useVideoPlayer(source, (p) => p.play());
  return <VideoView player={player} style={StyleSheet.absoluteFill} contentFit="contain" />;
}

function Actions({ item }: { item: ViewItem }) {
  const { api, store, online, failed } = useSession();
  const { entry } = item;
  const [progress, setProgress] = useState<number | null>(null);
  const [saved, setSaved] = useState(() => item.saved ?? store?.find(item.rootId, item.path));
  const abort = useRef<AbortController | null>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      abort.current?.abort();
    };
  }, []);

  const run = async (work: (signal: AbortSignal) => Promise<void>) => {
    const ctl = new AbortController();
    abort.current = ctl;
    setProgress(0);
    try {
      await work(ctl.signal);
    } catch (e) {
      const message = failed(e);
      if (!ctl.signal.aborted) Alert.alert('Nuvora', message);
    } finally {
      if (alive.current) setProgress(null);
    }
  };
  const report = (f: number) => {
    if (alive.current) setProgress(f);
  };

  const saveOffline = () =>
    run(async (signal) => {
      if (!api || !store) return;
      const { rootId, rootName, path } = item;
      await store.save(api, { rootId, rootName, path, entry }, report, signal);
      if (alive.current) setSaved(store.find(rootId, path));
    });

  /** A readable copy in the app's private cache, for handing to another app. */
  const plainCopy = async (signal: AbortSignal): Promise<File> => {
    if (saved && store) return store.decrypt(saved);
    if (!api) throw new Error('Not connected');
    await api.ensure();
    const target = tempFile(entry.name);
    try {
      await File.createDownloadTask(api.fileUrl(item.rootId, item.path), target, {
        headers: api.headers(),
        signal,
        onProgress: ({ bytesWritten, totalBytes }) => {
          if (totalBytes > 0) report(bytesWritten / totalBytes);
        },
      }).downloadAsync();
      if (signal.aborted) throw new Error('Cancelled');
      if (!target.exists || target.size !== entry.size) throw new Error('The download was incomplete. Try again.');
      return target;
    } catch (e) {
      drop(target);
      throw e;
    }
  };

  // The other app may still be reading after this returns, so this copy is only removed
  // when Nuvora locks or restarts.
  const openWith = () =>
    run(async (signal) => {
      const f = await plainCopy(signal);
      await Sharing.shareAsync(f.uri, { dialogTitle: entry.name });
    });

  const download = async () => {
    let folder: Directory;
    try {
      folder = await Directory.pickDirectoryAsync();
    } catch {
      return; // the picker was closed
    }
    await run(async (signal) => {
      const f = await plainCopy(signal);
      try {
        await f.copy(folder);
      } finally {
        drop(f);
      }
      Alert.alert('Nuvora', `${entry.name} was saved. Nuvora does not encrypt or remove that copy.`);
    });
  };

  if (progress !== null) {
    return (
      <View style={bar}>
        <T style={{ color: '#fff', flex: 1 }}>{progress > 0 ? `${Math.round(progress * 100)}%` : 'Working...'}</T>
        <Button title="Cancel" onPress={() => abort.current?.abort()} />
      </View>
    );
  }
  const usable = online || !!saved;
  return (
    <View style={bar}>
      {saved ? (
        <T style={{ color: '#fff' }}>📌 Offline</T>
      ) : (
        <Button title="Save offline" onPress={saveOffline} disabled={!online} />
      )}
      <Button title="Open with" onPress={openWith} disabled={!usable} />
      <Button title="Download" onPress={download} disabled={!usable} />
    </View>
  );
}

const bar: ViewStyle = {
  flexDirection: 'row', flexWrap: 'wrap', gap: 8, padding: 12, paddingBottom: 28,
  alignItems: 'center', justifyContent: 'center', backgroundColor: '#111',
};
