import { useState } from 'react';
import { Alert, FlatList } from 'react-native';
import { formatSize } from '../lib/core';
import { useSession } from '../session';
import { Row, T } from '../ui';
import { openViewer } from '../viewer';

export default function Offline() {
  const { store } = useSession();
  const [, refresh] = useState(0);
  const items = [...(store?.items ?? [])].sort((a, b) => a.entry.name.localeCompare(b.entry.name));
  const views = items.map((i) => ({
    rootId: i.rootId, rootName: i.rootName, path: i.path, entry: i.entry, saved: i,
  }));

  const remove = (index: number) => {
    const item = items[index];
    const go = async () => {
      try {
        await store?.remove(item);
      } catch (e) {
        Alert.alert('Nuvora', String(e));
      }
      refresh((n) => n + 1);
    };
    Alert.alert('Remove from this phone?', `${item.entry.name} stays on your laptop.`, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Remove', style: 'destructive', onPress: go },
    ]);
  };

  return (
    <FlatList
      data={items}
      keyExtractor={(i) => i.id}
      ListEmptyComponent={
        <T muted style={{ padding: 24, textAlign: 'center' }}>Nothing saved yet. Open a file and tap Save offline.</T>
      }
      ListFooterComponent={
        items.length ? <T muted size={13} style={{ padding: 16 }}>Press and hold a file to remove it.</T> : undefined
      }
      renderItem={({ item, index }) => (
        <Row
          title={item.entry.name}
          detail={`${formatSize(item.entry.size)} · ${item.rootName}`}
          onPress={() => openViewer(views, index)}
          onLongPress={() => remove(index)}
        />
      )}
    />
  );
}
