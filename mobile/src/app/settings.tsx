import { Alert, ScrollView, View } from 'react-native';
import { formatSize } from '../lib/core';
import { useSession } from '../session';
import { Button, Row, T } from '../ui';

export default function Settings() {
  const { config, online, store, lock, unpair } = useSession();
  if (!config) return null;
  const used = (store?.items ?? []).reduce((n, i) => n + (i.entry.size ?? 0), 0);

  const confirm = () =>
    Alert.alert(
      'Remove Nuvora from this phone?',
      online
        ? 'Offline files are deleted and this phone has to be paired again.'
        : "Offline files are deleted. The laptop can't be reached, so also remove this phone there: Nuvora icon > Devices.",
      [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Remove', style: 'destructive', onPress: () => unpair() },
      ],
    );

  return (
    <ScrollView>
      <Row title="Laptop" detail={config.server.replace('https://', '')} />
      <Row title="Signed in as" detail={`${config.username} on ${config.deviceName}`} />
      <Row title="Last contact" detail={new Date(config.lastContact * 1000).toLocaleString()} />
      <Row title="Offline files" detail={`${store?.items.length ?? 0} files, ${formatSize(used)}`} />
      <View style={{ padding: 16, gap: 12 }}>
        <T muted size={14}>
          {'Offline files are encrypted with a key that only your fingerprint unlocks. The next time you open the app, ' +
            `they are deleted if you removed this phone on the laptop, or if it hasn't reached the laptop for ${config.offlineDays} days.`}
        </T>
        <Button title="Lock now" kind="plain" onPress={lock} />
        <Button title="Remove Nuvora from this phone" kind="danger" onPress={confirm} />
      </View>
    </ScrollView>
  );
}
