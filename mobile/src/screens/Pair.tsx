import { CameraView, useCameraPermissions } from 'expo-camera';
import { useRef, useState } from 'react';
import { StyleSheet, View } from 'react-native';
import { useSession } from '../session';
import { Button, Center, Spinner, T } from '../ui';

export function Pair() {
  const { pair, notice } = useSession();
  const [permission, ask] = useCameraPermissions();
  const [scanning, setScanning] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const handled = useRef(false); // the camera reports the same code many times a second

  const scan = async () => {
    setError(null);
    const p = permission?.granted ? permission : await ask();
    if (!p.granted) {
      setError('Nuvora needs the camera to scan the code. Allow it in Android settings.');
      return;
    }
    handled.current = false;
    setScanning(true);
  };

  const onCode = async (data: string) => {
    if (handled.current) return;
    handled.current = true;
    setScanning(false);
    setWorking(true);
    try {
      await pair(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setWorking(false);
    }
  };

  if (scanning) {
    return (
      <View style={{ flex: 1, backgroundColor: '#000' }}>
        <CameraView
          style={StyleSheet.absoluteFill}
          barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
          onBarcodeScanned={({ data }) => onCode(data)}
        />
        <View style={{ position: 'absolute', left: 24, right: 24, bottom: 48 }}>
          <Button title="Cancel" onPress={() => setScanning(false)} />
        </View>
      </View>
    );
  }
  return (
    <Center>
      <T size={30} style={{ fontWeight: '700' }}>Nuvora</T>
      {notice ? <T style={{ textAlign: 'center' }}>{notice}</T> : null}
      <T muted style={{ textAlign: 'center' }}>
        On your laptop, click the Nuvora icon by the clock and choose Pair a phone. Then scan the code here. Tailscale
        must be on.
      </T>
      {error ? <T style={{ textAlign: 'center', fontWeight: '600' }}>{error}</T> : null}
      {working ? <Spinner /> : <Button title="Scan the code" onPress={scan} />}
    </Center>
  );
}
