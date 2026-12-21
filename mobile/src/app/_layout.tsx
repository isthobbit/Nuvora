import { Stack } from 'expo-router';
import { usePreventScreenCapture } from 'expo-screen-capture';
import { StatusBar } from 'expo-status-bar';
import { Lock } from '../screens/Lock';
import { Pair } from '../screens/Pair';
import { SessionProvider, useSession } from '../session';
import { Center, Spinner, useColors } from '../ui';

export default function Layout() {
  return (
    <SessionProvider>
      <StatusBar style="auto" />
      <Gate />
    </SessionProvider>
  );
}

function Gate() {
  usePreventScreenCapture(); // no screenshots, and a blank card in the app switcher
  const { phase } = useSession();
  const c = useColors();
  if (phase === 'loading') return <Center><Spinner /></Center>;
  if (phase === 'unpaired') return <Pair />;
  // The screens only exist while unlocked, so no link or back button can get past the lock.
  if (phase === 'locked') return <Lock />;
  return (
    <Stack
      screenOptions={{
        headerStyle: { backgroundColor: c.card },
        headerTintColor: c.text,
        contentStyle: { backgroundColor: c.bg },
      }}
    >
      <Stack.Screen name="index" options={{ title: 'Nuvora' }} />
      <Stack.Screen name="folder" options={{ title: '' }} />
      <Stack.Screen name="offline" options={{ title: 'Offline files' }} />
      <Stack.Screen name="settings" options={{ title: 'Settings' }} />
      <Stack.Screen
        name="view"
        options={{
          headerStyle: { backgroundColor: '#000' },
          headerTintColor: '#fff',
          contentStyle: { backgroundColor: '#000' },
        }}
      />
    </Stack>
  );
}
