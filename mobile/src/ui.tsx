/** Shared look: colours for light and dark mode, text, buttons and list rows. */
import type { ReactNode } from 'react';
import { ActivityIndicator, Pressable, StyleSheet, Text, View, useColorScheme, type TextStyle } from 'react-native';

const light = {
  bg: '#f8fafa', card: '#ffffff', text: '#12211f', muted: '#5b6b69', line: '#dfe7e6',
  accent: '#0f766e', danger: '#b91c1c', warn: '#fef3c7', warnText: '#7c4a03',
};
const dark: typeof light = {
  bg: '#0d1514', card: '#16211f', text: '#e8f0ef', muted: '#93a5a2', line: '#26332f',
  accent: '#2dd4bf', danger: '#f87171', warn: '#3a2c0a', warnText: '#fcd34d',
};

export const useColors = () => (useColorScheme() === 'dark' ? dark : light);

type TProps = { children: ReactNode; muted?: boolean; size?: number; style?: TextStyle };

export function T({ children, muted, size = 16, style }: TProps) {
  const c = useColors();
  return <Text style={[{ color: muted ? c.muted : c.text, fontSize: size }, style]}>{children}</Text>;
}

type ButtonProps = { title: string; onPress: () => void; kind?: 'primary' | 'plain' | 'danger'; disabled?: boolean };

export function Button({ title, onPress, kind = 'primary', disabled }: ButtonProps) {
  const c = useColors();
  const primary = kind === 'primary';
  const color = primary ? c.bg : kind === 'danger' ? c.danger : c.text;
  return (
    <Pressable
      accessibilityRole="button"
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => [
        s.button,
        {
          backgroundColor: primary ? c.accent : 'transparent',
          borderColor: kind === 'danger' ? c.danger : primary ? c.accent : c.line,
          opacity: disabled ? 0.5 : pressed ? 0.7 : 1,
        },
      ]}
    >
      <Text style={{ color, fontSize: 16, fontWeight: '600' }}>{title}</Text>
    </Pressable>
  );
}

type RowProps = {
  left?: ReactNode;
  title: string;
  detail?: string;
  right?: ReactNode;
  onPress?: () => void;
  onLongPress?: () => void;
};

export function Row({ left, title, detail, right, onPress, onLongPress }: RowProps) {
  const c = useColors();
  return (
    <Pressable
      onPress={onPress}
      onLongPress={onLongPress}
      style={({ pressed }) => [s.row, { borderColor: c.line, backgroundColor: pressed ? c.line : c.card }]}
    >
      {left}
      <View style={{ flex: 1 }}>
        <Text numberOfLines={1} style={{ color: c.text, fontSize: 16 }}>{title}</Text>
        {detail ? <Text numberOfLines={1} style={{ color: c.muted, fontSize: 13 }}>{detail}</Text> : null}
      </View>
      {right}
    </Pressable>
  );
}

type BannerProps = { children: ReactNode; action?: string; onAction?: () => void };

export function Banner({ children, action, onAction }: BannerProps) {
  const c = useColors();
  return (
    <View style={[s.banner, { backgroundColor: c.warn }]}>
      <Text style={{ color: c.warnText, flex: 1 }}>{children}</Text>
      {action ? (
        <Pressable accessibilityRole="button" onPress={onAction} hitSlop={12}>
          <Text style={{ color: c.warnText, fontWeight: '700' }}>{action}</Text>
        </Pressable>
      ) : null}
    </View>
  );
}

export function Center({ children }: { children: ReactNode }) {
  const c = useColors();
  return <View style={[s.center, { backgroundColor: c.bg }]}>{children}</View>;
}

export function Spinner() {
  return <ActivityIndicator size="large" color={useColors().accent} />;
}

const s = StyleSheet.create({
  button: {
    minHeight: 48, paddingHorizontal: 20, borderRadius: 10, borderWidth: 1,
    alignItems: 'center', justifyContent: 'center',
  },
  row: {
    minHeight: 60, flexDirection: 'row', alignItems: 'center', gap: 12,
    paddingHorizontal: 16, paddingVertical: 8, borderBottomWidth: StyleSheet.hairlineWidth,
  },
  banner: { flexDirection: 'row', gap: 12, padding: 12, alignItems: 'center' },
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 16, padding: 24 },
});
