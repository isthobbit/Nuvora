/** What the viewer shows. Kept in memory rather than in the route, which only holds a position. */
import { router } from 'expo-router';
import type { Entry } from './lib/core';
import type { OfflineItem } from './lib/offline';

export type ViewItem = { rootId: number; rootName: string; path: string; entry: Entry; saved?: OfflineItem };

let items: ViewItem[] = [];
export const viewerItems = () => items;

export function openViewer(list: ViewItem[], index: number): void {
  items = list;
  router.push({ pathname: '/view', params: { index } });
}
