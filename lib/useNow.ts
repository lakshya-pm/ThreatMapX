'use client';

import { useSyncExternalStore } from 'react';

const subscribe = (callback: () => void) => {
  const timer = setInterval(callback, 15_000);
  return () => clearInterval(timer);
};
/** Current time in seconds, in 15 second steps. */
export const useNow = () => useSyncExternalStore(subscribe, () => Math.floor(Date.now() / 15_000) * 15, () => 0);
