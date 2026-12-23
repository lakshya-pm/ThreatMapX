import type { Config } from 'tailwindcss';

const config: Config = {
  content: ['./components/**/*.{ts,tsx}', './app/**/*.{ts,tsx}', './lib/**/*.ts'],
  theme: {
    extend: {
      fontFamily: { sans: ['var(--font-sans)', 'sans-serif'], mono: ['var(--font-mono)', 'monospace'] },
      colors: {
        ground: '#06080d', panel: '#0b0f16', raised: '#131925', line: '#222b3a',
        ink: '#e6eaf1', muted: '#98a3b5', accent: '#ff8a3d', good: '#4cc38a', bad: '#ff7a78',
      },
    },
  },
  plugins: [],
};
export default config;
