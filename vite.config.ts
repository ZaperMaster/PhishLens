import { defineConfig } from 'vitest/config';

export default defineConfig({
  // Se publica en zapermaster.github.io/PhishLens
  base: '/PhishLens/',
  test: {
    include: ['tests/**/*.test.ts'],
    environment: 'node',
  },
});
