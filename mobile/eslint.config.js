// https://docs.expo.dev/guides/using-eslint/
const { defineConfig } = require('eslint/config');
const expoConfig = require('eslint-config-expo/flat');

module.exports = defineConfig([
  expoConfig,
  { ignores: ['dist/*', '.expo/*'] },
  {
    rules: {
      // Performance advice. Screens here load their data, or ask for the fingerprint, when they open.
      'react-hooks/set-state-in-effect': 'off',
    },
  },
]);
