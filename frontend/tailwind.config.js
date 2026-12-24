/** @type {import('tailwindcss').Config} */
const token = (name) => `rgb(var(--${name}) / <alpha-value>)`

export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      // Values live in src/index.css, one set per theme
      colors: Object.fromEntries(
        ['page', 'surface', 'raised', 'line', 'ink', 'muted', 'accent', 'link'].map((name) => [name, token(name)]),
      ),
      fontFamily: { mono: ['ui-monospace', 'Cascadia Mono', 'Consolas', 'monospace'] },
    },
  },
  plugins: [],
}
