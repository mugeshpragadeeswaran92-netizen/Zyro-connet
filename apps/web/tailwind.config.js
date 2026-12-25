/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: 'class',
  content: ['./src/**/*.{js,ts,jsx,tsx,mdx}'],
  theme: {
    extend: {
      colors: {
        zyro: {
          electric: '#00A3FF',
          cyan: '#00D4FF',
          navy: '#040B1A',
          surface: '#0A162E',
          elevated: '#102040',
          border: '#1A315A',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
      },
    },
  },
  plugins: [],
};
