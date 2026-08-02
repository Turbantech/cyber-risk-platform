/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        ink: "#0F1419",
        surface: "#161C24",
        line: "#2A323C",
        ink2: "#E4E7EB",
        muted: "#8B94A3",
        signal: "#3ECFCF",
        risk: {
          critical: "#F87171",
          high: "#FBBF24",
          medium: "#FDE68A",
          low: "#A7F3D0",
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "sans-serif"],
        mono: ['"IBM Plex Mono"', "monospace"],
      },
    },
  },
  plugins: [],
}
