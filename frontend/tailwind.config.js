/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: { 950: "#080d19", 900: "#0c1324", 800: "#111a30", 700: "#18233f", 600: "#223052" },
        line: "#233253",
        accent: { DEFAULT: "#3b82f6", soft: "#1d3a6e" },
        sev: { high: "#ef4444", medium: "#f59e0b", low: "#22c55e", info: "#64748b" },
      },
      fontFamily: { sans: ["Inter", "ui-sans-serif", "system-ui", "Segoe UI", "sans-serif"], mono: ["ui-monospace", "Cascadia Mono", "Consolas", "monospace"] },
    },
  },
  plugins: [],
};
