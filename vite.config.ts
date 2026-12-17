import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tw from "@tailwindcss/vite";
export default defineConfig({ plugins: [react(), tw()], server: { port: 1420, strictPort: true, watch: { ignored: ["**/src-tauri/**", "**/crates/**"] } } });
