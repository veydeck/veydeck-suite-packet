import { readFileSync } from "node:fs";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

// https://vite.dev/config/
export default defineConfig({
  base: "./",
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
      react: path.resolve(__dirname, "./node_modules/react"),
      "react-dom": path.resolve(__dirname, "./node_modules/react-dom"),
    },
  },
  server: {
    host: "127.0.0.1",
    proxy: {
      "/api": {
        target: "https://127.0.0.1:8080",
        changeOrigin: true,
        // 本地调试使用受信的回环证书，仅由 Vite 服务端读取测试令牌。
        headers: process.env.VEYDECK_DEV_ENTRY_TOKEN_FILE
          ? { "X-Veydeck-Entry-Token": readFileSync(process.env.VEYDECK_DEV_ENTRY_TOKEN_FILE, "utf8").trim() }
          : undefined,
      },
    },
  },
  build: {
    rolldownOptions: {
      output: {
        strictExecutionOrder: true,
        codeSplitting: {
          groups: [
            {
              name: "vendor-echarts",
              test: /node_modules[\\/]echarts[\\/]/,
              maxSize: 500 * 1024,
              priority: 30,
            },
          ],
        },
      },
    },
  },
});
