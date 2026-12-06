import { defineConfig } from "tsup";

export default defineConfig({
  entry: { index: "src/index.ts", next: "src/next.ts", express: "src/express.ts", nest: "src/nest.ts" },
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "es2022",
  external: ["next", "next/headers", "next/navigation", "@nestjs/common", "jose"],
  splitting: true,
});
