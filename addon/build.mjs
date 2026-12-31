import { build } from "esbuild";
await build({ entryPoints: ["src/popup.js"], bundle: true, outfile: "extension/popup.js", format: "iife", target: "firefox130" });
