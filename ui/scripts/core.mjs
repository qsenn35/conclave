// Builds the Rust core (../core) to wasm and its JS bindings, into src/core/pkg.
//   node scripts/core.mjs          release build, optimised with wasm-opt when it's installed
//   node scripts/core.mjs --dev    the same, without wasm-opt, for a quicker start
// Needs the wasm32-unknown-unknown target and wasm-bindgen-cli at the version in Cargo.lock:
//   rustup target add wasm32-unknown-unknown
//   cargo install wasm-bindgen-cli --version <version>
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const out = resolve(import.meta.dirname, "../src/core/pkg");
const dev = process.argv.includes("--dev");
const run = (cmd, args, env) => execFileSync(cmd, args, { cwd: root, stdio: "inherit", env: { ...process.env, ...env } });

// The getrandom setting it needs is in ../.cargo/config.toml.
run("cargo", ["build", "-p", "conclave-core", "--target", "wasm32-unknown-unknown", "--profile", "wasm"]);

const lock = readFileSync(join(root, "Cargo.lock"), "utf8");
const version = lock.match(/name = "wasm-bindgen"\nversion = "([^"]+)"/)?.[1];
const cached = join(process.env.LOCALAPPDATA ?? "", "trunkrs/trunk/cache", `wasm-bindgen-${version}`, "wasm-bindgen.exe");
const bindgen = process.env.WASM_BINDGEN ?? (existsSync(cached) ? cached : "wasm-bindgen");
const wasm = join(root, "target/wasm32-unknown-unknown/wasm/conclave_core.wasm");
run(bindgen, [wasm, "--target", "web", "--out-dir", out, "--out-name", "core"]);

if (!dev) {
  // binaryen's wasm-opt, from devDependencies (a Node script, so it runs anywhere Node does).
  const wasmOpt = resolve(import.meta.dirname, "../node_modules/binaryen/bin/wasm-opt");
  const file = join(out, "core_bg.wasm");
  const features = ["--enable-bulk-memory", "--enable-nontrapping-float-to-int", "--enable-sign-ext", "--enable-mutable-globals", "--enable-reference-types", "--enable-multivalue"];
  try {
    run(process.execPath, [wasmOpt, "-O3", ...features, file, "-o", file]);
  } catch {
    console.warn("wasm-opt failed or isn't installed (npm install), so the core isn't optimised further.");
  }
}
