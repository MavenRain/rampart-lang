// Runs entries of a langc Wasm module and prints each result as `langc eval`
// does: a number, or `trap` when the module traps.
// Usage: node test/run-wasm.mjs [--wasmtime] FILE NAME [ARGS...]
//        node test/run-wasm.mjs [--wasmtime] FILE -   (one call per stdin line)
// Host-form tokens (S13, Q-S13-2 (a), Q-S13-5 (a)):
//   at:B:W0,W1,...  write u64 words at linear memory byte B before calling NAME
//   out:N           host-form entry: print status then N flat u64 words at byte 0 (when status = 0)
//   mem:B:N         also print N u64 words at byte B (when status = 0)
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

const rawArgs = process.argv.slice(2);
const viaWasmtime = rawArgs[0] === "--wasmtime";
const [file, name, ...restArgs] = viaWasmtime ? rawArgs.slice(1) : rawArgs;
if (file === undefined || name === undefined) {
  process.stderr.write("usage: node test/run-wasm.mjs [--wasmtime] FILE NAME [ARGS...] | FILE -\n");
  process.exit(2);
}

const u64 = (w) => BigInt.asUintN(64, BigInt(w));
const s64 = (w) => BigInt.asIntN(64, BigInt(w)).toString();

const parseCall = ([entry, ...tokens]) => {
  const writes = [];
  const reads = [];
  const scalars = [];
  let host = false;
  for (const tok of tokens) {
    if (tok.startsWith("at:")) {
      const p = tok.split(":");
      const at = Number(p[1]);
      const vals = p[2] === "" ? [] : p[2].split(",").map((x) => u64(x));
      writes.push({ at, vals });
      host = true;
    } else if (/^out:\d+$/.test(tok)) {
      const n = Number(tok.slice(4));
      if (n > 0) reads.push({ at: 0, n });
      host = true;
    } else if (/^mem:\d+:\d+$/.test(tok)) {
      const p = tok.split(":");
      const at = Number(p[1]);
      const n = Number(p[2]);
      if (n > 0) reads.push({ at, n });
      host = true;
    } else {
      scalars.push(u64(tok));
    }
  }
  return { entry, scalars, writes, reads, host };
};

const bytes = readFileSync(file);
const mod = new WebAssembly.Module(bytes);
const calls = (
  name === "-"
    ? readFileSync(0, "utf8").split("\n").filter((line) => line !== "").map((line) => line.split(" "))
    : [[name, ...restArgs]]
).map(parseCall);

const runNode = () => {
  const instance = new WebAssembly.Instance(mod, {});
  const mem = instance.exports.memory;
  return calls.map((c) => {
    const fn = instance.exports[c.entry];
    if (typeof fn !== "function") throw new Error(`no exported entry '${c.entry}'`);
    try {
      if (c.host && mem) {
        for (const r of c.reads) new BigUint64Array(mem.buffer, r.at, r.n).fill(0n);
        for (const w of c.writes) new BigUint64Array(mem.buffer, w.at, w.vals.length).set(w.vals);
      }
      const status = u64(fn(...c.scalars));
      if (!c.host) return status.toString();
      if (status !== 0n) return status.toString();
      const out = [status];
      for (const r of c.reads) out.push(...new BigUint64Array(mem.buffer, r.at, r.n));
      return out.join(" ");
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) return "trap";
      throw e;
    }
  });
};

const runWasmtime = () => {
  const exportsList = WebAssembly.Module.exports(mod);
  const hasMem = exportsList.some((e) => e.name === "memory" && e.kind === "memory");
  const dir = mkdtempSync(join(tmpdir(), "run-wasm-"));
  try {
    const outLines = [];
    // Chunk calls so multi-value return tuples stay compact (<= 256 words).
    let idx = 0;
    let chunkNo = 0;
    while (idx < calls.length) {
      const chunk = [];
      let totalWords = 0;
      while (idx < calls.length) {
        const w = 1 + calls[idx].reads.reduce((a, r) => a + r.n, 0);
        if (chunk.length > 0 && totalWords + w > 256) break;
        chunk.push(calls[idx]);
        totalWords += w;
        idx++;
      }
      const seen = new Map();
      const imports = [];
      if (hasMem) imports.push('  (import "t1" "memory" (memory 1))');
      for (const c of chunk) {
        if (!seen.has(c.entry)) {
          const sym = `$f${seen.size}`;
          seen.set(c.entry, sym);
          const params = c.scalars.length > 0 ? ` (param${" i64".repeat(c.scalars.length)})` : "";
          imports.push(`  (import "t1" "${c.entry}" (func ${sym}${params} (result i64)))`);
        }
      }
      const body = [];
      for (const c of chunk) {
        if (c.host && hasMem) {
          for (const r of c.reads) {
            for (let k = 0; k < r.n; k++) body.push(`    (i64.store (i32.const ${r.at + 8 * k}) (i64.const 0))`);
          }
          for (const w of c.writes) {
            for (let k = 0; k < w.vals.length; k++) {
              body.push(`    (i64.store (i32.const ${w.at + 8 * k}) (i64.const ${s64(w.vals[k])}))`);
            }
          }
        }
        const args = c.scalars.map((v) => ` (i64.const ${s64(v)})`).join("");
        body.push(`    (call ${seen.get(c.entry)}${args})`);
        for (const r of c.reads) {
          for (let k = 0; k < r.n; k++) body.push(`    (i64.load (i32.const ${r.at + 8 * k}))`);
        }
      }
      const wat = `(module\n${imports.join("\n")}\n  (func (export "run") (result${" i64".repeat(totalWords)})\n${body.join("\n")})\n)\n`;
      const src = join(dir, `drive${chunkNo}.wat`);
      const wasm = join(dir, `drive${chunkNo}.wasm`);
      chunkNo++;
      writeFileSync(src, wat);
      const w2w = spawnSync("wat2wasm", [src, "-o", wasm], { encoding: "utf8" });
      if (w2w.status !== 0) throw new Error(`wat2wasm: ${w2w.stderr}`);
      const res = spawnSync("wasmtime", ["run", "--preload", `t1=${file}`, "--invoke", "run", wasm], {
        encoding: "utf8",
      });
      if (res.status !== 0) {
        if (/trap/.test(res.stderr)) {
          for (let k = 0; k < chunk.length; k++) outLines.push("trap");
          continue;
        }
        throw new Error(`wasmtime exit ${res.status}: ${res.stderr.split("\n")[0]}`);
      }
      const vals = res.stdout.split("\n").filter((l) => l !== "").map((l) => u64(l));
      let pos = 0;
      for (const c of chunk) {
        const status = vals[pos++];
        const nRead = c.reads.reduce((a, r) => a + r.n, 0);
        const rvals = vals.slice(pos, pos + nRead);
        pos += nRead;
        if (!c.host || status !== 0n) outLines.push(status.toString());
        else outLines.push([status, ...rvals].join(" "));
      }
    }
    return outLines;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
};

const lines = viaWasmtime ? runWasmtime() : runNode();
process.stdout.write(lines.map((l) => l + "\n").join(""));
