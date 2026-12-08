// unkernel.dev workbench: a real aarch64 Linux (Alpine) used as the reverse-engineering
// host for libcdssdk.so — native aarch64 rizin/binutils/gdb on a real kernel, with the
// repository mounted at /work.
//
//   node re.mjs setup                      # boot + install tooling
//   node re.mjs disasm                     # write restored/disasm/*.txt from native rizin
//   node re.mjs rizin "s 0x1617fc; pdf"    # ad-hoc command
//   node re.mjs run "uname -a"             # ad-hoc shell
import { createKernel, nodeFs, directBackend } from "unkernel";
import path from "node:path";
import fs from "node:fs";

const REPO = path.resolve(import.meta.dirname, "../..");
const SO = "/work/crawler/frida_signer/enc_oracle/libs_all/lib/arm64-v8a/libcdssdk.so";
const [cmd, a1] = process.argv.slice(2);

const vm = await createKernel({
  distro: process.env.UNK_IMAGE || "/tmp/alpine.erofs",
  net: directBackend(),
});
vm.onOutput(() => {}); // quiet: the kernel log is not the result

let r2 = "r2"; // radare2 (community repo)
async function run(argv, opts = {}) {
  let r, last;
  for (let i = 0; i < 60; i++) {
    try {
      return await vm.exec(argv[0], argv.slice(1), { user: "root", timeout: 900, ...opts });
    } catch (e) {
      last = e;
      if (e.code !== "ETIMEDOUT") throw e;
      await new Promise((r) => setTimeout(r, 250));
    }
  }
  throw last;
}
async function sh(s) {
  return run(["sh", "-c", s]);
}
function show(r, label) {
  if (r.stdout.trim()) console.log(r.stdout.trimEnd());
  if (r.stderr.trim()) console.error("[" + label + " stderr]", r.stderr.trimEnd());
}

console.log("[*] Alpine aarch64:", (await run(["uname", "-sm"])).stdout.trim());
await vm.mount("/work", nodeFs(REPO));
await sh("grep -q community /etc/apk/repositories || echo https://dl-cdn.alpinelinux.org/alpine/v3.24/community >> /etc/apk/repositories");
await sh("apk update >/dev/null 2>&1; apk add --no-cache radare2 binutils python3 gdb file >/dev/null 2>&1");
const ver = await sh("r2 -v | head -1; readelf --version | head -1; python3 -V; gdb --version | head -1");
console.log("[*] guest tools:\n" + ver.stdout.trim());

const JOBS = {
  "enc-helpers": `s 0x1617fc; pd 90`,
  "enc-smax": `s 0x1618d4; pd 12`,
  "enc-gather": `s 0x1603c0; pd 40`,
  "enc-prefix-rounds": `s 0x15e860; pd 120`,
  "enc-tail-dispatch": `s 0x161dc0; pd 60`,
  "enc-pass4": `s 0x162b9c; pd 70`,
};

if (cmd === "disasm" || cmd === "setup") {
  await sh("mkdir -p /work/restored/disasm");
  for (const [name, script] of Object.entries(JOBS)) {
    const r = await sh(`${r2} -q -e scr.color=0 -c '${script}' ${SO}`);
    fs.mkdirSync(path.join(REPO, "restored/disasm"), { recursive: true });
    fs.writeFileSync(path.join(REPO, `restored/disasm/${name}.txt`), r.stdout);
    console.log(`[*] wrote restored/disasm/${name}.txt (${r.stdout.split("\n").length} lines)`);
  }
} else if (cmd === "rizin") {
  show(await sh(`${r2} -q -e scr.color=0 -c '${a1}' ${SO}`), "rizin");
} else if (cmd === "run") {
  show(await sh(a1), "run");
}

await sh("poweroff");
await vm.exited;
