# unkernel.dev workbench — aarch64 Linux as the reverse-engineering host

[unkernel.dev](https://unkernel.dev/) runs a **real Linux kernel compiled to WebAssembly**
with unmodified aarch64 user space (Alpine/Debian) inside Node or a browser. It is used here
as the native aarch64 host for `libcdssdk.so`: rizin, binutils and gdb on a real kernel, with
the repository mounted at `/work`, without depending on the host machine's toolchain.

```bash
cd tools/unkernel
npm install                      # unkernel SDK (kernel wasm + loader)
node re.mjs setup                # boot Alpine, install tools, write restored/disasm/*.txt
node re.mjs disasm               # re-run only the disassembly batch
node re.mjs rizin "s 0x1617fc; pdf"   # ad-hoc
node re.mjs run "uname -a"            # ad-hoc shell in the guest
```

The Alpine image (`alpine.erofs`, ~4 MB) is a separate download; point `UNK_IMAGE` at it:

```bash
curl -L -o /tmp/alpine.erofs \
  https://github.com/pithings/unkernel/releases/download/v0.3.0-261202-b033dc7/alpine.erofs
```

## What the guest provides (observed)

```
$ uname -a
Linux unkernel 7.3.4+ #c7a405545d92 … aarch64 Linux
$ r2 -v | head -1
radare2 6.1.6 +0 abi:107 @ linux-arm_64
$ readelf --version | head -1
GNU readelf (GNU Binutils) 2.45.1
$ python3 -V
Python 3.14.10
$ gdb --version | head -1
GNU gdb (GDB) 16.3
```

Network is the host's sockets (`directBackend()`), so `apk update` / `apk add` work; the
Alpine `community` repo has radare2 (`main` alone has binutils, gdb, python3).

## Why it matters for this target

`libcdssdk.so` is an Android/bionic aarch64 ELF. Two things follow:

* it does **not** load on musl/glibc directly — `__android_log_print`, `__system_property_get`,
  bionic TLS slots and `DT_NEEDED libc.so` all fail. You need a bionic shim, or the Android
  linker (`linker64` + `/system/lib64`) running on a real aarch64 Linux kernel — which is
  exactly what unkernel gives you;
* static tools must decode aarch64 with OLLVM jump-table dispatch. Running them natively on
  aarch64 avoids any cross-architecture guessing in the listings, and gdb can single-step the
  real code without Frida or an emulator.

The listings this workbench produced are kept in [`restored/disasm`](../../restored/disasm)
(`enc-helpers`, `enc-smax`, `enc-gather`, `enc-prefix-rounds`, `enc-tail-dispatch`,
`enc-pass4`). They are inputs to the reconstruction in
[`restored/ALGORITHM.md`](../../restored/ALGORITHM.md); the byte-level behaviour itself is
measured with the Unicorn harness in `crawler/frida_signer/enc_oracle`.
