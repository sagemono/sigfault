# sigfault

A pre-authentication memory write exploit in two PlayStation 3 loaders. `check_sce_header` tests that `metadata_offset + 128` fits inside its buffer, in 32-bit arithmetic, without ever bounding `metadata_offset`.

How it works, what it gets you, and what it does not: https://sage.derg.lol/2026/sigfault/

The decompiled loaders the bug was read out of are at [lv0pen](https://github.com/sagemono/lv0pen). The lv1 access this needs on a retail console is [Frameshift](https://github.com/sagemono/Frameshift).

## Read this first

On a 3.6.6 or later console nothing happens: `check_sce_header` refuses the header, the loader returns 32, zeroes the bottom of local store and stops. Nothing outside that SPE is touched on any path, and nothing is written to flash or storage.

On a vulnerable console whose geometry differs from the 3.65 build these constants come from, the hijacked return goes somewhere wrong. That is an invalid-instruction halt, a stray stop, or a hang, and whatever drives it needs a timeout and a way to reset that SPE.

The key it brings back is that console's own. It is not a universal secret and it signs nothing for anybody else's machine.

## What is here

```
offline/    runs on your machine, needs no console
probe/      runs on the PS3, needs lv1 peek and poke already installed
erkdump/    vendored: the plumbing probe/ calls into
```

`offline/` holds one search program and one header assembler, each covering both
loaders, plus a payload and the built artefacts per target:

| | |
|---|---|
| `wrap_search.c` | picks `data_len` and searches CTR initial values for one whose keystream block lands the payload's address on `aes_ctr`'s return slot. x86-64, AES-NI, pthreads. `--selftest` checks its AES against FIPS-197 |
| `wrap_header.py` | assembles the header and checks it the other way round, with an independent pure-Python AES: `check_sce_header` in 32 bits over the assembled bytes, the re-read, then the walk group by group with the round keys modified as the walk leaves them. It writes the header only if the return slot comes out as the payload's address |
| `metldr2_payload.S` | the eleven instructions the header carries in. Copies the per-console block plus the version word from `.rodata` into the shared window and stops with 0x36D2 |
| `lv0ldr2_payload.S` | the same for `lv0ldr.2`, copying that loader's banner instead, since it holds no key |
| `*_header.bin`, `*_payload.bin` | as built for 3.65. The metldr.2 pair is what ran |

Both tools take the target as a switch rather than existing twice: `-DLV0LDR2`
when compiling the search, `--lv0ldr2` on the assembler. The two differ only in
frame sizes, `g_part_area`, the old link register, the body length and where the
header key and IV sit.

`probe/` is the console side:

| | |
|---|---|
| `probe_common.h` | everything the two probes share: the hypercall route, the tty and screen writers, the USB key writer, and finding the SPE by signature |
| `probe_metldr2.c` | drives a metldr.2 isolation load with the crafted header and reads the window back. This is the program behind the capture in the writeup |
| `probe_lv0ldr2.c` | the `lv0ldr.2` counterpart, never run on a console |
| `metldr2_header.inc`, `lv0ldr2_header.inc` | the header blobs, generated from the `.bin` files, each recording the sha256 of the one it came from |
| `screen.c`, `screen.h` | the on-screen result display, so a run reports on the TV with no debug channel attached |

`erkdump/` is the plumbing the probe calls into, and it is the reason the tested
build is reproducible here rather than only described: the lv1 peek and poke
route, the hypercall helpers, the tty writers, and the USB key writer.
`erkdump/evilnat/` is Evilnat's xai_plugin port of flatz's EID root key dumper,
carried as it was. None of the dumper itself runs. `probe_common.h` renames
`main` to `erkdump_main` before including it and never calls it, so the only
thing taken from that code is the plumbing around it.

## What you have to supply

The decrypted loader body. It is not in this repository and will not be: it is encrypted with a key specific to one console. The tools read exactly two things out of it, the header key and the header IV, and print nothing derived from them.

`wrap_search.c` wants metldr.2's image as loaded at local store 0x400, which is 63712 bytes, or lv0ldr.2's, which is 196528.

## Build

The search and the header, offline:

```
cd offline
cc -O3 -maes -pthread -o search_metldr2 wrap_search.c
cc -O3 -maes -pthread -o search_lv0ldr2 wrap_search.c -DLV0LDR2
./search_metldr2 --selftest
./search_metldr2 <metldr2 body> [threads]
python3 wrap_header.py <metldr2 body> <search output> metldr2_payload.bin <out header>
```

Add `--lv0ldr2` to the assembler for the other target. The payload, with SDK420
binutils:

```
spu-lv2-as -o metldr2_payload.o metldr2_payload.S
spu-lv2-objcopy -O binary metldr2_payload.o metldr2_payload.bin
```

The console side, which is the build that was run on the 3.65 console:

```
SCREEN=1 OPT="-Os -ffunction-sections -fdata-sections -Wl,--gc-sections" \
  EXTRADEF="-Ierkdump -Ierkdump/shim -Ierkdump/evilnat" \
  SRC=probe/probe_metldr2.c ./build.sh
```

`SRC=probe/probe_lv0ldr2.c` builds the `lv0ldr.2` one instead. `SCREEN=1` is what puts the result on the TV, which is what a tester with no debug channel needs; without it the program runs and draws nothing.

`build.sh` wants the Cell SDK PPU toolchain, a built `scetool` with its keyset directory, and the win32 SDK's `ps3ppuld.exe`, which it runs under wine. Paths come from the top of the script and the environment overrides them. It stops at a signed APP self. Installing from the XMB needs an NPDRM signed `EBOOT.BIN` in a `.pkg`, which this repository does not automate; [ps3py](https://github.com/HACKERCHANNEL/PS3Py) is the reference for that part, and release packages are attached to the releases.

Before any of that, lv1 peek and poke have to be live at hypercalls 182 and 183, which is what Frameshift installs. The probe does not get them for you.

The probes take build-time switches: `-DHARNESS=1` substitutes an all-zero request so the driver can be validated on a metldr v1 console with no exploit involved, `-DFORCE=1` drives a container the generation check rejected, `-DDIAG=1` is the read-only table dump.

The sources carry a banner each and no further comment. What they are doing and why is in the writeup. The exception is `erkdump/`, which is left exactly as it was found.

Some of this carries the shittest code I've ever written, it was rushed for a christmas release. Sorry.

## Credits

The chain that produced a readable metldr.2 in the first place is none of this repository's work. It is in the writeup's credits, and it starts with the people who decapped the die.

flatz, for the [EID root key dumper](https://github.com/Joonie86/erk_dumper) the probe's reader offset comes from, and Evilnat, whose [xai_plugin](https://github.com/xXEvilnatXx/xai_plugin) port of it is what `erkdump/evilnat/` is.

[scetool](https://github.com/naehrwert/scetool) by naehrwert, [anergistic](https://github.com/psfree/anergistic) by fail0verflow, and psdevwiki's [SPU Isolated Loader](https://www.psdevwiki.com/ps3/SPU_Isolated_Loader) pages.

## License

GPL-3.0. See `LICENSE`.
