# Building

## What is here

```
offline/    runs on your machine, needs no console
probe/      runs on the PS3, needs lv1 peek and poke already installed
erkdump/    the plumbing probe/ calls into
```

| `offline/` | |
|---|---|
| `wrap_search.c` | picks `data_len` and searches CTR initial values for one whose keystream block lands the payload's address on `aes_ctr`'s return slot. x86-64, AES-NI, pthreads. `--selftest` checks its AES against FIPS-197 |
| `wrap_header.py` | assembles the header and checks it the other way round, with an independent pure-Python AES: `check_sce_header` in 32 bits over the assembled bytes, the re-read, then the walk group by group with the round keys modified as the walk leaves them. It writes the header only if the return slot comes out as the payload's address |
| `metldr2_payload.S` | the eleven instructions the header carries in. Copies the per-console block plus the version word from `.rodata` into the shared window and stops with 0x36D2 |
| `lv0ldr2_payload.S` | the same for `lv0ldr.2`, copying that loader's banner instead, since it holds no key |
| `*_header.bin`, `*_payload.bin` | as built for 3.65. The metldr.2 pair is what ran |

| `probe/` | |
|---|---|
| `probe_common.h` | everything the two probes share: the hypercall route, the tty and screen writers, the USB key writer, and finding the SPE by signature |
| `probe_metldr2.c` | drives a metldr.2 isolation load with the crafted header and reads the window back. This is the program behind the capture in the writeup |
| `probe_lv0ldr2.c` | the `lv0ldr.2` counterpart, never run on a console |
| `metldr2_header.inc`, `lv0ldr2_header.inc` | the header blobs, generated from the `.bin` files, each recording the sha256 of the one it came from |
| `screen.c`, `screen.h` | the on-screen result display, so a run reports on the TV with no debug channel attached |

Both offline tools take the target as a switch rather than existing twice: `-DLV0LDR2` compiling the search, `--lv0ldr2` on the assembler. The two targets differ only in frame sizes, `g_part_area`, the old link register, the body length and where the header key and IV sit.

`erkdump/` is the lv1 peek and poke route, the hypercall helpers, the tty writers and the USB key writer. `erkdump/evilnat/` is Evilnat's xai_plugin port of flatz's EID root key dumper. `probe_common.h` renames its `main` to `erkdump_main` and never calls it, so no part of the dumper runs during a probe.

## What you have to supply

The decrypted loader body. It is not in this repository and will not be: it is encrypted with a key specific to one console. The tools read exactly two things out of it, the header key and the header IV, and print nothing derived from them.

`wrap_search.c` wants metldr.2's image as loaded at local store 0x400, which is 63712 bytes, or lv0ldr.2's, which is 196528.

## Offline

```
cd offline
cc -O3 -maes -pthread -o search_metldr2 wrap_search.c
./search_metldr2 --selftest
./search_metldr2 <metldr2 body> [threads]
python3 wrap_header.py <metldr2 body> <search output> metldr2_payload.bin <out header>
spu-lv2-as -o metldr2_payload.o metldr2_payload.S
spu-lv2-objcopy -O binary metldr2_payload.o metldr2_payload.bin
```

`-DLV0LDR2` on the search and `--lv0ldr2` on the assembler build the `lv0ldr.2` target instead. The payload assembler is SDK420 binutils.

## Console side

This is the build that was run on the 3.65 console:

```
SCREEN=1 SRC=probe/probe_metldr2.c ./build.sh
```

`build.sh` wants the Cell SDK PPU toolchain, a built `scetool` with its keyset directory, and the win32 SDK's `ps3ppuld.exe`, which it runs under wine. Paths are at the top of the script and the environment overrides them. It stops at a signed APP self; installable packages are attached to the releases, and [ps3py](https://github.com/HACKERCHANNEL/PS3Py) is the reference for that part.

Switches:

| | |
|---|---|
| `SRC=probe/probe_lv0ldr2.c` | builds the `lv0ldr.2` target |
| `SCREEN=1` | puts the result on the TV |
| `-DHARNESS=1` | substitutes an all-zero request, so the driver can be validated on a metldr v1 console with no exploit involved |
| `-DFORCE=1` | drives a container the generation check rejected |
| `-DDIAG=1` | the read-only table dump |

lv1 peek and poke have to be live at hypercalls 182 and 183 before any of this, which is what [Frameshift](https://github.com/sagemono/Frameshift) installs. The probe does not get them for you.
