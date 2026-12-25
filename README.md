# sigfault

A pre-authentication memory write exploit in two PlayStation 3 loaders, firmware 3.6.0 to 3.6.5. `check_sce_header` tests that `metadata_offset + 128` fits inside its buffer, in 32-bit arithmetic, without ever bounding `metadata_offset`.

- Writeup: https://sage.derg.lol/2026/sigfault/
- Decompiled loaders this was read out of: [lv0pen](https://github.com/sagemono/lv0pen)
- The lv1 access it needs on a retail console: [Frameshift](https://github.com/sagemono/Frameshift)
- What each file does, what you have to supply, how to build it: [BUILD.md](BUILD.md)

## Read this first

On a 3.6.6 or later console nothing happens: `check_sce_header` refuses the header, the loader returns 32, zeroes the bottom of local store and stops. Nothing outside that SPE is touched on any path, and nothing is written to flash or storage.

On a vulnerable console whose geometry differs from the 3.65 build these constants come from, the hijacked return goes somewhere wrong: an invalid-instruction halt, a stray stop, or a hang. Whatever drives it needs a timeout and a way to reset that SPE.

The key it brings back is that console's own. It is not a universal secret and it signs nothing for anybody else's machine.

## Layout

```
offline/    runs on your machine, needs no console
probe/      runs on the PS3, needs lv1 peek and poke already installed
erkdump/    the plumbing probe/ calls into
```

The decrypted loader body is not in this repository and will not be: it is encrypted with a key specific to one console.

Some of this carries the shittest code I've ever written, it was rushed for a christmas release. Sorry.

## Credits

The chain that produced a readable metldr.2 in the first place is none of this repository's work. It is in the writeup's credits, and it starts with the people who decapped the die.

flatz, for the [EID root key dumper](https://github.com/Joonie86/erk_dumper) the probe's reader offset comes from, and Evilnat, whose [xai_plugin](https://github.com/xXEvilnatXx/xai_plugin) port of it is what `erkdump/evilnat/` is.

[scetool](https://github.com/naehrwert/scetool) by naehrwert, [anergistic](https://github.com/psfree/anergistic) by fail0verflow, and psdevwiki's [SPU Isolated Loader](https://www.psdevwiki.com/ps3/SPU_Isolated_Loader) pages.

## License

GPL-3.0. See `LICENSE`.
