# ecu-hex-tools

**Developer / المطوّر: Zeraig Amine** — License: MIT

Convert and verify **BIN / Intel HEX / Motorola S-record** files for ECU
firmware. Python 3, standard library only, no network access.

تحويل والتحقق بين ملفات **BIN وIntel HEX وS-record** الخاصة بملفات ECU.
يعمل بـ Python 3 والمكتبة القياسية فقط، دون أي اتصال بالشبكة.

## Safety / الأمان

- The input (original) file is **never modified**; output always goes to a
  new file. Overwriting an existing output requires explicit `--force`, and
  writing over the input itself is refused even with `--force`.
- Input is limited to 128 MiB and output/address span to 256 MiB.
- Every HEX/SREC record checksum is verified; errors carry line numbers.
  Overlapping segments are rejected; gaps are reported and filled on BIN
  output (default fill `0xFF`, adjustable with `--fill`).

- ملف الأصل **لا يُعدَّل أبداً**؛ الإخراج دائماً لملف جديد، والكتابة فوق
  ملف موجود تتطلب `--force` صراحة، والكتابة فوق ملف الإدخال نفسه مرفوضة
  حتى مع `--force`.
- حد الإدخال 128 MiB وحد الإخراج/نطاق العناوين 256 MiB.
- يُتحقق من checksum كل سجل مع أرقام الأسطر عند الخطأ، وتُرفض التداخلات،
  وتُملأ الفجوات عند الإخراج إلى BIN (افتراضياً `0xFF`).

## Features / الميزات

- Intel HEX: records `00` data, `01` EOF, `02` extended segment,
  `03` start segment, `04` extended linear, `05` start linear.
- S-record: `S0` header, `S1/S2/S3` data, `S5/S6` record count,
  `S7/S8/S9` termination; address size auto-selected (S1/S2/S3) or forced.
- `verify`: record count, address range, segments, gaps, checksum errors
  with line numbers. Exit code `0` = OK, `1` = errors.
- `compare`: any mix of BIN/HEX/SREC; differing byte count, bytes only in
  A/B, match percentage, differing ranges (display limited by
  `--max-ranges`, default 20). Exit code `0` = identical, `1` = different.

## Usage / الاستعمال

```text
python ecu_hex_tools.py hex2bin  fw.hex  fw.bin  --base 0x08000000 --fill 0xFF
python ecu_hex_tools.py srec2bin fw.srec fw.bin  --base 0x08000000
python ecu_hex_tools.py bin2hex  fw.bin  fw.hex  --base 0x08000000 --record-size 32
python ecu_hex_tools.py bin2srec fw.bin  fw.srec --base 0x08000000 --record-size 16
python ecu_hex_tools.py verify   fw.hex
python ecu_hex_tools.py compare  fw.bin fw.hex --base-a 0x08000000
```

On Windows, `ecu-hex-tools.bat` forwards all arguments to the Python tool:
`ecu-hex-tools.bat verify fw.hex`

Addresses accept decimal or `0x`-prefixed hex. For `hex2bin`/`srec2bin`,
`--base` defaults to the lowest data address; data below `--base` is an
error. For BIN inputs to `verify`/`compare`, `--base` / `--base-a` /
`--base-b` set the BIN load address, and `--format` can force
`bin`/`hex`/`srec` instead of auto-detection by extension/content.

## Tested example / مثال مجرّب فعلياً

Run against a generated 512-byte `fw.bin`; real output:

```text
$ python ecu_hex_tools.py --version
ecu-hex-tools 1.0.0 by Zeraig Amine
$ python ecu_hex_tools.py bin2hex fw.bin fw.hex --base 0x08000000 --record-size 32
Wrote fw.hex (512 data bytes, base 0x08000000)
$ python ecu_hex_tools.py verify fw.hex
File: fw.hex
Format: hex
Records: 18 (data records: 16)
Data bytes: 512
Segments: 1
Address range: 0x08000000 - 0x080001FF
Gaps: 0
Errors: 0
Result: OK
$ python ecu_hex_tools.py bin2srec fw.bin fw.srec --base 0x08000000
Wrote fw.srec (512 data bytes, base 0x08000000)
$ python ecu_hex_tools.py hex2bin fw.hex fw_back.bin --base 0x08000000
Wrote 512 bytes to fw_back.bin (base 0x08000000, fill 0xFF)
$ python ecu_hex_tools.py compare fw.bin fw.hex --base-a 0x08000000
A: fw.bin
B: fw.hex
Compared bytes (union of addresses): 512
Matching bytes: 512
Differing bytes: 0
Bytes only in A: 0
Bytes only in B: 0
Match: 100.00%
Result: IDENTICAL
```

The round-tripped `fw_back.bin` was byte-identical to `fw.bin`
(verified with `cmp`).

## Tests / الاختبارات

```text
python -m unittest discover -s tests -v
```

24 tests cover BIN→HEX→BIN and BIN→SREC→BIN round trips, 64 KiB boundary
crossing with extended linear address records, S1/S2/S3 selection, bad
checksums detected with line numbers, missing EOF, S5 count mismatch,
gap filling (default and custom), base-address rules, overlap detection,
compare (identical, differing ranges, sparse, display limit), refusal to
overwrite existing output / the input file, and CLI verify/compare.

## Layout / البنية

```text
ecu_hex_tools.py            main tool (library + CLI)
ecu-hex-tools.bat           Windows launcher
tests/test_ecu_hex_tools.py unittest suite
README.md  LICENSE  .gitignore
```
