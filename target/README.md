# Target

The target files live in [`../third_party/`](../third_party/README.md) so they
can be distributed outside Git. Download them from the MEGA folder linked
there, or use the copy already in a local checkout.

- **`iocbios2.sys`** is the 38,688-byte driver, PE FileVersion 6.5.4.1,
  SHA-256 `76a302042b11193b7692ee36071f5dc345b62c744e586970d6c3cdb9b1f1e666`.
- **`iocbios2.c`** is the annotated decompilation used for the static work.
- **`iocbios2.sys.i64`** is the IDA database.
- **`ntoskrnl_10.0.19041.1_x64.exe`** is the reference kernel image used to
  pull RVAs and check bytes. It is named `.exe` in the source package; it is
  the kernel PE.

Check them from the repo root with:

```sh
(cd third_party && shasum -a 256 -c SHA256SUMS)
```

Modern Windows gets a re-signed 38,064-byte copy whose code is byte-identical.
It has the same RVAs, IOCTLs, and bugs. Both copies share the PE Authenticode
hash `BDEB36624C662507A8ECBF7B938B2732CC07244404169600D898326E0A39AE07`. The
details are in
[`../research/agents/23-variant-diff/findings.md`](../research/agents/23-variant-diff/findings.md).
