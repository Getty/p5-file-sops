# ADR 0075 — A perl with 4-byte integers is refused, not approximated

- Status: accepted
- Date: 2026-12-04
- Resolves k221
- Depends on ADR 0002 (the type comes from the scalar's public flags), ADR 0010
  and 0015 (a float is a double, written in its own shortest form), ADR 0012
  (a scalar whose halves disagree is refused), ADR 0021 and 0069 (the
  int64..uint64 window)
- **Moves no bytes on a perl with 8-byte integers.** What changes is that a
  perl with `ivsize` 4 gets no distribution and no loadable library.

## Context

A perl built on a 32-bit platform without 64-bit integers (`ivsize` 4,
`archname` `i686-linux-thread-multi` on CPAN Testers) holds an integer wider than
32 bits as an NV. There, `9223372036854775807` read by YAML::XS or
Cpanel::JSON::XS is the double 9.223372036854776e18, and it was written as
`9223372036854776000`, typed `float`, where sops writes the integer. Smoke on
such a perl: seven test files red, among them every one that pins an int64
boundary.

Two ways to make it honest were open: refuse every integer that does not fit
the IV exactly (A), or require a perl that holds int64 (B).

## The measurement

On the 4-byte-IV perl (5.40.5, `-Dusethreads`, no `use64bitint`), flags as
the parsers return them:

| literal | YAML::XS | Cpanel::JSON::XS |
|---|---|---|
| `2147483647`, `3000000000` | IV/UV, exact | IV/UV, exact |
| `3000000000.0` | NV and its text | NV |
| `9223372036854775807` | NV and its text | a bare string |

Up to 2**32-1 an integer is still an integer. Beyond it there is no integer
SV at all, and an integer literal differs from a float literal only by its
text, which ADR 0002 refuses to read. `Format::JSON`'s integer walk,
`Encrypted::integer_fits_int64`, the UV window of ADR 0021/0069, the metadata
decode of `shamir_threshold` and every int64 test are written against an IV as
wide as int64.

## Decision

**(B).** The distribution needs a perl with 64-bit integers, and says so twice:

1. The generated `Makefile.PL` starts with a check (`maint/assert-int64-capability.pl`,
   run by `[Run::AfterBuild]` in `dist.ini`): `$Config{ivsize} < 8` prints
   `OS unsupported: ...` and exits 0 before a Makefile exists. CPAN Testers
   grade that NA. The capability is checked, not a system's name.
2. `File::SOPS::Encrypted` croaks at load on such a perl, so a forced install
   or a checkout used in place fails loud instead of writing a different
   document. Every module reaches it, the other modules included.

The tests skip themselves there (`t/lib/NeedInt64.pm`, first thing in every
file) with the reason, as `t/10-integer-range.t` already did.

A wider NV (`uselongdouble`, `usequadmath`) is not affected.

## Consequences

- A 32-bit perl without 64-bit integers cannot install the distribution.
  Nothing it could have written was byte-identical to sops for an integer
  wider than 32 bits anyway; what fit was the case sops also handles.
- `perl Makefile.PL` on such a perl ends without a Makefile and with exit 0:
  `cpanm` reports the dependency as failed to configure, CPAN Testers as NA.

## Rejected alternatives

- **(A) refuse every integer that does not fit the IV exactly.** It cannot be
  done correctly: the integer and the float of the same value are one scalar
  after the parse (see the measurement). Refusing every integral NV wider than 32 bits
  refuses legitimate floats (`1e10`, `3000000000.0`), and telling them apart
  by their text is the pattern match ADR 0002 rejects. Refusing by range
  instead refuses every integer from 2**32 to 2**63, a millisecond timestamp
  among them, where sops writes `type:int`: a perl that cannot hold what
  sops holds cannot be byte-identical for it, and a library that refuses a
  third of int64 is a refusal, not a limit like ADR 0069's window. Holding
  the exact value would need Math::BigInt through every walk, a different
  distribution.
- **Refuse only at the write path.** The reads of the same file (MAC digest
  input of the sops-written document) are wrong in the same way, and the
  failure surfaces as `MAC verification failed`.

## What changes for existing callers

Callers on a perl with 8-byte integers: nothing. On a perl with 4-byte
integers there are none that could have relied on it: such a document was
silently different from the sops one for any integer wider than 32 bits.
