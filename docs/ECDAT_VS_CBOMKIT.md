# ECDAT compared with CBOMkit

Measured on 22 December 2026 with `scripts/compare_cbomkit.py`. CBOMkit is the open tool set for cryptographic
inventories that IBM Research started and gave to the Post-Quantum Cryptography Alliance.

**Result in one sentence:** on source code CBOMkit finds more than ECDAT (388 of 409 items against 335, and against
169 before ECDAT was improved with these files in view); inside compiled programs ECDAT names algorithms, which
CBOMkit does not try to do.

This is no accuracy result for either tool. There is no neutral set of files with known cryptography here, and
"found" says nothing about code neither side has thought of.

## What was compared
| | Version |
|---|---|
| CBOMkit command line (`cbomkit scan code`) | source of commit `3e05ccd`, with sonar-cryptography `c7195c0` (2.1.0) |
| CBOMkit-theia (`dir`, `image`) | 1.3.0 |
| ECDAT | first run: commit `42f7e2b`; second run: the commit that adds this file |

CBOMkit's build here reads Java, Python, Go and C#, and no C or C++: one library for C could not be downloaded in the
test environment. So **C is not compared**, and C# is not either, because ECDAT has no C# rules.

## Source code: CBOMkit's own rule tests
Its test files carry a note at the call each test is about. Counted per file and algorithm family: SHA-256 in one file
is one item. CBOMkit was given the Bouncy Castle and Nimbus libraries, which it needs to resolve Java types. **These
files favour CBOMkit**, which was developed on them. Calls without a note exist, so false alarms cannot be counted.

| Files | Items | ECDAT before | ECDAT after | CBOMkit |
|---|---|---|---|---|
| Java, platform (JCA) | 66 | 48 | 58 | 62 |
| Java, Bouncy Castle | 134 | 4 | 111 | 122 |
| Java, Nimbus (JOSE) | 12 | 0 | 12 | 12 |
| Java, across files | 1 | 0 | 0 | 1 |
| Python, `cryptography` | 58 | 35 | 43 | 58 |
| Python, PyCryptodome | 90 | 46 | 64 | 85 |
| Go, standard library | 48 | 36 | 47 | 48 |
| **All** | **409** | **169** | **335** | **388** |

* "Before" is the untouched first run. It is the fairer number of the two.
* "After" is the run with rules added **because of these misses**: Bouncy Castle's own classes, key specifications, JOSE
  names, Go hash functions passed as arguments, more of PyCryptodome. It shows that the gaps are closed, not how ECDAT
  does on unseen code. The new rules have their own test files (`tests/fixtures/ecdat_library_forms`).
* 51 of the 409 items are families ECDAT has no rule for (HMAC, CMAC, Camellia, Blowfish, X448 and others). Of the 358
  it has rules for, it found 168 before and 333 after.
* What ECDAT still misses there: algorithms written as object identifiers, SHA-512/224 and SHA-512/256, defaults that are
  nowhere in the text (PyCryptodome's `HMAC.new(key)` means MD5), hashes chosen inside a library class, and calls that
  need the type of a variable from another file. CBOMkit follows types and values through the program; ECDAT reads calls.

## Source code: ECDAT's own test files
Java, Python and Go only. **These files favour ECDAT**, and the second set was written after ECDAT had missed its forms.

| Set | Items | ECDAT | CBOMkit |
|---|---|---|---|
| `ecdat_seeded` | 12 | 12 | 9 |
| `ecdat_call_forms` | 13 | 13 | 7 |

CBOMkit missed there: Python's `hashlib` in most forms, one use of AES and of PBKDF2, one RSA call in Go. It also named
three families that are not on our list, and none is a plain mistake: SHA-512 is inside Ed25519; DES is the value a
variable has at that point, where ECDAT only says "not resolved"; AES is the value the same variable had before.

## The same calls, written in many ways
*2 January 2027, ECDAT alone.* Scanners are known to lose a call when somebody writes it differently (Ami et al., IEEE S&P 2022). `scripts/ecdat_variants.py` takes ordinary calls and writes each in many ways
that mean the same: another name for an import, a name put together from two strings, a space before the bracket, and so on. That gives 217 small files in 49 ways, and 17 more files that only look like cryptography.

| | Found | Said "not resolved" | Missed | False alarms |
|---|---|---|---|---|
| ECDAT before, on all ways | 112 of 217 | 27 | 78 | 2 of 17 |
| ECDAT now | 191 of 217 | 13 | 13 | 0 of 17 |

* **The ways were chosen here, and ECDAT was improved with them in view.** This is a regression set and says nothing about how often such code occurs. [All ways one by one](paper/generated/ecdat_variants.md).
* The "not resolved" ones are right: the algorithm is not in the file. **Still missed:** functions kept in a table (Python), a function name in brackets (C), and Go's dot import.
* **On real code the gain is small.** In 25 open-source projects (5,747 files: 5 in Go, 3 in Java, 8 Python packages with parts in C, and 9 C programs from Debian) the number of findings went from 660 to 663. Nothing was lost, and the three new ones are right. Nobody has labelled these projects, so the number of misses there is unknown.
* Real code also showed a crash in the first version of the change, and timing showed an older one: a Python file that joins about 900 strings in one call stopped the whole scan. Both are fixed and tested.
* The comparison with CBOMkit above was not repeated with this version.

## Compiled programs
Thirteen small programs and archives (some of them the same program without its symbol names) built for ECDAT's tests, whose source is known (C with OpenSSL, Go, Rust, Java).
CBOMkit-theia looks for certificates, keys and secrets and skips files above 1 MB; it reported nothing, which is
what it promises: it does not search programs for algorithms. ECDAT named the algorithms the source calls in every
program that has any, "not resolved" where the name comes from the command line, and nothing for the three without
cryptography, although one of them prints the words SHA-256 and AES.

ECDAT separates **calls** from **contains**. The Go program calls Ed25519 and SHA-256, and ECDAT also reports AES, ChaCha20
and SHA-3, because Go's runtime carries them. "Contains" is not "uses".

## A container image
One `distroless` Python image (Debian 12), read from a file.

| | CBOMkit-theia | ECDAT |
|---|---|---|
| Places with findings | 2 | 23 |
| Certificates | each of the 142 root certificates, with key and signature | the bundle once per algorithm |
| Algorithms in programs and libraries | none | in libcrypto, libssl, Python, Kerberos and others |

For an inventory of certificates CBOMkit-theia is the better tool. For the question which algorithms an image can
compute, only ECDAT gave an answer here. Nobody has checked ECDAT's 111 findings in this image one by one.

## What follows
* ECDAT is not claimed to be better than CBOMkit. What the project needs from it is the link from an algorithm to the
  evidence that depends on it (`leaktrace/inventory.py`), and that link reads CycloneDX. It has only been
  tried with ECDAT's own inventories, not with one written by CBOMkit.
* For a large Java or Python code base, run CBOMkit as well.

## Run it again
```bash
python scripts/compare_cbomkit.py --cbomkit PATH/TO/cbomkit --theirs PATH/TO/sonar-cryptography --jar bcprov.jar --jar nimbus-jose-jwt.jar
```
