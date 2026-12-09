# 04HM4N container format

Version 2 · status: stable · reference implementation: `public/lib/format.js`

04HM4N is a file-sealing format for one file, one passphrase and no
infrastructure. This document is the normative description of the container.
Readers must not depend on anything that is not written here.

The file extension is `.04HM4N`. The extension is a convenience only: a reader
decides from the bytes, never from the name.

## Goals

1. **One file, one passphrase.** No key server, no account, no sidecar file.
2. **Lossless.** Opening restores the original name, MIME type and bytes.
3. **Authenticated.** Every ciphertext byte is covered by a GCM tag, and in v2
   the chunk parameters are covered as associated data.
4. **Bounded memory.** v2 is chunked, so memory use is linear in the chunk size,
   not in the file size.
5. **Honest about limits.** No recovery path, weak passphrases stay weak, the
   plaintext length is not hidden.

## Cryptography (v1 and v2)

| Role | Primitive | Parameters |
| --- | --- | --- |
| Key derivation | PBKDF2-HMAC-SHA-256 | 300,000 iterations, 16-byte random salt, 32-byte output |
| Encryption | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag |
| Randomness | platform CSPRNG | `crypto.getRandomValues` |

The iteration count is a constant of both versions. It is **not** stored in the
container, so changing it is a new format, not a compatible variation.

The passphrase is UTF-8. The format performs no normalisation, trimming or
length check; those belong to the user interface.

## Version 1 container

Version 1 has no magic bytes, no version field and no chunking. A v1 file is:

```
[ 16 B salt ][ 12 B iv ][ AES-256-GCM ciphertext || 16 B tag ]
```

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 16 | salt, random per file, PBKDF2 input |
| 16 | 12 | iv, random per file, GCM nonce |
| 28 | n + 16 | ciphertext and tag |

The plaintext that is encrypted is:

```
[ 4 B metadata length, uint32 big endian ][ UTF-8 JSON metadata ][ file bytes ]
```

The metadata object is `{"v":1,"name":string,"type":string,"size":integer}`.
`size` is informational; a v1 reader restores the bytes after the metadata and
reports their real length.

There is no associated data in v1. Salt and IV are not authenticated
separately, but changing either changes the key or the nonce, so decryption
still fails with a tag error.

Minimum length: 28 + 16 = 44 bytes.

## Version 2 container

Version 2 adds a fixed header, authenticated metadata and chunked encryption.

```
[ 34 B header ][ chunk 0 ][ chunk 1 ] ... [ chunk n-1 ]
```

### Header

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | magic: ASCII `04H2` (`0x30 0x34 0x48 0x32`) |
| 4 | 1 | version: `0x02` |
| 5 | 1 | flags: bit 0 = nameless, all other bits must be zero |
| 6 | 4 | chunk size, uint32 big endian, 64 KiB to 16 MiB |
| 10 | 16 | salt, random per file |
| 26 | 8 | nonce prefix, random per file |

Total header size: 34 bytes.

The complete 34-byte header is passed as **associated data (AAD)** to every
chunk. A reader must use the literal bytes from the file. Re-serialising a
parsed header is a conformance bug.

### Key and nonces

```
key        = PBKDF2-HMAC-SHA-256(passphrase, salt, 300000, 32 bytes)
chunk nonce = noncePrefix (8 B) || chunkIndex (uint32 big endian, 4 B)
```

Each chunk therefore has a unique 96-bit nonce, and every file has a fresh key
because the salt is fresh. The counter starts at 0.

### Plaintext stream

The bytes that are encrypted are one continuous stream:

```
[ 4 B metadata length, uint32 big endian ][ UTF-8 JSON metadata ][ file bytes ]
```

The metadata object is:

```json
{ "v": 2, "name": "note.md", "type": "text/markdown", "size": 41 }
```

* `v` is the payload version and is always `2` today.
* `name` is the original file name or `""` when the container is nameless.
* `type` is the MIME type or `""` when the container is nameless.
* `size` is the number of **file bytes only**, that is without the 4-byte length
  field and without the JSON. It must be a safe integer.

The metadata is encrypted, so a reader learns nothing about the name or type
without the passphrase. A nameless container additionally sets flag bit 0, and
readers then ignore any `name` and `type` value and ask the user for a name.

Metadata length is limited to 60 KiB. Names are limited to 180 characters and
types to 120 characters.

### Chunking

The plaintext stream is split into chunks of exactly `chunkSize` bytes. All
chunks are full except the last one, which holds the remainder. An empty input
file still produces one chunk, because the metadata block itself is non-empty.

```
chunk i ciphertext = AES-256-GCM(key, nonce(i), plaintextChunk, aad = header)
```

Each chunk on disk is `plaintextChunk.length + 16` bytes (the tag follows the
ciphertext). The file is the header followed by the chunks in order.

A reader computes the chunk count from the file length:

```
bodyBytes  = fileLength - 34
chunkCount = ceil(bodyBytes / (chunkSize + 16))
lastCipher = bodyBytes - (chunkCount - 1) * (chunkSize + 16)
```

`lastCipher` must be at least 16. A reader decrypts chunk by chunk, takes the
first chunk's metadata, writes the remaining plaintext chunks out and finally
checks that the number of written file bytes equals `meta.size`.

### What v2 does not contain

* No compression, padding or archive layer. One container holds one file.
* No passphrase verifier. A wrong passphrase and a damaged byte produce the same
  failure.
* No public key, no recipient list, no key wrapping, no key rotation.
* No hidden length: chunk count reveals the approximate file size.

## How a reader tells v1 from v2

1. Read the first 4 bytes. If they are `04H2`, parse the v2 header.
2. Otherwise treat the file as v1.
3. If the v2 header is inconsistent (wrong version byte, unknown flag bits,
   chunk size out of range), reject the file. Do not fall back to v1: a v1 file
   would already have failed the magic check.

A v1 container can start with `04H2` by chance (probability about 1 in 2^32).
Such a file will be rejected as a broken v2 container. That trade is accepted;
the reference reader may optionally retry as v1 when the v2 parse fails.

## Errors

Two failures are distinguished, and nothing else:

| Situation | Code | Meaning |
| --- | --- | --- |
| GCM tag check fails | `AUTH` | wrong passphrase **or** modified bytes |
| Structure is impossible | `FORMAT` | too short, bad magic/version/flags, bad chunk size, metadata length impossible, JSON invalid, `size` mismatch |

A reader must never return partial plaintext. It either returns the complete
file or nothing. There is no repair path: GCM has no partial recovery.

## Limits

| Limit | Value |
| --- | --- |
| Chunk size | 64 KiB to 16 MiB, default 4 MiB |
| Metadata JSON | 60 KiB |
| File name | 180 characters after sanitising |
| Passphrase | handled by the application; the web app requires 8 characters to seal |
| File size | limited by the platform; the format itself allows safe integers |

## Security notes

* **Passphrase strength is the security parameter.** 300,000 PBKDF2 rounds make
  each guess cost real time, but they do not rescue a short or common phrase.
* **A compromised device defeats the format.** Malware, a keylogger or a
  modified copy of the software sees the passphrase and the plaintext.
* **The AAD binds the parameters.** In v2, changing the salt, the nonce prefix,
  the chunk size or the flags invalidates every chunk.
* **Nonce uniqueness rests on two random values.** A fresh salt gives a fresh
  key, and the counter inside one file is unique, so a nonce is never reused
  under the same key.
* **No forward secrecy.** One passphrase, one key per file, for the lifetime of
  the container.

## Changes

### v1 → v2

* **Added** a 34-byte header with magic `04H2`, version byte, flags, chunk size,
  salt and nonce prefix.
* **Added** chunked encryption: memory use follows the chunk size, not the file
  size.
* **Added** the header as AAD for every chunk.
* **Changed** the nonce from one random 12-byte IV to `noncePrefix || counter`.
* **Added** an authenticated `meta.size` check after decryption.
* **Added** the nameless flag, which drops name and type from the metadata.
* **Kept** PBKDF2-HMAC-SHA-256 with 300,000 iterations, AES-256-GCM with a
  128-bit tag, the metadata JSON layout and the `.04HM4N` extension.

v1 files stay readable. New files are written as v2.

## Reference implementation

`public/lib/format.js` exports `sealStream`, `openStream`, `sealBuffer`,
`openBuffer`, `inspect`, `verify` and `containerName`. The same module is used by
the web app, the command line tool and the desktop app, so all three produce
byte-identical containers.
