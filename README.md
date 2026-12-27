# crypto

Hashing, HMAC, checksums, UUID v4 and cryptographically secure randomness for [Kurz](https://kurz-lang.github.io/kurz/), implemented in self-contained C with zero external dependencies.

```
kurz install crypto
```

```kurz
use crypto

print(md5("abc"))
print(sha1("abc"))
print(sha512("abc"))
print(hmac_sha512("key", "message"))
print(crc32("123456789"))
print(uuid4())
print(random_hex(16))
```

| Function | What it does |
|---|---|
| `md5(text)`, `md5_bytes(bytes)` | MD5 digest (32 lowercase hex chars, RFC 1321) |
| `sha1(text)`, `sha1_bytes(bytes)` | SHA-1 digest (40 lowercase hex chars, FIPS 180-4) |
| `sha256_bytes(bytes)` | SHA-256 digest of raw bytes (`sha256(text)` is built into Kurz) |
| `sha512(text)`, `sha512_bytes(bytes)` | SHA-512 digest (128 lowercase hex chars, FIPS 180-4) |
| `hmac_md5(key, msg)`, `hmac_sha1(key, msg)`, `hmac_sha256_hex(key, msg)`, `hmac_sha512(key, msg)` | HMAC message authentication codes (RFC 2104) |
| `crc32(text)`, `crc32_bytes(bytes)` | IEEE 802.3 CRC32 checksum |
| `adler32(text)`, `adler32_bytes(bytes)` | Adler-32 checksum (RFC 1950) |
| `fnv1a_hex(text)` | 64-bit FNV-1a hash as 16 lowercase hex chars |
| `random_bytes(count)` | Cryptographically secure random bytes (`0..255`) |
| `random_hex(byte_count = 16)` | Cryptographically secure random hex string |
| `uuid4()` | Random RFC 4122 UUID v4 |
| `constant_time_equal(a, b)` | Timing-safe string comparison |

Randomness uses `BCryptGenRandom` on Windows, `arc4random_buf` on macOS, and `getrandom` / `/dev/urandom` on Linux.

## Tests

```
kurz test crypto.kurz
```
