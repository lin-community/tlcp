# tlcp

English | [简体中文](README.zh-CN.md)

Pure-Lin **GM/T 0024-2014 TLCP 1.1 (`0x0101`)** dual-certificate (signing + encryption) transport layer security library built on `lin-community/gm` (`>=0.3.3`, `SM2`/`SM3`/`SM4`) and `lin-community/asn1` (`>=0.1.0`, strict DER & X.509 v3).

- Requires **Lin `>=0.22.0`** ([`github.com/linlang-dev/lin`](https://github.com/linlang-dev/lin))
- Pure Lin (zero FFI, pure registry transitive dependencies, `// SAFETY:`-audited internal `unsafe`)
- Dual-certificate suites: **`ECC_SM4_GCM_SM3` (`0xE053`)** and **`ECC_SM4_CBC_SM3` (`0xE013`)**
- Optional mutual authentication (**mTLS**) with dual client certificates (signing + encryption)
- **Sans-IO** handshake & record state machines (`TlcpClientHandshake`, `TlcpServerHandshake`, `TlcpRecordCipher` with precomputed HMAC-SM3 states, reusable record scratch buffers, pinned constant-time CBC pass, and bulk byte ops) + target-gated (`BuildTarget.HAS_NET`) `TlcpClient`, `TlcpServer`, and `TlcpStream` (`std.rand.Bytes` and `net.ConnectConfig`)

## Installation

Add `tlcp` to `lin.toml`:

```toml
[dependencies]
"lin-community/tlcp" = "0.1.9"
```

## Quick Start

### Client Connection

```lin
import std.time
import tlcp

let cfg = tlcp.TlcpClientConfig{
	serverName: "tlcp.example.com"
	rootCas: [rootCaDer]
	suites: [.EccSm4GcmSm3, .EccSm4CbcSm3]
	readTimeoutMs: 10000
	writeTimeoutMs: 10000
}

var stream = match tlcp.TlcpClient.Connect("127.0.0.1", 8443, cfg) {
	.Ok(s) => s
	.Err(e) => panic(e.ToString())
}
stream.SetReadTimeout(time.Duration.FromMillis(5000))
stream.SetWriteTimeout(time.Duration.FromMillis(5000))

let _ = stream.WriteAll("hello TLCP 1.1".Bytes())
let reply = stream.Read(4096)
let _ = stream.Suite()
stream.Close()
```

### Server Acceptance (Dual Certificates + Optional mTLS)

```lin
import std.net
import tlcp

let srvCfg = tlcp.TlcpServerConfig{
	signCertDer: serverSignCertDer
	signKey: serverSignKey32
	encCertDer: serverEncCertDer
	encKey: serverEncKey32
	suites: [.EccSm4GcmSm3, .EccSm4CbcSm3]
	requireClientAuth: true
	clientCas: [clientRootCaDer]
}

// Given an accepted `tcp: net.TcpStream`:
var stream = match tlcp.TlcpServer.Accept(tcp, srvCfg) {
	.Ok(s) => s
	.Err(e) => panic(e.ToString())
}
let req = stream.Read(4096)
stream.Close()
```

### GM/T 0009 `SM2Cipher` ASN.1 DER ↔ Raw `C1C3C2`

```lin
import tlcp

let der = tlcp.Sm2RawC1C3C2ToAsn1Der(rawC1C3C2.AsSlice())
let raw = tlcp.Sm2Asn1DerToRawC1C3C2(cipherDer.AsSlice())
```

## API Overview

| Module | Key Exports |
| --- | --- |
| `errors.lin` | `TlcpErrorKind` (`Handshake`, `BadCert`, `KeyUsageMismatch`, `DecryptFailed`, `Protocol`, `Downgrade`, `LimitExceeded`, `Timeout`, `Io`), `TlcpError` |
| `types.lin` | `TLCP_VERSION` (`0x0101`), `SUITE_ECC_SM4_GCM_SM3` (`0xE053`), `SUITE_ECC_SM4_CBC_SM3` (`0xE013`), `TlcpSuite` (`EccSm4GcmSm3`, `EccSm4CbcSm3`), `TlcpLimits`, `TlcpClientConfig`, `TlcpServerConfig` |
| `prf.lin` | `Sm3Prf`, `DeriveMasterSecret`, `DeriveKeyMaterial`, `TlcpKeyMaterial` (`Zeroize`), `ComputeVerifyData` |
| `sm2_wire.lin` | `Sm2RawC1C3C2ToAsn1Der`, `Sm2Asn1DerToRawC1C3C2`, `Sm2Asn1DerToRawC1C3C2WithLimits`, `BuildSm2SpkiDer`, `Sm2KeyFromX509` |
| `cert.lin` | `VerifiedDualCerts`, `ValidateDualCertKeyUsage`, `VerifyHostnameMatch`, `VerifyDualCertChainAt` |
| `record.lin` | `RawRecord`, `EncodePlaintextRecord`, `TryParseRecord`, `TlcpRecordCipher` (`EncryptRecord`, `EncryptRecordWithIv`, `DecryptRecord`, `Zeroize`, `IsZeroized`) |
| `handshake_msg.lin` | `BuildClientHello`/`ParseClientHello`, `BuildServerHello`/`ParseServerHello`, `BuildCertificateMessage`/`ParseCertificateMessage`, `BuildServerKeyExchange`/`VerifyServerKeyExchange`, `BuildClientKeyExchange`/`DecryptClientKeyExchange`, `BuildCertificateVerify`/`VerifyCertificateVerify`, `BuildFinishedMessage` |
| `handshake.lin`, `handshake_server.lin` | `TlcpSessionState` (`Zeroize`), `TlcpClientHandshake` (`NewAt`, `Start`, `Feed`, `IsComplete`, `TakeEstablished`, `Zeroize`), `TlcpServerHandshake` (`NewAt`, `Feed`, `IsComplete`, `TakeEstablished`, `Zeroize`) |
| `stream.lin` (`HAS_NET`) | `TlcpClient` (`Connect`, `Handshake`), `TlcpServer` (`Accept`), `TlcpStream` (`Read`, `WriteAll`, `WriteString`, `SetReadTimeout`, `SetWriteTimeout`, `Close`, `Suite`, `PeerSignCert`, `PeerEncCert`, `IsMutualAuth`) |

## Security Hard Lines

- **GM/T 0009 `SM2Cipher` DER wire interoperability**: `ClientKeyExchange` encrypts the 48-byte `PreMasterSecret` under the server encryption certificate's SM2 public key and converts between `gm`'s raw `C1C3C2` format and canonical GM/T 0009 ASN.1 DER `SM2Cipher` via `asn1`. `ServerKeyExchange` signs `client_random || server_random || uint24(len) || server_enc_cert_der` with the server signing private key using `gm.Sm2DefaultUserId()` and encodes the signature with `Sm2Signature.ToDerBytes()`.
- **Strict dual-certificate KeyUsage separation**: Always enforced (even when `insecureSkipVerify = true`). Signing certificates lacking `digitalSignature` or encryption certificates lacking `keyEncipherment`/`dataEncipherment` are rejected immediately with `.KeyUsageMismatch`.
- **Constant-time SM4-CBC padding + HMAC-SM3**: `DecryptRecord` for `ECC_SM4_CBC_SM3` performs branchless padding validation, constant-time MAC extraction, unconditional HMAC-SM3 computation with exact SM3 compression-block equalization (Lucky-13 mitigation), and returns a single uniform `.DecryptFailed` (`tlcp: bad record mac`) error to prevent padding oracle leakage.
- **Volatile secret zeroization**: PreMasterSecret, MasterSecret, key-expansion blocks, SM2 private key copies, HMAC-SM3 states, SM4 traffic keys/round keys, and decrypted buffers are wiped via `std.crypto.Zeroize` (`mem.VolatileWrite`) upon handshake completion, fatal error, or `Close()`/`Zeroize()`.
- **Anti-downgrade & framing budgets**: Any protocol version other than `0x0101` (e.g., `0x0300`, `0x0301`, `0x0303`, or PreMasterSecret version rollback) is rejected with `.Downgrade`. `TlcpLimits` caps record plaintext (`16 KiB`), ciphertext (`18 KiB`), handshake message size (`128 KiB`), certificate chain length (`8`), certificate size (`64 KiB`), and queued handshake bytes (`256 KiB`).

## Performance Baselines

Measured with `lin bench 0.22.0 --opt speed --time 100ms --samples 3` (`aarch64-macos`, `samples=3, warmup=50ms, time=100ms`):

| Benchmark | Median | +/- | Mean | Throughput | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BenchTlcpHandshakeLoopback` | 9.1 ms | 41.3% | 9.0 ms | - | 34.1 KB | 287 |
| `BenchRecordSm4Gcm16KB` | 683.7 us | 4.7% | 668.7 us | 22.9 MB/s | 32.1 KB | 4 |
| `BenchRecordSm4Cbc16KB` | 3.9 ms | 1.9% | 3.9 ms | 4.0 MB/s | 32.2 KB | 4 |
| `BenchSm3Prf` | 43.0 us | 21.0% | 43.8 us | 2.8 MB/s | 181 B | 2 |

Reproduce locally:

```bash
lin bench --opt speed --time 100ms --samples 3 .
```

## Verification

```bash
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
lin test --no-cache --ubsan -v .
```

## Known Limitations

- Session resumption tickets, OCSP Stapling, and `ECDHE_SM4_*` (`0xE051`/`0xE011`) suites are not yet included in this release. Peers must support GM/T 0024-2014 dual-certificate `ECC_SM4_*` suites.
- **Security & Compliance Disclaimer**: This package is an unaudited open-source implementation and has **NOT** obtained OSCCA / Chinese Commercial Cryptography certification (国家密码管理局商用密码认证 / 商密检测). It is intended strictly for protocol interoperability testing, education, research, and prototyping, and **MUST NOT** be used directly as a substitute for certified cryptographic modules in legally regulated cryptographic assessment (密评) production environments.

## License

Apache-2.0
