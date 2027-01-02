# tlcp

[English](README.md) | 简体中文

纯 Lin 实现的 **GM/T 0024-2014 TLCP 1.1（`0x0101`）** 国密双证书（签名证 + 加密证）传输层安全协议库，基于 `lin-community/gm`（`>=0.3.3`，`SM2`/`SM3`/`SM4`）与 `lin-community/asn1`（`>=0.1.0`，严格 DER 与 X.509 v3）。

- 最低要求：**Lin `>=0.22.0`**（[`github.com/linlang-dev/lin`](https://github.com/linlang-dev/lin)）
- 纯 Lin 实现（零 FFI，传递依赖全部为纯 Lin 注册表包，内部 `unsafe` 均附 `// SAFETY:` 审计注释）
- 支持双证书密码套件：**`ECC_SM4_GCM_SM3`（`0xE053`）** 与 **`ECC_SM4_CBC_SM3`（`0xE013`）**
- 支持可选双向认证（**mTLS**，客户端双证书签名证 + 加密证）
- **Sans-IO** 握手与记录层状态机（`TlcpClientHandshake`、`TlcpServerHandshake`、`TlcpRecordCipher`，内置预计算 HMAC-SM3 状态、记录缓冲复用、固定指针恒定时间 CBC 校验与批量字节操作）+ `@file:When(BuildTarget.HAS_NET)` 网络流层（`TlcpClient`、`TlcpServer`、`TlcpStream`，已迁移至 `std.rand.Bytes` 与 `net.ConnectConfig`）

## 安装

在 `lin.toml` 中添加依赖：

```toml
[dependencies]
"lin-community/tlcp" = "0.1.9"
```

## 快速上手

### 客户端建连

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

### 服务端接入（双证书 + 可选 mTLS）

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

// 传入已接受的 `tcp: net.TcpStream`：
var stream = match tlcp.TlcpServer.Accept(tcp, srvCfg) {
	.Ok(s) => s
	.Err(e) => panic(e.ToString())
}
let req = stream.Read(4096)
stream.Close()
```

### GM/T 0009 `SM2Cipher` ASN.1 DER ↔ 原始 `C1C3C2` 转换

```lin
import tlcp

let der = tlcp.Sm2RawC1C3C2ToAsn1Der(rawC1C3C2.AsSlice())
let raw = tlcp.Sm2Asn1DerToRawC1C3C2(cipherDer.AsSlice())
```

## API 概览

| 模块 | 主要导出 |
| --- | --- |
| `errors.lin` | `TlcpErrorKind`（`Handshake`、`BadCert`、`KeyUsageMismatch`、`DecryptFailed`、`Protocol`、`Downgrade`、`LimitExceeded`、`Timeout`、`Io`）、`TlcpError` |
| `types.lin` | `TLCP_VERSION`（`0x0101`）、`SUITE_ECC_SM4_GCM_SM3`（`0xE053`）、`SUITE_ECC_SM4_CBC_SM3`（`0xE013`）、`TlcpSuite`（`EccSm4GcmSm3`、`EccSm4CbcSm3`）、`TlcpLimits`、`TlcpClientConfig`、`TlcpServerConfig` |
| `prf.lin` | `Sm3Prf`、`DeriveMasterSecret`、`DeriveKeyMaterial`、`TlcpKeyMaterial`（`Zeroize`）、`ComputeVerifyData` |
| `sm2_wire.lin` | `Sm2RawC1C3C2ToAsn1Der`、`Sm2Asn1DerToRawC1C3C2`、`Sm2Asn1DerToRawC1C3C2WithLimits`、`BuildSm2SpkiDer`、`Sm2KeyFromX509` |
| `cert.lin` | `VerifiedDualCerts`、`ValidateDualCertKeyUsage`、`VerifyHostnameMatch`、`VerifyDualCertChainAt` |
| `record.lin` | `RawRecord`、`EncodePlaintextRecord`、`TryParseRecord`、`TlcpRecordCipher`（`EncryptRecord`、`EncryptRecordWithIv`、`DecryptRecord`、`Zeroize`、`IsZeroized`） |
| `handshake_msg.lin` | `BuildClientHello`/`ParseClientHello`、`BuildServerHello`/`ParseServerHello`、`BuildCertificateMessage`/`ParseCertificateMessage`、`BuildServerKeyExchange`/`VerifyServerKeyExchange`、`BuildClientKeyExchange`/`DecryptClientKeyExchange`、`BuildCertificateVerify`/`VerifyCertificateVerify`、`BuildFinishedMessage` |
| `handshake.lin`、`handshake_server.lin` | `TlcpSessionState`（`Zeroize`）、`TlcpClientHandshake`（`NewAt`、`Start`、`Feed`、`IsComplete`、`TakeEstablished`、`Zeroize`）、`TlcpServerHandshake`（`NewAt`、`Feed`、`IsComplete`、`TakeEstablished`、`Zeroize`） |
| `stream.lin`（`HAS_NET`） | `TlcpClient`（`Connect`、`Handshake`）、`TlcpServer`（`Accept`）、`TlcpStream`（`Read`、`WriteAll`、`WriteString`、`SetReadTimeout`、`SetWriteTimeout`、`Close`、`Suite`、`PeerSignCert`、`PeerEncCert`、`IsMutualAuth`） |

## 安全红线与实现要点

- **GM/T 0009 `SM2Cipher` 线格式互通**：`ClientKeyExchange` 使用服务端加密证书公钥加密 48 字节 `PreMasterSecret`，并借助 `asn1` 完成 `gm` 原始 `C1C3C2` 与 GM/T 0009 ASN.1 DER `SM2Cipher` 双向转换；`ServerKeyExchange` 使用服务端签名私钥对 `client_random || server_random || uint24(len) || server_enc_cert_der` 按 `gm.Sm2DefaultUserId()` 签名并通过 `Sm2Signature.ToDerBytes()` 编码输出。
- **双证 KeyUsage 强制分离**：无论 `insecureSkipVerify` 是否开启，签名证书缺少 `digitalSignature` 或加密证书缺少 `keyEncipherment`/`dataEncipherment` 均立即返回 `.KeyUsageMismatch` 拒收。
- **恒定时间 SM4-CBC 填充与 HMAC-SM3 校验**：`ECC_SM4_CBC_SM3` 解密路径采用无分支填充校验、恒定时间 MAC 提取、无条件 HMAC-SM3 计算与精确 SM3 压缩块数均衡（Lucky-13 防护），失败统一返回 `.DecryptFailed`（`tlcp: bad record mac`），防止 Padding Oracle 侧信道。
- **易失性密钥擦除（Volatile Zeroization）**：PreMasterSecret、MasterSecret、密钥派生块、SM2 私钥副本、HMAC-SM3 状态、SM4 流量密钥与明文缓冲在握手完成、致命错误或 `Close()`/`Zeroize()` 时均通过 `std.crypto.Zeroize`（`mem.VolatileWrite`）显式清零。
- **防降级与分配前硬预算**：非 `0x0101` 协议版本（如 `0x0300`/`0x0301`/`0x0303` 及 `PreMasterSecret` 版本回滚）一律返回 `.Downgrade`；`TlcpLimits` 严格限制明文记录（`16 KiB`）、密文记录（`18 KiB`）、握手消息（`128 KiB`）、证书链深度（`8`）、单证书大小（`64 KiB`）与排队缓冲（`256 KiB`）。

## Performance Baselines

以下为 `lin bench 0.22.0 --opt speed --time 100ms --samples 3`（`aarch64-macos`，`samples=3, warmup=50ms, time=100ms`）实测基线数据：

| 基准测试 | Median | +/- | Mean | 吞吐量 | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BenchTlcpHandshakeLoopback` | 9.1 ms | 41.3% | 9.0 ms | - | 34.1 KB | 287 |
| `BenchRecordSm4Gcm16KB` | 683.7 us | 4.7% | 668.7 us | 22.9 MB/s | 32.1 KB | 4 |
| `BenchRecordSm4Cbc16KB` | 3.9 ms | 1.9% | 3.9 ms | 4.0 MB/s | 32.2 KB | 4 |
| `BenchSm3Prf` | 43.0 us | 21.0% | 43.8 us | 2.8 MB/s | 181 B | 2 |

本地复现：

```bash
lin bench --opt speed --time 100ms --samples 3 .
```

## 验证命令

```bash
lin fmt --check .
lin check --deny-warnings --include-tests .
lin test --no-cache -v .
lin test --no-cache --opt speed -v .
lin test --no-cache --race -v .
lin test --no-cache --ubsan -v .
```

## Known Limitations

- 暂不含会话复用 tickets、OCSP Stapling 及 `ECDHE_SM4_*`（`0xE051`/`0xE011`）套件；通信对端须支持符合 GM/T 0024-2014 的国密双证书 `ECC_SM4_*` 套件。
- **安全与合规免责声明**：本包为未经第三方安全审计的开源实现，**未获国家密码管理局商用密码认证（OSCCA / 商密检测）**；仅适用于协议互通、教学研究与原型验证，严禁直接替代持证密码模块用于法定密评生产场景。

## 许可证

Apache-2.0
