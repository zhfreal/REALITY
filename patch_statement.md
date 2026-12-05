# Codebase Change Statement: REALITY

**Current Codebase:** `zhfreal/REALITY` (`reality-wildcard-patches`)  
**Original Upstream Baseline:** `XTLS/REALITY` (Commit `83f621788ca88b83179810b12baa7ae518aacb83`)  
**Repository Location:** `./reality-mine`

---

## Executive Summary

This document describes the complete architectural, functional, performance, and security changes between the current codebase (`./reality-mine`) and the original upstream baseline (`XTLS/REALITY @ 83f621788ca88b83179810b12baa7ae518aacb83`).

The modifications against the original upstream codebase fall into two groups:
1. **New Features**: Wildcard SNI pattern matching and pre-compilation, anti-DPI active probing with synthesized subdomain prefixes and destination/sibling domain selection, safe half-close (`CloseWrite`) propagation, exported zero-copy ECH configuration and extension decoders, user-tunable timeout/buffer configuration fields backed by named protocol constants, and migration to `github.com/metacubex/utls` (via `github.com/zhfreal/utls v1.9.0-patch17`).
2. **Bugfixes**: Listener shutdown panic and descriptor leak elimination, active probe deduplication and deadlock/timeout hardening, handshake buffer pooling and reclamation across completion/fallback/error paths, lazy self-signed certificate initialization, handshake/PROXY-protocol/fallback deadline enforcement, bounded post-handshake polling, wildcard SNI literal-`*` rejection, post-handshake abort handling, strict `InsecureSkipVerify` validation, and deep `Config.Clone()`.

---

## New Features

### Wildcard SNI Pattern Matching & Pre-compilation (`common.go`, `tls.go`)
* **Thread-Safe Pattern Pre-compilation**:
  - Added `ServerNamePatterns []*regexp.Regexp` and `ServerNamePatternStrings []string` to `Config`.
  - Implemented `CompileServerNamePatterns()` to compile wildcard patterns once and cache compiled regular expressions in `globalServerNameRegexCache` (`sync.Map`) keyed by pattern string.
  - Added lazy compilation in `GetMatchedPattern()` under double-checked locking when callers execute handshakes without calling `CompileServerNamePatterns()` first.
* **Specificity Sorting & Multi-Level Wildcard Matching**:
  - Filtered out disabled `ServerNames` entries (`!enabled`).
  - Sorted compiled patterns by specificity: more specific wildcards (`*.sub.example.com`) precede broader wildcards (`*.example.com`), which precede catch-all (`*`).
  - Compiled `"*"` to `^.+$` and single-label wildcards (`*.example.com`) to `^[^.]+\.example\.com$`.
* **Handshake SNI Matching**:
  - Replaced direct map lookup `config.ServerNames[hs.clientHello.serverName]` in `Server()` with `config.MatchServerName(hs.clientHello.serverName)`.
  - Resolved `matchedPattern := config.GetMatchedPattern(hs.clientHello.serverName)` for post-handshake record length and ChangeCipherSpec limit cache lookups.

### Anti-DPI Active Probing with Synthesized Subdomains (`record_detect.go`)
* **Random 5-Character Alphanumeric Subdomain Prefixing**:
  - Added `GetConcreteDomain(pattern string) string` to synthesize `DefaultRandomSubdomainLen` (5-character) lowercase alphanumeric prefixes for wildcard patterns using `crypto/rand` (with nanosecond timestamp fallback).
* **Destination Hostname & Sibling Domain Selection**:
  - Added `GetProbeSNI(config *Config, pattern string) string`, preferring `config.Dest`'s hostname when `config.Dest` is a domain name rather than an IP literal so active probes present a hostname covered by the target's certificate.
  - When `config.Dest` is an IP literal, `GetProbeSNI` selects deterministically sorted enabled concrete sibling domains from `config.ServerNames` before falling back to wildcard synthesis.

### Half-Close Connection Support (`CloseWrite`) (`tls.go`)
* **Safe Underlying Transport Delegation**:
  - Replaced the unchecked type assertion `raw.(CloseWriteConn)` with a comma-ok check (`if cw, ok := underlying.(CloseWriteConn); ok { _ = cw.CloseWrite() }`), preserving TCP/Unix half-close semantics without panicking on custom `net.Conn` wrappers or `net.Pipe`.

### Exported Zero-Copy ECH Configuration & Extension Decoders (`ech.go`)
* **Exported Public Parsers**:
  - Exported `ParseECHConfig` and `ParseECHExt` wrappers around `parseECHConfig` and `parseECHExt`.
* **Zero-Copy Extension & Single-Allocation AAD Parsing**:
  - Parsed `ext` directly via `cryptobyte.String(ext)` in `parseECHExt` instead of allocating an intermediate copy.
  - Replaced `bytes.Replace(hello[4:], payload, make([]byte, len(payload)), 1)` in `decryptECHPayload` with `outerAAD := bytes.Clone(hello[HandshakeHeaderLen:])` and in-place `clear(outerAAD[idx : idx+len(payload)])`, adding a `len(hello) < HandshakeHeaderLen` bounds guard.

### Configurable Timeouts, Buffer Limits & Named Protocol Constants (`common.go`, `record_detect.go`, `tls.go`, `handshake_server_tls13.go`)
* **Configurable `Config` Fields**:
  - Added `ProbeTimeout`, `MaxPostHandshakeWait`, `HandshakeTimeout`, `FallbackReadDeadline`, `DetectReadDeadline`, `PostHandshakePollInterval`, `MaxDetectRecordBufferSize`, `AlertInspectionBufferSize`, and `ProbeSubdomainLen` to `Config` and preserved them in `Config.Clone()`.
* **Named Protocol Constants**:
  - Defined named constants in `common.go` (`DefaultProbeTimeout`, `DefaultDetectReadDeadline`, `DefaultPostHandshakeWaitTimeout`, `DefaultPostHandshakePollInterval`, `DefaultMaxPostHandshakeWaitAttempts`, `RecordMinAEADTagLen`, `RecordHeaderLen`, `HandshakeHeaderLen`, `RecordMinEncryptedLen`, `Mldsa65CertSignatureOffset`, `Mldsa65SignatureSize`, `Ed25519PublicKeySize`, `DefaultRandomSubdomainLen`, `WildcardPrefix`, `DefaultHandshakeTimeout`, `DefaultFallbackReadDeadline`, `DefaultMaxDetectRecordBufferSize`, `DefaultAlertInspectionBufferSize`, `CCSProbeWaitDuration`, `CCSProbeStageCount`..`CCSProbeStage3MaxResult`, `RecordType*`, `TLS12RecordVersion*`, `RealityALPN*`, `realityIndex*`, `realityX25519KeyLen`, `realitySessionIDLen`, `realityAuthKeyHKDFSaltLen`, `realityAuthKeyLen`, `realityClient*`, `VersionShift*`).

### uTLS Dependency Replacement (`go.mod`, `go.sum`, `record_detect.go`)
* Replaced `github.com/refraction-networking/utls v1.8.2` with `github.com/metacubex/utls v1.8.8` (replaced by `github.com/zhfreal/utls v1.9.0-patch17`), adding `github.com/cloudflare/circl v1.6.4` and `golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e` as indirect dependencies.

---

## Bugfixes

### Listener Shutdown Panic & Connection Leak Elimination (`tls.go`)
* Replaced closing `l.conns` on `Accept()` failure (which caused `send on closed channel` panics in concurrent worker goroutines) with a `done chan struct{}` closed via `closeOnce sync.Once`, a listener `ctx`/`cancel`, and `errMu sync.Mutex` protecting `l.err`.
* Delivered accepted TLS connections via `select { case l.conns <- tlsConn: case <-l.done: _ = tlsConn.Close() }`, added panic recovery cleanup in worker goroutines so failed connections are always closed, and added `listener.Close()` to cancel `l.ctx`, close `l.done`, and drain/close queued connections in `l.conns`.

### Active Probing Deduplication, Deadlock Prevention & Socket Leak Fixes (`record_detect.go`)
* Deduplicated `DetectPostHandshakeRecordsLens` outbound probe bursts by grouping enabled patterns by resolved `probeSNI` (`sniToPatterns`) and fanning out results across associated cache keys (`storeRecordsLensForKeys`, `storeMaxCCSForKeys`).
* Snapshotted `enabledPatterns` under `config.mutex.RLock()` and released `RUnlock()` before calling `GetProbeSNI`, avoiding recursive `RLock()` acquisition on the same goroutine.
* Defaulted empty `config.Type` to `"tcp"`, dialed targets with `net.DialTimeout(network, config.Dest, probeTimeout)`, set `target.SetDeadline(time.Now().Add(probeTimeout))` before writing any PROXY protocol header, and added `defer uConn.Close()` in both probe goroutines.
* Extended the socket deadline at the start of `CCSDetectConn.Write` (`time.Duration(CCSProbeStageCount)*CCSProbeWaitDuration + DefaultProbeTimeout`), aborted cleanly on `Write` errors, guarded alert byte inspection with `nRead > 0 && buf[0] == RecordTypeAlert`, guarded CCS probing with `ccsOnce sync.Once`, and initialized `GlobalMaxCSSMsgCount` to `0` on failed probes.
* Bounded `PostHandshakeRecordDetectConn.Read` with `io.LimitReader(c.Conn, maxBuf)` (`MaxDetectRecordBufferSize`, default 64 KiB) and `DefaultDetectReadDeadline` (1s).

### Handshake Buffer Pooling, Aliasing Elimination & Reclamation (`tls.go`, `handshake_server_tls13.go`)
* Replaced package `init()` certificate generation in `handshake_server_tls13.go` with lazy `ensureRealityCerts()` guarded by `realityCertOnce sync.Once` using a stack-allocated `mldsaPlaceholder [3309]byte`.
* Allocated a dedicated `make([]byte, 0, handshakeLen)` for `hs.c.out.handshakeBuf` instead of aliasing `target.Read(buf)`, and passed `remaining := handshakeLen - len(s2cSaved)` by value to the drain goroutine using `io.CopyN(io.Discard, target, int64(remaining))` and a stack `probeBuf [1]byte`.
* Pooled the 17 KiB target read scratch buffer (`realityServerBufPool`) and server-to-client accumulation buffer (`realityS2CBufPool`) while keeping the pooled slice header intact across forward reslicing.
* Added `(*Conn).releaseHandshakeBuffers(force bool)` to return `handPool` and `rawInputPool` buffers immediately on fallback (`force=true`), error (`force=true`), and handshake completion (`force=false`).
* Added a `len(hs.clientHello.sessionId) == realitySessionIDLen` check before running ECDH/HKDF/AES-GCM, replaced heap-allocated `[32]byte` session ID buffers with stack arrays, and restored `hs.clientHello.sessionId` before checking `openErr`.

### Handshake Deadlines, PROXY Write Deadlines, Post-Handshake Polling & Fallback Teardown (`tls.go`)
* Propagated caller `ctx` into `hs.ctx`, `readClientHello(ctx)`, and a `context.AfterFunc` cancellation watchdog, and applied `HandshakeTimeout` (default `10s`) to both `conn` and `target` before writing any PROXY protocol header (`config.Xver == 1 || config.Xver == 2`).
* Coordinated clearing handshake deadlines before fallback `io.Copy` via `clearFallbackDeadlinesOnce` (`sync.Once`), and applied `FallbackReadDeadline` (default `5s`) via `SetReadDeadline` after `CloseWrite()` in both fallback directions (`underlying -> target` and `target -> underlying`).
* Added `nil` checks for `NewRatelimitedConn`, `Server()` (`conn`, `config`, `config.DialContext`, `target`), and `aead` (`hs.c.out.cipher.(aead)`), checked `aes.NewCipher`/`cipher.NewGCM` errors, ensured `defer recover()` + `waitGroup.Done()` in server goroutines, and guarded `length < RecordMinEncryptedLen+1` before sealing post-handshake records.
* Replaced unbounded `time.Sleep(5 * time.Second)` polling with a bounded polling loop (`MaxPostHandshakeWait` / `PostHandshakePollInterval`) using a single reusable `*time.Timer`, `<-ctx.Done()` cancellation, safe comma-ok `GlobalMaxCSSMsgCount` type assertion, and failure tracking so `<-ctx.Done()`, non-AEAD cipher, or failed `hs.c.write` never marks `isHandshakeComplete` as `true`.
* Added `VersionValue(vals ...byte)` for aligned `[major, minor, patch]` client version comparisons and checked `len(config.MinClientVer) == 0` / `len(config.MaxClientVer) == 0`.
* Changed `timeoutError` method receivers in `tls.go` to pointer receivers (`*timeoutError`).

### Wildcard SNI Input Hardening (`common.go`)
* Rejected empty SNI (`""`) and any SNI containing a literal wildcard character (`*`) in `GetMatchedPattern` and `matchWildcardPattern`, preventing unauthenticated peers from matching wildcard `ServerNames` keys directly with literal `*` SNI strings.

### Server TLS 1.3 Cryptographic Error & Bounds Hardening (`handshake_server_tls13.go`)
* Added explicit nil, bounds, and error checks for `hs.suite`, `peerData`, `X25519MLKEM768` peer key share length, `hs.hello.serverShare.data` capacity, `generateECDHEKey`, `NewPublicKey`, `key.ECDH`, `mlkem.NewEncapsulationKey768`, and `Mldsa65CertSignatureOffset+len(sig)`.
* Replaced `append(ciphertext, hs.hello.serverShare.data[:32]...)` with two direct `copy()` calls and removed unreachable dead code below `return nil` in `hs.handshake()`.

### Strict Peer Certificate Verification & Deep Config Cloning (`handshake_client.go`, `common.go`)
* Updated `verifyServerCertificate` in `handshake_client.go` to reject `InsecureSkipVerify` when both `VerifyPeerCertificate` and `VerifyConnection` are `nil`.
* Updated `Config.Clone()` in `common.go` to deep-clone `ServerNames`, `ShortIds`, `ServerNamePatterns`, `ServerNamePatternStrings`, `MinClientVer`, and `MaxClientVer`.

---

## Modified and Added Files Matrix

| File Path | Status | Category | Description of Delta Relative to Upstream Baseline (`83f62178`) |
| :--- | :--- | :--- | :--- |
| `common.go` | **Modified** | **Features & Bugfixes** | Wildcard regex compilation/caching (`sync.Map`), specificity sorting, literal-`*` SNI rejection, `MatchServerName`, `GetMatchedPattern`, deep `Config.Clone()`, tunable timeout/buffer fields, and named protocol constants. |
| `record_detect.go` | **Modified** | **Features & Bugfixes** | `GetConcreteDomain`, `GetProbeSNI`, active probe deduplication, `RLock` deadlock avoidance, `defer uConn.Close()`, pre-PROXY socket deadlines, `CCSDetectConn` deadline/`Write` error/alert bounds hardening, and `PostHandshakeRecordDetectConn` `LimitReader` + read deadline bounds. |
| `tls.go` | **Modified** | **Features & Bugfixes** | Safe `CloseWriteConn` comma-ok check, listener shutdown panic/leak elimination, `ctx`/handshake deadlines applied before PROXY protocol write, `clearFallbackDeadlinesOnce`, symmetrical fallback half-close `SetReadDeadline`, `realityServerBufPool`/`realityS2CBufPool`/`releaseHandshakeBuffers`, dedicated `handshakeBuf`, stack `[32]byte` session ID buffers, `VersionValue`, `postHandshakeLoop` reusable timer + abort handling, and nil/error/OOB guards. |
| `handshake_server_tls13.go` | **Modified** | **Bugfixes** | Lazy `sync.Once` certificate initialization (`ensureRealityCerts`), nil/bounds/error checks on TLS 1.3 ECDHE and ML-KEM-768 key exchange, zero-alloc server key share copy, `Mldsa65CertSignatureOffset` bounds check, and dead code removal. |
| `handshake_client.go` | **Modified** | **Bugfixes** | Strict peer certificate verification rejecting `InsecureSkipVerify` without `VerifyPeerCertificate` or `VerifyConnection`. |
| `ech.go` | **Modified** | **Features & Bugfixes** | Exported `ParseECHConfig` and `ParseECHExt`, zero-copy `parseECHExt`, and `HandshakeHeaderLen` bounds check + in-place `clear()` AAD reconstruction in `decryptECHPayload`. |
| `reality_test.go` | **Added** | **Testing** | Regression tests for wildcard matching, literal-`*` SNI rejection, concurrent lazy compilation, `GetConcreteDomain`, `GetProbeSNI`, `Config.Clone()`, `VersionValue`/`Value`, buffer pooling/reclamation, fallback deadline ordering, and pre-PROXY write deadline enforcement. |
| `go.mod` / `go.sum` | **Modified** | **Dependencies** | Replaced `github.com/metacubex/utls` (`v1.8.8`) with `github.com/zhfreal/utls v1.9.0-patch17`; added indirect dependencies `github.com/cloudflare/circl v1.6.4` and `golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e`. |
