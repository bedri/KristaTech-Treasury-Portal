# KristaTech Treasury Portal

Zero-custody Layer-1 Developer Fund governance & H+1 LLMQ Quorum signing web portal for **KristaTech (`KRISTA`)**, aligned with **KristaTech Core v2.3.1.0** (`PROTOCOL_VERSION = 71009`, `KTIP-0016`, `KTIP-0015`, `KTDIP3`, Native SegWit v0 + BIP-350 Taproot v1, canonical O(1) `CQuorumSignature`).

## Setup & Commands

```bash
npm install
npm run dev      # Local dev server on http://127.0.0.1:3000
npm run build    # Production Nitro/Nuxt build
npm run preview  # Preview production build on 127.0.0.1:3000
npm test         # Run cryptographic, security, i18n, and XSS surface tests
```

### Environment Variables & RPC Discovery

By default, the server resolves `kristatechd` JSON-RPC settings from environment variables or falls back to `~/.kristatech/kristatech.conf` (`rpcuser`, `rpcpassword`, `rpcport`, `rpcconnect`) and `~/.kristatech/.cookie`:

- `NUXT_RPC_USER` / `NUXT_RPC_PASSWORD`: JSON-RPC Basic Auth credentials.
- `NUXT_RPC_URL`: Full `http://` or `https://` RPC endpoint (defaults to `http://127.0.0.1:27979` per `__RPCPORT_MAINNET__`; overridden by `~/.kristatech/kristatech.conf` `rpcport` when present).
- `NUXT_ALLOW_INSECURE_REMOTE_RPC`: Set to `'true'` only if plaintext `http://` to a non-loopback host is intentionally used (otherwise rejected fail-closed; prefer `https://` or an SSH tunnel).
- `NUXT_PROPOSALS_FILE`: Optional path for the atomic proposal store (defaults to `./proposals.json`, written with `0o600` permissions).
- `NUXT_TRUST_PROXY`: Set to `'true'` only behind a trusted local/private reverse proxy when honoring `X-Real-IP` / `X-Forwarded-For`.
- `NUXT_ENABLE_DEVTOOLS`: Set to `'true'` to enable Nuxt DevTools (disabled by default).

## Consensus Alignment (`Core v2.3.1.0` / `Proto 71009`)

- **Dynamic LLMQ Quorum & `2/3+1` BFT Supermajority:**
  Quorum size scales with active on-chain Masternodes (`GetTargetQuorumSize`), and signature thresholds enforce `min(N, max(2, floor(2N / 3) + 1))` (`GetQuorumThreshold`):
  - `< 25` active MNs → `5` members (`4/5` BFT supermajority)
  - `25–49` active MNs → `9` members (`7/9` BFT supermajority)
  - `50–99` active MNs → `11` members (`8/11` BFT supermajority)
  - `>= 100` active MNs → `15` members (`11/15` BFT supermajority)
  - Max `1` quorum seat per unique KTDIP3 BLS operator key; when `< 5` active MNs exist, all real MNs are preserved and deficits fill from the ADAM fallback pool.
- **Canonical O(1) `CQuorumSignature` (`0x02` / `0x03`) & Domain-Separated BLS12-381:**
  Treasury spends enforce non-SegWit Legacy ECDSA (`SIGHASH_ALL`) inputs alongside canonical O(1) `CQuorumSignature` serialization (`0x02` `FORMAT_COMPACT_AGG_BLS` = exact `99` bytes; `0x03` `FORMAT_HYBRID_BOOTSTRAP_BLS`) under `BLS_DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_KRISTA_LLMQ_TREASURY_V1_"`. Legacy per-signer encodings and un-domained signatures are rejected. Recipient outputs support Native SegWit v0 (`kt1q...` / `tk1q...` / `ktrt1q...`) and BIP-350 Taproot v1 (`kt1p...` / `tk1p...` / `ktrt1p...`), with a `240`-block (`2h`) Mainnet treasury payout epoch.
- **`25s` Anti-Equivocation & `15s` Slot Settle Window:** `QUORUM_EQUIVOCATION_GUARD_SECS = 25` and `QUORUM_MIN_SLOT_SETTLE_SECS = 15` (`ComputeQuorumProposalSlot`, matching `src/llmq.h`).
- **`KTIP-0016` 3-Tier Role Separation & `KTIP-0015` Accrued Reward Ledger:**
  Masternodes (`4,200 KRISTA`) are excluded from ADAM mining; the non-MN ADAM committee holds `10` seats (`5` Coin-Lock `250 KRISTA` + `5` Free Entry `0 KRISTA`, `3.50%`/seat steady-state, `150` Free Entry cap, `10 KRISTA` PoW-Lock removed). Net pool rewards split **`45 / 35 / 20`**: `10%` passive MN + `35%` signer-only LLMQ (with linear `M/25` early-MN ramp-in when `M < 25` active valid KTDIP3 MNs, shifting unused LLMQ share `1:1` to ADAM miners at `0%` inflation; `-5` PoSe recovery, `0` non-signer penalty, `+5` only for missed primary Coordinator, `120`-block PoSe revive cooldown) + `35%+` ADAM Miners + `20%` Producer (`17%` staker + `3%` coordinator, `PoL 3x`). `KTIP-0015` `rewarddb` accrues mature rewards (`4.20000000 KRISTA` / `2,880`-block inactivity flush) with `OP_RETURN <"KTBRN">` `50/50` burn/treasury split.

## Security Model & V4 Remote RPC (`IsAllowedHTTPRequestHost`)

- **Zero-Custody Browser Signing:** WIF and 64-hex KTDIP3 BLS operator keys stay strictly in browser memory, sign locally (`secp256k1` low-S + `BLS12-381`), and temporary secret buffers are zero-filled in `finally` blocks.
- **Server Hardening:** Strict RPC method allowlist (`ALLOWED_RPC_METHODS`), per-request CSP nonces, `Sec-Fetch-Site` isolation, rate limiting, TOCTOU mutex locking on `proposals.json` (`0o600`), and credential/path/endpoint redaction (`sanitizeRpcErrorMessage`).
- **V4 `IsAllowedHTTPRequestHost` (`403 Forbidden`) for Remote RPC:**
  Under `Hardening_v4`, `kristatechd` blocks HTTP RPC requests with untrusted `Host` headers to prevent DNS-rebinding attacks (`403 Forbidden`). For remote RPC connections, configure `NUXT_RPC_URL` using a **numeric IP literal** (e.g., `https://198.51.100.10:27979`) or **`localhost` / `127.0.0.1` / `[::1]`** (e.g., over an SSH tunnel), **or** pass `-rpcbind=<hostname>` to `kristatechd` so the hostname is explicitly allowlisted.
