import crypto from 'node:crypto'
import { defineEventHandler, getRequestHeader, readBody, setResponseStatus } from 'h3'
import {
  acquireProposalLock,
  callKristaRpc,
  checkApiRateLimit,
  readProposalsAtomically,
  resolveClientIp,
  sanitizeRpcErrorMessage,
  validateProposalMetadata,
  writeProposalsAtomically
} from '../utils/security'
import {
  CHAIN_DEFAULTS,
  blsPubKeysMatch,
  buildCompactQuorumSignatureBytes,
  bytesToHex,
  calculateTxHash,
  concatBytes,
  extractInputOutpoints,
  extractScriptSigPushesStrict,
  getPushDataPrefixBytes,
  getQuorumMajorityThreshold,
  hexToBytes,
  injectQuorumSigIntoRawTxBytes,
  isSegWitSerializedTx,
  isValidKristaAddress,
  normalizeKristaAddress,
  pubkeysMatch,
  verifyAndParseBLSSignedData,
  verifyTreasuryInputSignature
} from '../utils/treasuryCrypto'

const callRpc = callKristaRpc

async function fetchActiveQuorumForSpend() {
  const [blockChainInfo, rawMns] = await Promise.all([
    callRpc('getblockchaininfo'),
    callRpc('listmasternodes').catch(() => [])
  ])
  const currentHeight = Number(blockChainInfo.blocks)
  const targetHeight = currentHeight + 1
  const chain = String(blockChainInfo.chain || 'main')
  const defaults = CHAIN_DEFAULTS[chain] || CHAIN_DEFAULTS.main!

  const enabledMns = (Array.isArray(rawMns) ? rawMns : []).filter(
    (mn: any) => mn.status === 'ENABLED' || mn.status === 'ACTIVE'
  )
  const liveMnMap = new Map<string, any>()
  for (const mn of enabledMns) {
    liveMnMap.set(`${String(mn.txhash || '').toLowerCase()}:${Number(mn.outidx)}`, mn)
  }

  const activeQuorum = await callRpc('getactivequorum', [targetHeight]).catch(() => null)
  const rawMembers = Array.isArray(activeQuorum?.members) ? activeQuorum.members : []
  const members: any[] = []
  for (let i = 0; i < rawMembers.length; i++) {
    const m = rawMembers[i]
    const liveMn = liveMnMap.get(`${String(m.txhash || '').toLowerCase()}:${Number(m.outidx)}`)
    if (!liveMn) continue
    const livePk = String(liveMn.pubkey || '').trim()
    const memberPk = String(m.pubkey || '').trim()
    const explicitOpPk = String(m.operatorPubKey || m.blsPubKey || '').trim()
    const operatorPubKey =
      (/^[0-9a-fA-F]{96}$/.test(explicitOpPk) ? explicitOpPk : '') ||
      (/^[0-9a-fA-F]{96}$/.test(livePk) ? livePk : '') ||
      (/^[0-9a-fA-F]{96}$/.test(memberPk) ? memberPk : '')
    const pubkey =
      (/^[0-9a-fA-F]{66,130}$/.test(memberPk) && memberPk.length !== 96 ? memberPk : '') ||
      livePk ||
      memberPk
    const hasOnChainBls = Boolean(m.hasOnChainBls ?? operatorPubKey)
    members.push({
      ...liveMn,
      ...m,
      quorumIndex: i,
      pubkey,
      operatorPubKey: operatorPubKey || undefined,
      hasOnChainBls,
      proTxHash: liveMn.proTxHash || m.proTxHash || undefined,
      ip: liveMn.ip || m.ip
    })
  }

  return {
    chain,
    currentHeight,
    targetHeight,
    treasuryGovernanceStartHeight: Number(
      activeQuorum?.treasuryGovernanceStartHeight ??
        blockChainInfo?.upgrades?.['Treasury Governance']?.activationheight ??
        defaults.treasuryGovernanceStartHeight
    ),
    quorumSize: rawMembers.length || members.length,
    threshold: Number(
      activeQuorum?.threshold || getQuorumMajorityThreshold(members.length || 5)
    ),
    developerFundAddress: String(activeQuorum?.developerFundAddress || defaults.devFundAddr),
    treasuryPubKey: String(activeQuorum?.treasuryPubKey || defaults.treasuryPubKey),
    members
  }
}

export default defineEventHandler(async (event) => {
  const method = event.node.req.method
  const clientIp = resolveClientIp(event)

  if (method === 'GET') {
    const rateCheck = checkApiRateLimit('proposals-get', clientIp, 60, 60_000)
    if (!rateCheck.allowed) {
      setResponseStatus(event, 429)
      return []
    }
    return readProposalsAtomically()
  }

  if (method === 'POST') {
    const globalRateCheck = checkApiRateLimit('proposals-post-global', clientIp, 40, 60_000)
    if (!globalRateCheck.allowed) {
      setResponseStatus(event, 429)
      return {
        success: false,
        error: `Rate limit exceeded. Try again in ${globalRateCheck.retryAfterSec}s.`
      }
    }

    const contentLengthHeader = getRequestHeader(event, 'content-length')
    if (contentLengthHeader !== undefined) {
      const headerLen = Number(contentLengthHeader)
      if (!Number.isFinite(headerLen) || headerLen < 0 || headerLen > 262_144) {
        setResponseStatus(event, 413)
        return { success: false, error: 'Payload too large (max 256 KB)' }
      }
    }

    const body = await readBody(event).catch(() => null)
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return { success: false, error: 'Invalid request body' }
    }
    if (Buffer.byteLength(JSON.stringify(body), 'utf8') > 262_144) {
      setResponseStatus(event, 413)
      return { success: false, error: 'Payload too large (max 256 KB)' }
    }

    const { action } = body as Record<string, any>

    if (action === 'create') {
      const rateCheck = checkApiRateLimit('proposals-create', clientIp, 15, 60_000)
      if (!rateCheck.allowed) {
        setResponseStatus(event, 429)
        return {
          success: false,
          error: `Rate limit exceeded. Try again in ${rateCheck.retryAfterSec}s.`
        }
      }

      const releaseLock = acquireProposalLock('proposals-write')
      if (!releaseLock) {
        setResponseStatus(event, 409)
        return {
          success: false,
          error: 'Another proposal operation is currently in progress. Please retry.'
        }
      }

      try {
        const { title, purpose, description, rawTxHex, txHash, targetAddress, amount } =
          body as Record<string, any>
        const meta = validateProposalMetadata({ title, purpose, description })
        if (!meta.valid) {
          return { success: false, error: meta.error }
        }
        if (!rawTxHex || !txHash || !targetAddress || amount === undefined || amount === null) {
          return { success: false, error: 'Missing parameters' }
        }
        const cleanRawHex = String(rawTxHex).trim()
        const cleanTxHash = String(txHash).trim().toLowerCase()
        if (
          cleanRawHex.length === 0 ||
          cleanRawHex.length % 2 !== 0 ||
          cleanRawHex.length > 200000 ||
          !/^[0-9a-fA-F]+$/.test(cleanRawHex) ||
          !/^[0-9a-fA-F]{64}$/.test(cleanTxHash)
        ) {
          return { success: false, error: 'Invalid rawTxHex or txHash format/size' }
        }

        if (isSegWitSerializedTx(hexToBytes(cleanRawHex))) {
          return {
            success: false,
            error:
              'Raw treasury spending transaction must use legacy serialization without SegWit marker/flag (non-witness txid required for DevFund P2PKH spends)'
          }
        }

        // 1. Verify txHash matches double-SHA256(rawTxHex)
        const computedTxHash = calculateTxHash(cleanRawHex).toLowerCase()
        if (computedTxHash !== cleanTxHash) {
          return {
            success: false,
            error: 'txHash does not match double-SHA256 digest of rawTxHex'
          }
        }

        // 2. Verify rawTxHex is a valid transaction spending an unspent Developer Fund UTXO signed by Treasury Key
        let decodedTx: any
        let quorumInfo: any
        try {
          quorumInfo = await fetchActiveQuorumForSpend()
          decodedTx = await callRpc('decoderawtransaction', [cleanRawHex])
        } catch (err: any) {
          return {
            success: false,
            error: `Failed to decode or validate raw transaction: ${sanitizeRpcErrorMessage(err)}`
          }
        }

        if (
          quorumInfo.treasuryGovernanceStartHeight &&
          quorumInfo.targetHeight < quorumInfo.treasuryGovernanceStartHeight
        ) {
          return {
            success: false,
            error: `Developer Fund spending is not active until block #${quorumInfo.treasuryGovernanceStartHeight} (current spend height: #${quorumInfo.targetHeight})`
          }
        }

        if (
          !decodedTx ||
          !Array.isArray(decodedTx.vin) ||
          decodedTx.vin.length === 0 ||
          !Array.isArray(decodedTx.vout) ||
          decodedTx.vout.length === 0
        ) {
          return { success: false, error: 'Decoded transaction has no inputs or outputs' }
        }

        const cleanTargetAddress = normalizeKristaAddress(String(targetAddress).trim())
        const requestedAmount = Number(amount)
        if (
          !cleanTargetAddress ||
          !isValidKristaAddress(cleanTargetAddress, quorumInfo.chain) ||
          !Number.isFinite(requestedAmount) ||
          requestedAmount <= 0 ||
          requestedAmount > 210_000_000
        ) {
          return { success: false, error: 'Invalid targetAddress or amount' }
        }

        const proposals = readProposalsAtomically()
        const pendingProposals = proposals.filter((p: any) => p.status === 'pending')
        if (pendingProposals.length >= 50) {
          return { success: false, error: 'Maximum pending proposals limit (50) reached' }
        }
        if (
          proposals.some(
            (p: any) => String(p.txHash).toLowerCase() === cleanTxHash && p.status !== 'failed'
          )
        ) {
          return { success: false, error: 'Proposal with this txHash already exists' }
        }

        const pendingOutpoints = new Set<string>()
        for (const p of pendingProposals) {
          const outpoints = Array.isArray(p.inputOutpoints)
            ? p.inputOutpoints
            : extractInputOutpoints(String(p.rawTxHex || ''))
          for (const pt of outpoints) {
            pendingOutpoints.add(String(pt).toLowerCase())
          }
        }
        const currentTxOutpoints = new Set<string>()

        for (let i = 0; i < decodedTx.vin.length; i++) {
          const vin = decodedTx.vin[i]
          if (!vin.txid || vin.vout === undefined) {
            return {
              success: false,
              error: 'Invalid coinbase or missing input outpoint in proposal transaction'
            }
          }
          const outpointKey = `${String(vin.txid).toLowerCase()}:${Number(vin.vout)}`
          if (pendingOutpoints.has(outpointKey) || currentTxOutpoints.has(outpointKey)) {
            return {
              success: false,
              error: `Input UTXO ${outpointKey} is already claimed by another pending proposal`
            }
          }
          currentTxOutpoints.add(outpointKey)

          // Check UTXO is unspent and belongs to Developer Fund Address
          const txOut = await callRpc('gettxout', [vin.txid, Number(vin.vout), true])
          if (!txOut) {
            return {
              success: false,
              error: `Input UTXO ${vin.txid}:${vin.vout} is already spent or does not exist`
            }
          }
          const outAddresses: string[] =
            txOut.scriptPubKey?.addresses ||
            (txOut.scriptPubKey?.address ? [txOut.scriptPubKey.address] : [])
          if (!outAddresses.includes(quorumInfo.developerFundAddress)) {
            return {
              success: false,
              error: `Input UTXO ${vin.txid}:${vin.vout} does not belong to Developer Fund (${quorumInfo.developerFundAddress})`
            }
          }

          // Check scriptSig contains strictly <treasurySig> <treasuryPubKey> with no malleable trailing pushes/opcodes
          const strictScriptSig = extractScriptSigPushesStrict(vin.scriptSig?.hex || '')
          if (!strictScriptSig.valid || strictScriptSig.pushes.length !== 2) {
            return {
              success: false,
              error: `Input #${i} scriptSig must strictly contain <treasurySig> <treasuryPubKey> (${strictScriptSig.error || 'unexpected push count'})`
            }
          }
          const pushes = strictScriptSig.pushes
          const treasuryVerify = verifyTreasuryInputSignature(
            cleanRawHex,
            i,
            pushes[0]!,
            pushes[1]!,
            quorumInfo.treasuryPubKey
          )
          if (!treasuryVerify.valid) {
            return {
              success: false,
              error: `Input #${i} invalid Treasury signature: ${treasuryVerify.error}`
            }
          }
        }

        // 3. Verify decodedTx.vout matches targetAddress and amount (only targetAddress and Developer Fund change allowed)
        let targetAmountSats = 0
        for (let outIdx = 0; outIdx < decodedTx.vout.length; outIdx++) {
          const vout = decodedTx.vout[outIdx]
          const voutAddresses: string[] =
            vout.scriptPubKey?.addresses ||
            (vout.scriptPubKey?.address ? [vout.scriptPubKey.address] : [])
          if (voutAddresses.length !== 1) {
            return {
              success: false,
              error: `Output #${outIdx} must have a single standard destination address`
            }
          }
          const outAddr = normalizeKristaAddress(voutAddresses[0]!)
          const valNum = Number(vout.value)
          const outSats = Number.isFinite(valNum) ? Math.round(valNum * 1e8) : NaN
          if (!Number.isSafeInteger(outSats) || outSats <= 0) {
            return { success: false, error: `Output #${outIdx} has non-positive or invalid value` }
          }
          if (outAddr === cleanTargetAddress) {
            targetAmountSats += outSats
          } else if (outAddr !== quorumInfo.developerFundAddress) {
            return {
              success: false,
              error: `Output #${outIdx} pays unauthorized address ${outAddr}; only targetAddress (${cleanTargetAddress}) and Developer Fund change (${quorumInfo.developerFundAddress}) are allowed`
            }
          }
        }

        const requestedAmountSats = Math.round(requestedAmount * 1e8)
        if (
          !Number.isSafeInteger(requestedAmountSats) ||
          requestedAmountSats <= 0 ||
          targetAmountSats <= 0 ||
          targetAmountSats !== requestedAmountSats
        ) {
          return {
            success: false,
            error: `Proposal amount (${requestedAmount} KRISTA) does not match transaction output total to ${cleanTargetAddress} (${targetAmountSats / 1e8} KRISTA)`
          }
        }

        const newProposal = {
          id: crypto.randomUUID(),
          title: meta.title,
          purpose: meta.purpose,
          description: meta.description,
          rawTxHex: cleanRawHex,
          txHash: cleanTxHash,
          inputOutpoints: Array.from(currentTxOutpoints),
          targetAddress: cleanTargetAddress,
          amount: targetAmountSats / 1e8,
          signatures: [],
          status: 'pending',
          createdAt: new Date().toISOString()
        }

        proposals.push(newProposal)
        writeProposalsAtomically(proposals)

        return { success: true, proposal: newProposal }
      } finally {
        releaseLock()
      }
    }

    if (action === 'sign') {
      const rateCheck = checkApiRateLimit('proposals-sign', clientIp, 30, 60_000)
      if (!rateCheck.allowed) {
        setResponseStatus(event, 429)
        return {
          success: false,
          error: `Rate limit exceeded. Try again in ${rateCheck.retryAfterSec}s.`
        }
      }

      const releaseLock = acquireProposalLock('proposals-write')
      if (!releaseLock) {
        setResponseStatus(event, 409)
        return {
          success: false,
          error: 'Another signature operation is currently in progress. Please retry.'
        }
      }

      try {
        const { proposalId, txhash, outidx, pubkey, signature } = body as Record<string, any>
        if (!proposalId || !txhash || outidx === undefined || !pubkey || !signature) {
          return { success: false, error: 'Missing parameters' }
        }
        const cleanProposalId = String(proposalId).trim()
        const cleanTxhash = String(txhash).trim().toLowerCase()
        const cleanPubkey = String(pubkey).trim()
        const cleanSignature = String(signature).trim()
        const cleanOutidx = Number(outidx)

        if (
          cleanProposalId.length > 64 ||
          !/^[0-9a-fA-F]{64}$/.test(cleanTxhash) ||
          !Number.isInteger(cleanOutidx) ||
          cleanOutidx < 0 ||
          !/^[0-9a-fA-F]{66,130}$/.test(cleanPubkey) ||
          !/^[0-9a-fA-F]{290,1024}$/.test(cleanSignature)
        ) {
          return { success: false, error: 'Invalid signature parameter format' }
        }

        const proposals = readProposalsAtomically()
        const proposal = proposals.find((p: any) => p.id === cleanProposalId)
        if (!proposal) {
          return { success: false, error: 'Proposal not found' }
        }
        if (proposal.status !== 'pending') {
          return { success: false, error: 'Proposal is not pending' }
        }

        // 1. Fetch active consensus quorum for next block (nSpendHeight = currentHeight + 1)
        let quorumInfo: any
        try {
          quorumInfo = await fetchActiveQuorumForSpend()
        } catch (err: any) {
          return {
            success: false,
            error: `Failed to fetch active quorum: ${sanitizeRpcErrorMessage(err)}`
          }
        }

        if (
          quorumInfo.treasuryGovernanceStartHeight &&
          quorumInfo.targetHeight < quorumInfo.treasuryGovernanceStartHeight
        ) {
          return {
            success: false,
            error: `Developer Fund spending is not active until block #${quorumInfo.treasuryGovernanceStartHeight} (current spend height: #${quorumInfo.targetHeight})`
          }
        }

        // 2. Verify that (txhash, outidx, pubkey|operatorPubKey) is an elected member of the active quorum
        const electedMember = quorumInfo.members.find(
          (m: any) =>
            String(m.txhash).toLowerCase() === cleanTxhash &&
            Number(m.outidx) === cleanOutidx &&
            (pubkeysMatch(String(m.pubkey), cleanPubkey) ||
              (m.operatorPubKey && blsPubKeysMatch(String(m.operatorPubKey), cleanPubkey)))
        )
        if (!electedMember) {
          return {
            success: false,
            error: 'Signer is not an elected member of the active quorum for the next block'
          }
        }

        // 3. Prune any stale signatures from previous quorum epochs so epoch boundaries never brick the proposal
        proposal.signatures = (proposal.signatures || []).filter((s: any) => {
          const stillInQuorum = quorumInfo.members.find(
            (m: any) =>
              String(m.txhash).toLowerCase() === String(s.txhash).toLowerCase() &&
              Number(m.outidx) === Number(s.outidx) &&
              (pubkeysMatch(String(m.pubkey), String(s.pubkey)) ||
                (m.operatorPubKey && blsPubKeysMatch(String(m.operatorPubKey), String(s.pubkey))))
          )
          if (!stillInQuorum) return false
          return verifyAndParseBLSSignedData(
            s.signature,
            proposal.txHash,
            stillInQuorum.pubkey,
            stillInQuorum.operatorPubKey
          ).valid
        })

        // 4. Check if already signed by this masternode in the current active quorum
        const alreadySigned = proposal.signatures.some(
          (s: any) =>
            String(s.txhash).toLowerCase() === String(electedMember.txhash).toLowerCase() &&
            Number(s.outidx) === Number(electedMember.outidx)
        )
        if (alreadySigned) {
          return { success: false, error: 'Already signed by this masternode' }
        }

        // 5. Verify KTDIP3 operator BLS or hybrid BLS12-381 + secp256k1 signature (CBLSSignedData)
        const verifyResult = verifyAndParseBLSSignedData(
          cleanSignature,
          proposal.txHash,
          electedMember.pubkey,
          electedMember.operatorPubKey
        )
        if (!verifyResult.valid) {
          return {
            success: false,
            error: verifyResult.error || 'Invalid BLS12-381 / ECDSA quorum signature'
          }
        }

        // Save the signature using canonical quorum member fields
        proposal.signatures.push({
          txhash: electedMember.txhash,
          outidx: Number(electedMember.outidx),
          pubkey: cleanSignature.length === 290 && electedMember.operatorPubKey
            ? electedMember.operatorPubKey
            : electedMember.pubkey,
          operatorPubKey: electedMember.operatorPubKey,
          signature: cleanSignature,
          timestamp: Date.now()
        })

        const threshold = quorumInfo.threshold

        if (proposal.signatures.length >= threshold) {
          // Build canonical O(1) Compact Aggregated (0x02, 99B) or Hybrid Bootstrap (0x03) CQuorumSignature
          const qsigBuild = buildCompactQuorumSignatureBytes(
            proposal.txHash,
            quorumInfo.members,
            proposal.signatures
          )
          if (!qsigBuild.valid || !qsigBuild.qsigBytes) {
            return {
              success: false,
              error: qsigBuild.error || 'Failed to assemble compact O(1) CQuorumSignature'
            }
          }

          const qsigPush = concatBytes(
            getPushDataPrefixBytes(qsigBuild.qsigBytes.length),
            qsigBuild.qsigBytes
          )

          const finalTxBuf = injectQuorumSigIntoRawTxBytes(proposal.rawTxHex, qsigPush)
          const finalTxHex = bytesToHex(finalTxBuf)

          try {
            const broadcastResult = await callRpc('sendrawtransaction', [finalTxHex])
            proposal.status = 'broadcasted'
            proposal.finalTxid = broadcastResult
            proposal.broadcastTxId = broadcastResult
            proposal.finalTxHex = finalTxHex
            proposal.quorumFormat = qsigBuild.format
            proposal.quorumSigBytesLength = qsigBuild.qsigBytes.length
            delete proposal.error
            delete proposal.broadcastError
          } catch (broadcastErr: any) {
            // Do not permanently lock the proposal in 'failed' state if the UTXO is still unspent
            const safeErr = sanitizeRpcErrorMessage(broadcastErr)
            proposal.error = safeErr
            proposal.broadcastError = safeErr
            try {
              const decoded = await callRpc('decoderawtransaction', [proposal.rawTxHex])
              const vins = Array.isArray(decoded?.vin) ? decoded.vin : []
              for (const vin of vins) {
                if (!vin?.txid || vin.vout === undefined) continue
                const txOut = await callRpc('gettxout', [vin.txid, Number(vin.vout), true])
                if (!txOut) {
                  proposal.status = 'failed'
                  break
                }
              }
            } catch {
              // Keep status = 'pending' so quorum members can retry after epoch/sync transition
            }
          }
        }

        writeProposalsAtomically(proposals)
        return { success: true, proposal }
      } finally {
        releaseLock()
      }
    }

    return { success: false, error: 'Unsupported action' }
  }

  setResponseStatus(event, 405)
  return { error: 'Method not allowed' }
})
