package com.bisapay.service;

import com.bisapay.model.LedgerEntry;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Ledger append-only en memoria con cadena de hashes SHA-256.
 * Cada asiento incluye el hash del asiento anterior → cualquier
 * modificación retroactiva rompe la cadena (concepto de no repudio).
 *
 * En producción: Aurora PostgreSQL con INSERT-only, S3 Object Lock (WORM).
 */
@Service
public class LedgerService {

    private static final String GENESIS_HASH = "0".repeat(64);

    private final List<LedgerEntry>  entries  = new CopyOnWriteArrayList<>();
    private final AtomicLong         seq      = new AtomicLong(0);
    private volatile String          lastHash = GENESIS_HASH;

    public synchronized LedgerEntry record(Map<String, Object> data) {
        String txnId     = String.valueOf(data.get("transactionId"));
        double amount    = Double.parseDouble(String.valueOf(data.get("amount")));
        String merchant  = String.valueOf(data.get("merchantId"));
        String timestamp = String.valueOf(data.get("timestamp"));
        String type      = String.valueOf(data.getOrDefault("type", "PAYMENT"));

        long seqNo = seq.incrementAndGet();
        String hash = computeHash(seqNo, txnId, amount, merchant, timestamp, lastHash);

        LedgerEntry entry = new LedgerEntry();
        entry.setSequence(seqNo);
        entry.setTransactionId(txnId);
        entry.setAmount(amount);
        entry.setMerchantId(merchant);
        entry.setType(type);
        entry.setTimestamp(timestamp);
        entry.setPreviousHash(lastHash);
        entry.setHash(hash);

        entries.add(entry);
        lastHash = hash;
        return entry;
    }

    public List<LedgerEntry> getAll() {
        return Collections.unmodifiableList(entries);
    }

    public boolean verifyChain() {
        String prev = GENESIS_HASH;
        for (LedgerEntry e : entries) {
            String expected = computeHash(
                e.getSequence(), e.getTransactionId(), e.getAmount(),
                e.getMerchantId(), e.getTimestamp(), prev);
            if (!expected.equals(e.getHash())) return false;
            prev = e.getHash();
        }
        return true;
    }

    private String computeHash(long seq, String txnId, double amount,
                                String merchant, String ts, String prevHash) {
        String raw = seq + "|" + txnId + "|" + amount + "|" + merchant + "|" + ts + "|" + prevHash;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(raw.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no disponible", e);
        }
    }
}
