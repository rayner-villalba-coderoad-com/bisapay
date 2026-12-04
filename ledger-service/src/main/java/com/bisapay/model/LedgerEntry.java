package com.bisapay.model;

import java.time.Instant;

public class LedgerEntry {
    private long   sequence;
    private String transactionId;
    private double amount;
    private String merchantId;
    private String type;          // PAYMENT | REFUND
    private String timestamp;
    private String hash;          // SHA-256 de este asiento + hash anterior
    private String previousHash;

    // Getters & setters
    public long   getSequence()       { return sequence; }
    public void   setSequence(long v) { this.sequence = v; }

    public String getTransactionId()       { return transactionId; }
    public void   setTransactionId(String v) { this.transactionId = v; }

    public double getAmount()       { return amount; }
    public void   setAmount(double v) { this.amount = v; }

    public String getMerchantId()       { return merchantId; }
    public void   setMerchantId(String v) { this.merchantId = v; }

    public String getType()       { return type; }
    public void   setType(String v) { this.type = v; }

    public String getTimestamp()       { return timestamp; }
    public void   setTimestamp(String v) { this.timestamp = v; }

    public String getHash()       { return hash; }
    public void   setHash(String v) { this.hash = v; }

    public String getPreviousHash()       { return previousHash; }
    public void   setPreviousHash(String v) { this.previousHash = v; }
}
