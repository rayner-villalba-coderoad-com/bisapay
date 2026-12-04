package com.bisapay.model;

import java.time.Instant;

public class Transaction {

    public enum Status { PENDING, APPROVED, DECLINED, REFUNDED }

    private String transactionId;
    private Status status;
    private double amount;
    private String currency;
    private String merchantId;
    private String description;
    private String token;
    private String ledgerHash;
    private Instant timestamp;
    private String cardLast4;
    private String cardholder;

    public Transaction() {}

    // Getters & setters (verbose pero sin Lombok para POC puro)
    public String getTransactionId() { return transactionId; }
    public void setTransactionId(String v) { this.transactionId = v; }

    public Status getStatus() { return status; }
    public void setStatus(Status v) { this.status = v; }

    public double getAmount() { return amount; }
    public void setAmount(double v) { this.amount = v; }

    public String getCurrency() { return currency; }
    public void setCurrency(String v) { this.currency = v; }

    public String getMerchantId() { return merchantId; }
    public void setMerchantId(String v) { this.merchantId = v; }

    public String getDescription() { return description; }
    public void setDescription(String v) { this.description = v; }

    public String getToken() { return token; }
    public void setToken(String v) { this.token = v; }

    public String getLedgerHash() { return ledgerHash; }
    public void setLedgerHash(String v) { this.ledgerHash = v; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant v) { this.timestamp = v; }

    public String getCardLast4() { return cardLast4; }
    public void setCardLast4(String v) { this.cardLast4 = v; }

    public String getCardholder() { return cardholder; }
    public void setCardholder(String v) { this.cardholder = v; }
}
