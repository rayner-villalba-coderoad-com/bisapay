package com.bisapay.dto;

public record PaymentResponse(
    String transactionId,
    String status,
    double amount,
    String currency,
    String merchantId,
    String description,
    String token,
    String ledgerHash,
    String timestamp,
    String message
) {}
