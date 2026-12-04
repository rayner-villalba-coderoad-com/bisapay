package com.bisapay.dto;

import jakarta.validation.constraints.*;

public record PaymentRequest(
    @NotBlank String merchantId,
    @Positive double amount,
    @NotBlank @Size(min=3,max=3) String currency,
    @NotBlank String description,
    @NotBlank @Pattern(regexp="\\d{4}") String cardLast4,
    @NotBlank String cardholder
) {}
