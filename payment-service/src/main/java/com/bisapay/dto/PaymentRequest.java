package com.bisapay.dto;

import jakarta.validation.constraints.*;

public record PaymentRequest(
    @NotBlank(message = "merchantId es obligatorio")
    String merchantId,

    @Positive(message = "El monto debe ser mayor a 0")
    double amount,

    @NotBlank
    @Size(min = 3, max = 3)
    String currency,

    @NotBlank(message = "La descripción es obligatoria")
    String description,

    @NotBlank
    @Pattern(regexp = "\\d{4}", message = "card_last4 debe tener exactamente 4 dígitos")
    String cardLast4,

    @NotBlank(message = "El nombre del titular es obligatorio")
    String cardholder
) {}
