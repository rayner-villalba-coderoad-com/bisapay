package com.bisapay.service;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Servicio de tokenización (demo).
 * En producción: HSM + bóveda de tokens (p. ej. token-vault-svc con CloudHSM).
 */
@Service
public class TokenizationService {

    public String tokenize(String cardLast4, String transactionId) {
        try {
            String raw = cardLast4 + "-" + transactionId;
            byte[] hash = MessageDigest.getInstance("SHA-256")
                .digest(raw.getBytes(StandardCharsets.UTF_8));
            return "TOK-" + bytesToHex(hash).substring(0, 16).toUpperCase();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 no disponible", e);
        }
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
