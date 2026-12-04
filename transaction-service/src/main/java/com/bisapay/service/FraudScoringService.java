package com.bisapay.service;

import org.springframework.stereotype.Service;

/**
 * Motor de puntuación de fraude (demo).
 * En producción: modelo ML / reglas + feature store.
 */
@Service
public class FraudScoringService {

    private static final double RISK_THRESHOLD = 0.80;
    private static final String MAGIC_DECLINE_CARD = "0000";

    /**
     * Calcula un risk score entre 0.0 y 1.0.
     * Montos > 1000 aumentan el riesgo proporcionalmente.
     */
    public double score(double amount, String cardLast4) {
        if (MAGIC_DECLINE_CARD.equals(cardLast4)) return 1.0;
        return Math.min(1.0, amount / 2000.0);
    }

    public boolean isApproved(double amount, String cardLast4) {
        return score(amount, cardLast4) <= RISK_THRESHOLD;
    }
}
