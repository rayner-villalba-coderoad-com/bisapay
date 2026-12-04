package com.bisapay.service;

import com.bisapay.client.LedgerClient;
import com.bisapay.dto.PaymentRequest;
import com.bisapay.dto.PaymentResponse;
import com.bisapay.exception.TransactionNotFoundException;
import com.bisapay.model.Transaction;
import com.bisapay.repository.TransactionRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;

@Service
public class TransactionService {

    private final TransactionRepository repository;
    private final FraudScoringService fraudScoring;
    private final TokenizationService tokenization;
    private final LedgerClient ledgerClient;

    public TransactionService(TransactionRepository repository,
                              FraudScoringService fraudScoring,
                              TokenizationService tokenization,
                              LedgerClient ledgerClient) {
        this.repository    = repository;
        this.fraudScoring  = fraudScoring;
        this.tokenization  = tokenization;
        this.ledgerClient  = ledgerClient;
    }

    public PaymentResponse process(PaymentRequest req) {
        String txnId = "TXN-" + UUID.randomUUID().toString().replace("-", "").substring(0, 12).toUpperCase();
        String token = tokenization.tokenize(req.cardLast4(), txnId);
        Instant ts   = Instant.now();

        Transaction.Status status = fraudScoring.isApproved(req.amount(), req.cardLast4())
            ? Transaction.Status.APPROVED
            : Transaction.Status.DECLINED;

        // Registrar en ledger (sólo pagos aprobados)
        String ledgerHash = "N/A";
        if (status == Transaction.Status.APPROVED) {
            Map<String, Object> entry = Map.of(
                "transactionId", txnId,
                "amount", req.amount(),
                "merchantId", req.merchantId(),
                "timestamp", ts.toString(),
                "type", "PAYMENT"
            );
            Map<String, String> ledgerResult = ledgerClient.recordEntry(entry);
            ledgerHash = ledgerResult.getOrDefault("hash", "N/A");
        }

        Transaction txn = new Transaction();
        txn.setTransactionId(txnId);
        txn.setStatus(status);
        txn.setAmount(req.amount());
        txn.setCurrency(req.currency());
        txn.setMerchantId(req.merchantId());
        txn.setDescription(req.description());
        txn.setToken(token);
        txn.setLedgerHash(ledgerHash);
        txn.setTimestamp(ts);
        txn.setCardLast4(req.cardLast4());
        txn.setCardholder(req.cardholder());

        repository.save(txn);

        String msg = status == Transaction.Status.APPROVED ? "Pago aprobado" : "Pago rechazado por riesgo";
        return toResponse(txn, msg);
    }

    public PaymentResponse findById(String transactionId) {
        Transaction txn = repository.findById(transactionId)
            .orElseThrow(() -> new TransactionNotFoundException(transactionId));
        return toResponse(txn, "Consulta exitosa");
    }

    public Map<String, Object> findAll() {
        List<PaymentResponse> list = repository.findAll().stream()
            .map(t -> toResponse(t, ""))
            .toList();
        return Map.of("transactions", list, "total", list.size());
    }

    public PaymentResponse refund(String transactionId, String reason) {
        Transaction txn = repository.findById(transactionId)
            .orElseThrow(() -> new TransactionNotFoundException(transactionId));

        if (txn.getStatus() != Transaction.Status.APPROVED) {
            throw new IllegalStateException("Solo se pueden devolver pagos aprobados");
        }

        txn.setStatus(Transaction.Status.REFUNDED);

        // Registrar devolución en ledger
        Map<String, Object> entry = Map.of(
            "transactionId", transactionId,
            "amount", -txn.getAmount(),
            "merchantId", txn.getMerchantId(),
            "timestamp", Instant.now().toString(),
            "type", "REFUND"
        );
        Map<String, String> ledgerResult = ledgerClient.recordEntry(entry);
        txn.setLedgerHash(ledgerResult.getOrDefault("hash", txn.getLedgerHash()));

        repository.save(txn);
        return toResponse(txn, "Devolución procesada: " + reason);
    }

    private PaymentResponse toResponse(Transaction txn, String msg) {
        return new PaymentResponse(
            txn.getTransactionId(),
            txn.getStatus().name(),
            txn.getAmount(),
            txn.getCurrency(),
            txn.getMerchantId(),
            txn.getDescription(),
            txn.getToken(),
            txn.getLedgerHash(),
            txn.getTimestamp().toString(),
            msg
        );
    }
}
