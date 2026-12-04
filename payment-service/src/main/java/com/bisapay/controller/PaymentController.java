package com.bisapay.controller;

import com.bisapay.client.TransactionClient;
import com.bisapay.dto.PaymentRequest;
import com.bisapay.dto.PaymentResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Payment Service – expone la API de pagos al exterior.
 * Delega el procesamiento al Transaction Service vía Feign.
 */
@RestController
@RequestMapping("/v1/payments")
public class PaymentController {

    private final TransactionClient transactionClient;

    public PaymentController(TransactionClient transactionClient) {
        this.transactionClient = transactionClient;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public PaymentResponse createPayment(@Valid @RequestBody PaymentRequest request) {
        return transactionClient.processTransaction(request);
    }

    @GetMapping("/{transactionId}")
    public PaymentResponse getPayment(@PathVariable String transactionId) {
        return transactionClient.getTransaction(transactionId);
    }

    @GetMapping
    public Map<String, Object> listPayments() {
        return transactionClient.listTransactions();
    }

    @PostMapping("/{transactionId}/refund")
    public PaymentResponse refundPayment(@PathVariable String transactionId,
                                         @RequestBody Map<String, String> body) {
        return transactionClient.refundTransaction(transactionId, body);
    }
}
