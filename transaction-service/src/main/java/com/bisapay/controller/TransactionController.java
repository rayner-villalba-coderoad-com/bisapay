package com.bisapay.controller;

import com.bisapay.dto.PaymentRequest;
import com.bisapay.dto.PaymentResponse;
import com.bisapay.service.TransactionService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/v1/transactions")
public class TransactionController {

    private final TransactionService service;

    public TransactionController(TransactionService service) {
        this.service = service;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public PaymentResponse processTransaction(@Valid @RequestBody PaymentRequest request) {
        return service.process(request);
    }

    @GetMapping("/{transactionId}")
    public PaymentResponse getTransaction(@PathVariable String transactionId) {
        return service.findById(transactionId);
    }

    @GetMapping
    public Map<String, Object> listTransactions() {
        return service.findAll();
    }

    @PostMapping("/{transactionId}/refund")
    public PaymentResponse refundTransaction(@PathVariable String transactionId,
                                              @RequestBody Map<String, String> body) {
        String reason = body.getOrDefault("reason", "Cliente solicita devolución");
        return service.refund(transactionId, reason);
    }
}
