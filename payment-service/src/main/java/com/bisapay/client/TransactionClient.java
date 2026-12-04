package com.bisapay.client;

import com.bisapay.dto.PaymentRequest;
import com.bisapay.dto.PaymentResponse;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@FeignClient(name = "transaction-service", url = "${transaction-service.url}")
public interface TransactionClient {

    @PostMapping("/v1/transactions")
    PaymentResponse processTransaction(@RequestBody PaymentRequest request);

    @GetMapping("/v1/transactions/{transactionId}")
    PaymentResponse getTransaction(@PathVariable String transactionId);

    @GetMapping("/v1/transactions")
    Map<String, Object> listTransactions();

    @PostMapping("/v1/transactions/{transactionId}/refund")
    PaymentResponse refundTransaction(@PathVariable String transactionId,
                                      @RequestBody Map<String, String> body);
}
