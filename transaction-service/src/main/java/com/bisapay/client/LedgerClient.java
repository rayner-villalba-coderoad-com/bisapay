package com.bisapay.client;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@FeignClient(name = "ledger-service", url = "${ledger-service.url}")
public interface LedgerClient {

    @PostMapping("/v1/ledger/entries")
    Map<String, String> recordEntry(@RequestBody Map<String, Object> entry);
}
