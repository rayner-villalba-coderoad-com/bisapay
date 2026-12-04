package com.bisapay;

import com.bisapay.model.LedgerEntry;
import com.bisapay.service.LedgerService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.*;

class LedgerServiceTest {

    LedgerService service;

    @BeforeEach
    void setUp() { service = new LedgerService(); }

    Map<String, Object> entry(String id, double amount) {
        return Map.of("transactionId", id, "amount", amount,
            "merchantId", "m-001", "timestamp", Instant.now().toString(), "type", "PAYMENT");
    }

    @Test
    void testRecordReturnsHash() {
        LedgerEntry e = service.record(entry("TXN-001", 100.0));
        assertThat(e.getHash()).hasSize(64);
        assertThat(e.getSequence()).isEqualTo(1);
    }

    @Test
    void testChainHashLinkage() {
        LedgerEntry e1 = service.record(entry("TXN-001", 100.0));
        LedgerEntry e2 = service.record(entry("TXN-002", 200.0));
        assertThat(e2.getPreviousHash()).isEqualTo(e1.getHash());
    }

    @Test
    void testVerifyChainValid() {
        service.record(entry("TXN-001", 100.0));
        service.record(entry("TXN-002", 200.0));
        assertThat(service.verifyChain()).isTrue();
    }

    @Test
    void testListAll() {
        service.record(entry("TXN-001", 50.0));
        service.record(entry("TXN-002", 75.0));
        assertThat(service.getAll()).hasSize(2);
    }
}
