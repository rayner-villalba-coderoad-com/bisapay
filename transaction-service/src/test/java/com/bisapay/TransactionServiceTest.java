package com.bisapay;

import com.bisapay.client.LedgerClient;
import com.bisapay.dto.PaymentRequest;
import com.bisapay.dto.PaymentResponse;
import com.bisapay.exception.TransactionNotFoundException;
import com.bisapay.repository.TransactionRepository;
import com.bisapay.service.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.*;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;

@ExtendWith(MockitoExtension.class)
class TransactionServiceTest {

    @Mock LedgerClient ledgerClient;
    @InjectMocks TransactionService service;

    private TransactionRepository repo;
    private FraudScoringService fraud;
    private TokenizationService tokenization;

    @BeforeEach
    void setUp() {
        repo         = new TransactionRepository();
        fraud        = new FraudScoringService();
        tokenization = new TokenizationService();
        service      = new TransactionService(repo, fraud, tokenization, ledgerClient);
        lenient().when(ledgerClient.recordEntry(any())).thenReturn(Map.of("hash", "abc123def456"));
    }

    private PaymentRequest req(String card, double amount) {
        return new PaymentRequest("merchant-001", amount, "BOB",
            "Test", card, "Test User");
    }

    @Test
    void testApproved() {
        PaymentResponse r = service.process(req("1234", 100.0));
        assertThat(r.status()).isEqualTo("APPROVED");
        assertThat(r.transactionId()).startsWith("TXN-");
        assertThat(r.token()).startsWith("TOK-");
        assertThat(r.ledgerHash()).isEqualTo("abc123def456");
    }

    @Test
    void testDeclinedMagicCard() {
        PaymentResponse r = service.process(req("0000", 100.0));
        assertThat(r.status()).isEqualTo("DECLINED");
    }

    @Test
    void testDeclinedHighAmount() {
        PaymentResponse r = service.process(req("1234", 1700.0));
        assertThat(r.status()).isEqualTo("DECLINED");
    }

    @Test
    void testFindById() {
        String id = service.process(req("1234", 50.0)).transactionId();
        PaymentResponse r = service.findById(id);
        assertThat(r.transactionId()).isEqualTo(id);
    }

    @Test
    void testFindByIdNotFound() {
        assertThatThrownBy(() -> service.findById("TXN-NOTEXISTS"))
            .isInstanceOf(TransactionNotFoundException.class);
    }

    @Test
    void testListAll() {
        service.process(req("1234", 50.0));
        service.process(req("1234", 60.0));
        Map<String, Object> r = service.findAll();
        assertThat((int) r.get("total")).isEqualTo(2);
    }

    @Test
    void testRefund() {
        String id = service.process(req("1234", 80.0)).transactionId();
        PaymentResponse r = service.refund(id, "Cliente devuelve");
        assertThat(r.status()).isEqualTo("REFUNDED");
    }

    @Test
    void testRefundDeclinedFails() {
        String id = service.process(req("0000", 80.0)).transactionId();
        assertThatThrownBy(() -> service.refund(id, "razón"))
            .isInstanceOf(IllegalStateException.class);
    }
}
