package com.bisapay.controller;

import com.bisapay.model.LedgerEntry;
import com.bisapay.service.LedgerService;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/v1/ledger")
public class LedgerController {

    private final LedgerService service;

    public LedgerController(LedgerService service) {
        this.service = service;
    }

    /** Registrar un asiento */
    @PostMapping("/entries")
    public Map<String, String> record(@RequestBody Map<String, Object> data) {
        LedgerEntry entry = service.record(data);
        return Map.of(
            "hash",     entry.getHash(),
            "sequence", String.valueOf(entry.getSequence())
        );
    }

    /** Consultar todo el ledger */
    @GetMapping("/entries")
    public Map<String, Object> getAll() {
        List<LedgerEntry> all = service.getAll();
        return Map.of("entries", all, "total", all.size());
    }

    /** Verificar integridad de la cadena */
    @GetMapping("/verify")
    public Map<String, Object> verify() {
        boolean valid = service.verifyChain();
        return Map.of(
            "valid",   valid,
            "entries", service.getAll().size(),
            "message", valid ? "Cadena íntegra ✓" : "⚠ Cadena comprometida"
        );
    }
}
