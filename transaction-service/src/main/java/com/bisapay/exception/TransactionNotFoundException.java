package com.bisapay.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

public class TransactionNotFoundException extends ResponseStatusException {
    public TransactionNotFoundException(String id) {
        super(HttpStatus.NOT_FOUND, "Transacción no encontrada: " + id);
    }
}
