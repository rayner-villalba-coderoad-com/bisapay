package com.bisapay.repository;

import com.bisapay.model.Transaction;
import org.springframework.stereotype.Repository;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory store (demo/POC).
 * En producción: JPA + PostgreSQL / MongoDB.
 */
@Repository
public class TransactionRepository {

    private final Map<String, Transaction> store = new ConcurrentHashMap<>();

    public Transaction save(Transaction txn) {
        store.put(txn.getTransactionId(), txn);
        return txn;
    }

    public Optional<Transaction> findById(String id) {
        return Optional.ofNullable(store.get(id));
    }

    public List<Transaction> findAll() {
        return new ArrayList<>(store.values());
    }

    public long count() {
        return store.size();
    }
}
