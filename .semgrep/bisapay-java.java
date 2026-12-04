// Casos de prueba de las reglas de .semgrep/bisapay-java.yml (semgrep --test .semgrep/).
// Código intencionalmente vulnerable: está excluido del escaneo (.semgrepignore) y de CodeQL.
package fixtures;

class Fixture {
    private static final Logger log = LoggerFactory.getLogger(Fixture.class);

    void logsCardholder(PaymentRequest req) {
        // ruleid: bisapay-cardholder-data-in-logs
        log.info("pago de {}", req.cardholder());

        String last4 = req.cardLast4();
        // ruleid: bisapay-cardholder-data-in-logs
        System.out.println("tarjeta=" + last4);
    }

    void logsEntity(Transaction txn) {
        // ruleid: bisapay-cardholder-data-in-logs
        log.debug("txn titular {}", txn.getCardholder());
    }

    void safeLogging(PaymentRequest req) {
        // ok: bisapay-cardholder-data-in-logs
        log.info("pago de {}", Masking.mask(req.cardholder()));
        // ok: bisapay-cardholder-data-in-logs
        log.info("comercio {}", req.merchantId());
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail generic(Exception ex) {
        // ruleid: bisapay-exception-detail-leak
        return ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR, ex.getMessage());
    }

    @ExceptionHandler(IllegalStateException.class)
    public ProblemDetail business(IllegalStateException ex) {
        // ok: bisapay-exception-detail-leak
        return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, ex.getMessage());
    }
}
