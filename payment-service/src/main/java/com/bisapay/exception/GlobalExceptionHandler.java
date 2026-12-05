package com.bisapay.exception;

import feign.FeignException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.stream.Collectors;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    private final ObjectMapper objectMapper;

    public GlobalExceptionHandler(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ProblemDetail handleValidation(MethodArgumentNotValidException ex) {
        String detail = ex.getBindingResult().getFieldErrors().stream()
            .map(e -> e.getField() + ": " + e.getDefaultMessage())
            .collect(Collectors.joining(", "));
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.UNPROCESSABLE_ENTITY, detail);
        pd.setTitle("Validation Error");
        return pd;
    }

    /**
     * JSON mal formado o con tipos inválidos (p. ej. "amount": null; Jackson 3 rechaza null en
     * primitivos por defecto). Es un error del cliente: 400 sin el mensaje del parser (CWE-209).
     */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ProblemDetail handleUnreadable(HttpMessageNotReadableException ex) {
        log.debug("Cuerpo de la petición ilegible", ex);
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST,
            "El cuerpo de la petición no es un JSON válido para esta operación.");
        pd.setTitle("Bad Request");
        return pd;
    }

    /**
     * Errores de transaction-service: los 4xx se propagan con su estado y el "detail"
     * de negocio del servicio aguas abajo; los 5xx/timeouts se devuelven como 502 genérico.
     * Nunca se expone el mensaje de Feign (incluye URLs y topología interna, CWE-209).
     */
    @ExceptionHandler(FeignException.class)
    public ProblemDetail handleDownstream(FeignException ex) {
        HttpStatus status = HttpStatus.resolve(ex.status());
        if (status != null && status.is4xxClientError()) {
            ProblemDetail pd = ProblemDetail.forStatusAndDetail(status, downstreamDetail(ex, status));
            pd.setTitle(status.getReasonPhrase());
            return pd;
        }
        log.error("Fallo llamando a transaction-service (status={})", ex.status(), ex);
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_GATEWAY,
            "El servicio de transacciones no está disponible. Intenta nuevamente.");
        pd.setTitle("Bad Gateway");
        return pd;
    }

    @ExceptionHandler(Exception.class)
    public ProblemDetail handleGeneric(Exception ex) {
        log.error("Error no controlado", ex);
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(
            HttpStatus.INTERNAL_SERVER_ERROR, "Error interno. Contacta a soporte si persiste.");
        pd.setTitle("Internal Error");
        return pd;
    }

    private String downstreamDetail(FeignException ex, HttpStatus status) {
        try {
            JsonNode body = objectMapper.readTree(ex.contentUTF8());
            if (body != null && body.hasNonNull("detail")) {
                return body.get("detail").asString();
            }
        } catch (Exception parseError) {
            log.debug("Respuesta de transaction-service no es ProblemDetail", parseError);
        }
        return status.getReasonPhrase();
    }
}
