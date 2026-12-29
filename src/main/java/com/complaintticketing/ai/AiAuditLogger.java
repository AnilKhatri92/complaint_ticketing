package com.complaintticketing.ai;

import java.math.BigDecimal;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
class AiAuditLogger {

    private final JdbcClient jdbc;

    AiAuditLogger(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public UUID begin(AiGatewayService.Context context, String model) {
        return jdbc.sql("""
                INSERT INTO ai_invocation_logs (ticket_id, requested_by, task_type, model_name, status)
                VALUES (?, ?, ?, ?, 'STARTED')
                RETURNING id
                """).param(context.ticketId()).param(context.userId()).param(context.task().name()).param(model)
                .query(UUID.class).single();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void finish(UUID id, AiGatewayService.Status status, long latencyMillis, Integer inputTokens,
                       Integer outputTokens, BigDecimal confidence) {
        int updated = jdbc.sql("""
                UPDATE ai_invocation_logs
                SET status = ?, latency_ms = ?, prompt_tokens = ?, completion_tokens = ?, confidence_score = ?,
                    completed_at = clock_timestamp()
                WHERE id = ? AND status = 'STARTED'
                """).param(status.name()).param(latencyMillis).param(inputTokens).param(outputTokens)
                .param(confidence).param(id).update();
        if (updated != 1) {
            throw new IllegalStateException("AI invocation audit entry is not pending");
        }
    }
}
