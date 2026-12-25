package dev.nithish.privacyvault.audit;

import dev.nithish.privacyvault.dsar.ExportBuilder;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;

/** audit.json in the export: events done by or concerning the user (CLAUDE.md: "audit about the user"). */
@Component
public class AuditExportSection implements ExportBuilder.Section {

    private final AuditRepository events;

    public AuditExportSection(AuditRepository events) {
        this.events = events;
    }

    @Override
    public String fileName() {
        return "audit.json";
    }

    @Override
    public Object data(UUID userId) {
        return events.findForUser(userId, PageRequest.of(0, 10_000)).stream()
                .map(e -> new ActivityController.ActivityView(e.getTs(), e.getAction(), e.getTarget(), e.getIpTrunc(),
                        e.getResult(), e.getActorId() == null ? "system"
                                : e.getActorId().equals(userId) ? "you" : "administrator"))
                .toList();
    }
}
