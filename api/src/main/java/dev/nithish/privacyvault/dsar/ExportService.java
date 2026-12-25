package dev.nithish.privacyvault.dsar;

import dev.nithish.privacyvault.audit.AuditAction;
import dev.nithish.privacyvault.audit.AuditService;
import dev.nithish.privacyvault.crypto.FieldCrypto;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

/** FR-6.4: builds exports for IN_PROGRESS export requests and serves each one exactly once within 24 hours. */
@Service
public class ExportService {

    private static final Logger log = LoggerFactory.getLogger(ExportService.class);

    public record Download(byte[] zip, Instant createdAt) {
    }

    private final DsarRepository requests;
    private final ExportFileRepository files;
    private final ExportBuilder builder;
    private final FieldCrypto crypto;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final AuditService audit;

    public ExportService(DsarRepository requests, ExportFileRepository files, ExportBuilder builder,
            FieldCrypto crypto, TransactionTemplate tx, Clock clock, AuditService audit) {
        this.audit = audit;
        this.requests = requests;
        this.files = files;
        this.builder = builder;
        this.crypto = crypto;
        this.tx = tx;
        this.clock = clock;
    }

    /** Called by the scheduled job. Each request in its own transaction, so one failure does not block others. */
    public int processPending() {
        int done = 0;
        for (DsarRequest r : requests.findByTypeAndStatus(DsarType.EXPORT, DsarStatus.IN_PROGRESS)) {
            try {
                tx.executeWithoutResult(s -> build(r.getId()));
                done++;
            } catch (RuntimeException e) {
                log.error("Export failed for request {}", r.getId(), e); // id only; stays IN_PROGRESS, retried
            }
        }
        if (done > 0) {
            log.info("job=export built={}", done);
        }
        return done;
    }

    private void build(UUID requestId) {
        var r = requests.findById(requestId).orElseThrow();
        if (r.getStatus() != DsarStatus.IN_PROGRESS || r.getUserId() == null) {
            return;
        }
        Instant now = clock.instant();
        byte[] zip = builder.build(r.getUserId(), now);
        files.save(new ExportFile(r.getId(), r.getUserId(), crypto.encryptBytes(r.getUserId(), zip), zip.length, now));
        r.moveTo(DsarStatus.COMPLETED, now);
        audit.record(AuditAction.EXPORT_GENERATED, null, r.getUserId(), "dsar:" + r.getId());
        audit.record(AuditAction.DSAR_COMPLETED, null, r.getUserId(), "dsar:" + r.getId());
    }

    @Transactional(readOnly = true)
    public Optional<ExportFile> fileFor(UUID requestId) {
        return files.findByRequestId(requestId);
    }

    /**
     * The one-time download. The request must be the caller's own (checked by the caller via DsarService.mine).
     *
     * @throws ExportGoneException if it was already downloaded, expired, or never built
     */
    @Transactional
    public Download download(UUID userId, UUID requestId) {
        Instant now = clock.instant();
        ExportFile f = files.findByRequestId(requestId).filter(x -> userId.equals(x.getUserId()))
                .orElseThrow(ExportGoneException::new);
        if (!f.isAvailable(now)) {
            throw new ExportGoneException();
        }
        byte[] ciphertext = f.getContentEnc();
        if (files.claimDownload(f.getId(), now) != 1) { // lost a race with a parallel download
            throw new ExportGoneException();
        }
        audit.record(AuditAction.EXPORT_DOWNLOADED, userId, userId, "dsar:" + requestId);
        return new Download(crypto.decryptBytes(userId, ciphertext), f.getCreatedAt());
    }
}
