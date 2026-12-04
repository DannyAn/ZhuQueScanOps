package com.zhuque.secguard.governance.interfaces.rest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.zhuque.secguard.governance.application.SarifIngestionService;
import com.zhuque.secguard.shared.domain.DomainException;
import com.zhuque.secguard.shared.kernel.ScanTriggerMode;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;

@RestController
@RequestMapping("/api/scans")
public class ScanIngestionController {

    private final SarifIngestionService ingestionService;
    private final ObjectMapper objectMapper;

    public ScanIngestionController(SarifIngestionService ingestionService, ObjectMapper objectMapper) {
        this.ingestionService = ingestionService;
        this.objectMapper = objectMapper;
    }

    public record PrecheckBatchRequest(
            String versionCode,
            List<String> repoBranchIds,
            Boolean probeLiveGit,
            Double changedRatio
    ) {}

    public record JsonSarifUploadRequest(
            String repoBranchId,
            String repoName,
            String branch,
            String commitSha,
            ScanTriggerMode triggerMode,
            JsonNode sarif
    ) {}

    @PostMapping(value = "/upload-sarif", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public SarifIngestionService.UploadSarifResponse uploadSarifMultipart(
            @RequestParam(value = "file", required = false) MultipartFile file,
            @RequestParam(value = "repo_branch_id", required = false) String repoBranchId,
            @RequestParam(value = "repo_name", required = false) String repoName,
            @RequestParam(value = "branch", required = false) String branch,
            @RequestParam(value = "commit_sha", required = false) String commitSha,
            @RequestParam(value = "trigger_mode", required = false) String triggerMode,
            @RequestParam(value = "sarif", required = false) String sarifJson
    ) {
        try {
            JsonNode payload;
            if (file != null && !file.isEmpty()) {
                payload = objectMapper.readTree(file.getInputStream());
            } else if (sarifJson != null && !sarifJson.isBlank()) {
                payload = objectMapper.readTree(sarifJson.getBytes(StandardCharsets.UTF_8));
            } else {
                throw new DomainException("请提供 SARIF 文件 (file) 或 JSON 字符串 (sarif)。");
            }
            ScanTriggerMode mode = "MANUAL_UPLOAD".equalsIgnoreCase(triggerMode)
                    ? ScanTriggerMode.MANUAL_UPLOAD
                    : ScanTriggerMode.CI_PUSH;
            return ingestionService.uploadSarif(repoBranchId, repoName, branch, commitSha, mode, payload);
        } catch (DomainException e) {
            throw e;
        } catch (Exception e) {
            throw new DomainException("SARIF 解析入库失败: " + e.getMessage());
        }
    }

    @PostMapping(value = "/upload-sarif", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    public SarifIngestionService.UploadSarifResponse uploadSarifJson(@RequestBody JsonSarifUploadRequest req) {
        return ingestionService.uploadSarif(
                req.repoBranchId(),
                req.repoName(),
                req.branch(),
                req.commitSha(),
                req.triggerMode() != null ? req.triggerMode() : ScanTriggerMode.CI_PUSH,
                req.sarif()
        );
    }

    @PostMapping("/precheck-batch")
    public SarifIngestionService.PrecheckBatchResponse precheckBatch(@RequestBody PrecheckBatchRequest req) {
        return ingestionService.precheckBatch(
                req.versionCode(),
                req.repoBranchIds(),
                Boolean.TRUE.equals(req.probeLiveGit()),
                req.changedRatio()
        );
    }
}
