package com.zhuque.secguard.governance.domain.port;

import com.zhuque.secguard.governance.domain.model.dts.DtsSettings;
import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;

public interface ExternalDtsGateway {
    void dispatchIfConfigured(DtsTicket ticket, DtsSettings settings);
}
