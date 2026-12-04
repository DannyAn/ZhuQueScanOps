package com.zhuque.secguard.governance.domain.repository;

import com.zhuque.secguard.governance.domain.model.dts.DtsTicket;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface DtsTicketRepository {
    List<DtsTicket> findAllOrderByCreatedDesc();
    List<DtsTicket> findByRepoBranchIdIn(Collection<String> repoBranchIds);
    Optional<DtsTicket> findById(String id);
    DtsTicket save(DtsTicket ticket);
}
