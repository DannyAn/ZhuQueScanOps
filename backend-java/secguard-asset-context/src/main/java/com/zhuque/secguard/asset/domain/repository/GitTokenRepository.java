package com.zhuque.secguard.asset.domain.repository;

import com.zhuque.secguard.asset.domain.model.token.GitToken;

import java.util.List;
import java.util.Optional;

public interface GitTokenRepository {
    List<GitToken> findAllOrderByCreatedDesc();
    Optional<GitToken> findById(String id);
    GitToken save(GitToken token);
    void deleteById(String id);
    long count();
}
