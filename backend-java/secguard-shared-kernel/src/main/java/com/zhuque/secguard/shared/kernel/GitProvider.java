package com.zhuque.secguard.shared.kernel;

public enum GitProvider {
    OPEN_ZONE("Open (开放区)", "open.test.com"),
    CODEHUB_YELLOW("CodeHub (黄区)", "codehub-y.test.com"),
    CODEHUB_GREEN("CodeHub (绿区)", "codehub-g.test.com"),
    GITLAB("GitLab", "gitlab.internal.corp"),
    GITHUB("GitHub", "github.com"),
    GITEE("Gitee 企业版", "gitee.com"),
    SELF_HOSTED("自建 Git / Gerrit", "git.internal.corp");

    private final String label;
    private final String defaultDomain;

    GitProvider(String label, String defaultDomain) {
        this.label = label;
        this.defaultDomain = defaultDomain;
    }

    public String getLabel() {
        return label;
    }

    public String getDefaultDomain() {
        return defaultDomain;
    }
}
