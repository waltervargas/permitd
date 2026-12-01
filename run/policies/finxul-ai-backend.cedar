// Finxul AI backend (globalllmgw spec §6.1): manages finxul-* objects on this host.
// Principal: Permitd::Service from issuer https://ai.walt3r.dev (pinned by the guardrail).
permit (
    principal is Permitd::Service,
    action in [
        Permitd::Action::"containers:create", Permitd::Action::"containers:start",
        Permitd::Action::"containers:stop", Permitd::Action::"containers:remove",
        Permitd::Action::"containers:inspect", Permitd::Action::"containers:restart",
        Permitd::Action::"volumes:create", Permitd::Action::"volumes:remove", Permitd::Action::"volumes:inspect",
        Permitd::Action::"networks:create", Permitd::Action::"networks:remove",
        Permitd::Action::"secrets:create", Permitd::Action::"secrets:remove",
        Permitd::Action::"secrets:inspect", Permitd::Action::"secrets:reveal", Permitd::Action::"secrets:use",
        Permitd::Action::"volumes:use", Permitd::Action::"networks:use", Permitd::Action::"pods:use"
    ],
    resource
) when { principal.sub == "finxul-ai-backend" && resource.name like "finxul-*" };

permit (
    principal is Permitd::Service,
    action in [
        Permitd::Action::"containers:list", Permitd::Action::"secrets:list",
        Permitd::Action::"volumes:list", Permitd::Action::"networks:list"
    ],
    resource
) when { principal.sub == "finxul-ai-backend" };

// Key rotation (spec §6.4): restart the project's consumers, found by label.
permit (
    principal is Permitd::Service,
    action in [Permitd::Action::"containers:start", Permitd::Action::"containers:stop", Permitd::Action::"containers:restart"],
    resource is Permitd::Container
) when { principal.sub == "finxul-ai-backend" && resource.hasTag("finxul.ai/project") };

// Digest-pinned gateway images only.
permit (
    principal is Permitd::Service,
    action in [Permitd::Action::"images:pull", Permitd::Action::"images:inspect"],
    resource
) when {
    principal.sub == "finxul-ai-backend" &&
    (resource.name like "ghcr.io/berriai/litellm@sha256:*" || resource.name like "docker.io/library/postgres@sha256:*")
};
