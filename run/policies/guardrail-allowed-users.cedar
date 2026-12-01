// Guardrail: block ALL workflow requests not from approved users and their repos.
// This forbid overrides any permit policy, preventing overly broad
// permit files from granting access to unauthorized actors.
// Typed on Permitd::Workflow: an untyped `principal.actor` errors on other
// principal types, and Cedar skips policies that error (the guardrail would vanish).
forbid (
    principal is Permitd::Workflow,
    action,
    resource
)
unless {
    (principal.actor == "waltervargas" && principal.repository_owner == "waltervargas") ||
    (principal.actor == "kellenr" && principal.repository_owner == "kellenr") ||
    (principal.actor == "kellenr" && principal.repository_owner == "karenbolon") ||
    (principal.actor == "kellenr" && principal.repository_owner == "waltervargas")
};

// Service principals: only the Finxul backend from the Finxul issuer.
forbid (
    principal is Permitd::Service,
    action,
    resource
)
unless {
    principal.issuer == "https://ai.walt3r.dev" && principal.sub == "finxul-ai-backend"
};

// Only Finxul reads secret values (spec §6.1.6).
forbid (principal is Permitd::Workflow, action == Permitd::Action::"secrets:reveal", resource);

// Workflows never act on finxul-* objects by name, except mounting a finxul-ai-* project
// key (each project's own policy still has to permit that).
// Create bodies are covered too: pods, named volumes and networks they attach are
// checked as pods:use / volumes:use / networks:use on their real names.
forbid (principal is Permitd::Workflow, action, resource)
when { resource.name like "finxul-*" }
unless { action == Permitd::Action::"secrets:use" && resource.name like "finxul-ai-*" };

// Workflows never create anything that reaches outside itself: host paths, host or
// another container's namespaces, volumes_from, devices, privileged, unknown fields,
// volumes backed by driver options (see permitd's routing/screen.rs).
forbid (principal is Permitd::Workflow, action == Permitd::Action::"create:unconfined", resource);
