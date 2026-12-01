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
// NOT covered: a container create body can still name finxul-* objects in other fields
// (bind mounts of the secret store, pid/net/ipc namespaces, volumes_from, volumes,
// networks, pod). Constraining create bodies is an open owner decision.
forbid (principal is Permitd::Workflow, action, resource)
when { resource.name like "finxul-*" }
unless { action == Permitd::Action::"secrets:use" && resource.name like "finxul-ai-*" };
