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
